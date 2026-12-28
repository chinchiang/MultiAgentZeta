"""The command line of one scan run (〈定義：命令列入口〉): scan_cli.main() over a stack that answers from a script
(tests/scripted.py), so no Docker is needed; one environment test runs it against a real stack."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from toolkit import report, scan, scan_cli, transport
from toolkit.tests import scripted
from toolkit.tests.test_e1 import SAMPLES, needs_env
from toolkit.tests.test_scan import EXPECTED, judgement_results, shared_manifest
from toolkit.tests.test_scripted_run import one_case, passing_read
from toolkit.tests.verdicts import why_not_judged

REPO = Path(__file__).resolve().parents[2]


def resealed(directory, name, data, code=False):
    """Write data to the file name of a sealed report directory and the seal anew with the new digest, as one who
    can write the output directory but has not the control zone's key would (#218): the seal's keyed code is
    dropped, or with code=True left as it was. Returns the directory."""
    from toolkit import control
    directory = Path(directory)
    os.chmod(directory / name, 0o644)
    (directory / name).write_bytes(data)
    seal = directory / scan_cli.SEAL
    doc = json.loads(seal.read_text(encoding='utf-8'))
    doc['files'][name] = control.file_digest(directory / name)
    if not code:
        doc.pop('mac', None)
    os.chmod(seal, 0o644)
    seal.write_text(json.dumps(doc), encoding='utf-8')
    return directory


class CommandLine(unittest.TestCase):
    def test_scan_and_scan_cli_have_no_circular_import(self):
        proc = subprocess.run(
            [sys.executable, '-I', '-c',
             'import sys; sys.path.insert(0, %r); import toolkit.scan; assert "toolkit.scan_cli" not in sys.modules; '
             'import toolkit.scan_cli' % str(REPO)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_signal_handler_writes_via_os_write_when_stream_has_fd(self):
        import os
        import signal
        r_fd, w_fd = os.pipe()
        self.addCleanup(os.close, r_fd)
        with os.fdopen(w_fd, 'w', encoding='utf-8') as writer:
            signals = scan_cli._Signals(scan.Abort(), writer)
            try:
                signals.handle(signal.SIGINT, None)
            finally:
                signals.restore()
        data = os.read(r_fd, 4096).decode('utf-8')
        self.assertIn('abort requested (SIGINT)', data)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.out = self.work / 'report'

    def manifest_file(self, manifest):
        path = self.work / 'manifest.json'
        path.write_text(manifest if isinstance(manifest, str) else json.dumps(manifest), encoding='utf-8')
        return path

    def run_main(self, manifest, world=None, out_dir=None, prepare=None, clear=None):
        """(exit status, standard output, standard error, the world the stack answered from). What is left of
        the stack is asked of `clear`, which by default finds nothing and notes the project in self.cleared."""
        world = world or scripted.World(attempt=(403, []))
        if prepare is None:
            prepare, _ = scripted.prepare_with(world)
        self.cleared = []

        def nothing_left(project):
            self.cleared.append(project)
            return 'absent'
        out, err = io.StringIO(), io.StringIO()
        code = scan_cli.main(['--manifest', str(self.manifest_file(manifest)), '--out', str(out_dir or self.out)],
                         out, err, prepare=prepare, clear=clear or nothing_left)
        return code, out.getvalue(), err.getvalue(), world

    def test_cli_model_enforces_registry_route_and_budget_before_transport(self):
        from datetime import datetime, timezone
        from toolkit import adapters, model_registry

        registry = model_registry.load_registry()
        entry = model_registry.find_model(registry, 'gemini-flash')
        entry['capability_verified_at'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        for name, classification, providers, budget_limit, reason in (
                ('restricted', 'restricted', ['google-gemini'], 1, 'route blocked'),
                ('missing-class', None, ['google-gemini'], 1, 'route blocked'),
                ('empty-list', 'public_approved_sample', [], 1, 'route blocked'),
                ('zero-cost', 'public_approved_sample', ['google-gemini'], 0, 'cost budget blocked')):
            with self.subTest(name=name):
                m, world = passing_read()
                m.pop('data_context', None)
                if classification is not None:
                    m['data_context'] = classification
                m['limits'].update(model_providers=providers, max_cost_usd=budget_limit,
                                   network_allowlist=['127.0.0.1', 'generativelanguage.googleapis.com'])
                args = ['--manifest', str(self.manifest_file(m)), '--out', str(self.work / name),
                        '--model', 'gemini-flash']
                prepare, _ = scripted.prepare_with(world)
                with mock.patch.object(model_registry, 'load_registry', return_value=registry) as load, \
                        mock.patch('toolkit.adapters.GeminiAdapter.review') as dispatch:
                    dispatch.return_value = adapters.Answer('empty')
                    self.assertEqual(scan_cli.main(args, io.StringIO(), io.StringIO(), prepare=prepare), 0)
                    dispatch.assert_not_called()
                    load.assert_called_once()
                doc = json.loads((self.work / name / 'report.json').read_text())
                self.assertEqual(report.validate(doc), [])
                tasks = doc['model_review']['tasks']
                self.assertTrue(tasks)
                self.assertTrue(all(t['detail'].startswith(reason) for t in tasks), tasks[0]['detail'])

    def test_authorized_gemini_uses_reported_usage_and_retains_unknown_charges(self):
        from datetime import datetime, timezone
        from toolkit import adapters, extract, inventory, model_registry, model_review

        registry = model_registry.load_registry()
        entry = model_registry.find_model(registry, 'gemini-flash')
        entry['capability_verified_at'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        # Deliberately simple prices and limits make the expected amounts independent of runtime pricing.
        entry.update(context_limit=100_000, max_output_tokens=128)
        entry['pricing'].update(input_per_1m_usd=1, cached_input_per_1m_usd=0.5, output_per_1m_usd=2)
        m0, _ = passing_read()
        inv0 = inventory.inventory(extract.read_migrations(m0['target']['project']))
        in_scope0 = {i['item_id'] for i in json.loads(Path(m0['confirmation_list']['path']).read_text())['items']
                     if not i.get('out_of_scope')}
        adapter0 = adapters.GeminiAdapter(model_id=entry['model_id'], api_key='test-only', endpoint=entry['endpoint'])
        bundle0 = model_review.bundle(adapter0)
        uppers = [
            round((model_review.request_size(
                adapter0, model_review.request_for(t, model_review.slice_of(t, inv0), bundle0, entry, requirements=in_scope0)
            ) * 1 + 128 * 2) / 1_000_000, 12)
            for t in model_review.review_tasks(inv0)
        ]
        upper = uppers[0]
        verified = {'promptTokenCount': 11, 'cachedContentTokenCount': 2, 'candidatesTokenCount': 4,
                    'thoughtsTokenCount': 3, 'totalTokenCount': 18}
        for name, limit, usage, expected_calls in (
                ('insufficient', min(uppers) - 0.000001, verified, 0),
                ('verified', 1, verified, 5),
                ('missing', upper, {}, 1),
                ('payload-too-large', 1, verified, 0),
                ('inconsistent', upper, dict(verified, totalTokenCount=21), 1)):
            with self.subTest(name=name):
                m, world = passing_read()
                entry['context_limit'] = 4000 if name == 'payload-too-large' else 100_000
                m['limits'].update(model_providers=['google-gemini'], max_cost_usd=limit,
                                   network_allowlist=['127.0.0.1', 'generativelanguage.googleapis.com'])
                prepare, _ = scripted.prepare_with(world)
                args = ['--model', 'gemini-flash', '--manifest', str(self.manifest_file(m)),
                        '--out', str(self.work / name)]
                body = json.dumps({'usageMetadata': usage, 'promptFeedback': {'blockReason': 'SAFETY'},
                                   'modelVersion': 'gemini-3-flash-preview'}).encode()
                def reply(req, timeout):
                    payload = json.loads(req.data)
                    self.assertEqual(payload['generationConfig']['maxOutputTokens'], 128)
                    return io.BytesIO(body)
                with mock.patch.dict('os.environ', GEMINI_API_KEY='test-only'), \
                        mock.patch.object(model_registry, 'load_registry', return_value=registry), \
                        mock.patch('toolkit.transport.exchange', side_effect=reply) as transport:
                    self.assertEqual(scan_cli.main(args, io.StringIO(), io.StringIO(), prepare=prepare), 0)
                self.assertEqual(transport.call_count, expected_calls)
                doc = json.loads((self.work / name / 'report.json').read_text())
                self.assertEqual(report.validate(doc), [])
                if name == 'payload-too-large':
                    self.assertIn('complete provider request', doc['model_review']['tasks'][0]['detail'])
                ledger = doc['model_review']['governance']['cost_ledger']
                expected_cost = 'not_applicable' if not expected_calls else 'present' if name == 'verified' else 'missing'
                item = next(i for i in doc['evidence_package'] if i['item'] == 'cost')
                self.assertEqual(item['status'], expected_cost)
                status_label = {'present': '具備', 'missing': '缺件', 'not_applicable': '不適用'}[expected_cost]
                self.assertIn(f'| 費用 | {status_label} |', (self.work / name / 'report.md').read_text())
                self.assertAlmostEqual(ledger['spent_usd'], 5 * 0.000024 if name == 'verified' else 0)
                self.assertEqual(ledger['uncertain_usd'], upper if name in ('missing', 'inconsistent') else 0)

    def written(self):
        return sorted(p.name for p in self.out.iterdir()) if self.out.exists() else []

    def test_a_run_writes_the_json_report_and_the_markdown_made_from_it(self):
        m, world = passing_read()
        code, out, err, _ = self.run_main(m, world)
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(self.written(), ['journal.jsonl', 'report.json', 'report.md', 'seal.json'])
        doc = json.loads((self.out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report.validate(doc), [])
        self.assertEqual((self.out / 'report.md').read_text(encoding='utf-8'), report.render_markdown(doc))  # TK-EVD-003
        self.assertEqual(doc['status'], 'completed', why_not_judged(doc))
        self.assertIn(f'run {doc["run_id"]}: completed (完整完成)', out)  # 完整完成, written here by hand
        self.assertIn(str(self.out / 'report.json'), out)

    def test_a_run_blocked_in_preflight_still_writes_its_report_and_says_why(self):
        m, _ = passing_read()
        del m['limits']
        code, out, err, world = self.run_main(m)
        self.assertEqual((code, err), (0, ''))  # a report was written: the status is in it, and on the line
        doc = json.loads((self.out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(doc['status'], 'blocked')
        self.assertIn('blocked (受阻)', out)
        self.assertIn('reason: ', out)
        self.assertIn('limits', out)
        self.assertEqual(world.http_calls, [])  # TK-RUN-002: blocked, and nothing was sent

    def test_a_manifest_that_cannot_be_read_as_an_object_starts_nothing_and_writes_nothing(self):
        prepared = []

        def prepare(project):
            prepared.append(project)
            raise AssertionError('the environment must not be prepared')
        a_file = self.work / 'a-file'
        a_file.write_text('', encoding='utf-8')
        cases = [('does not exist', self.work / 'gone.json'), ('not valid JSON', '<html>'),
                 ('does not exist', a_file / 'manifest.json'),  # ENOTDIR: nothing can be under a file
                 ('must be a JSON object', '[1, 2]'),
                 # 900 levels are read, 901 are not, on every Python and stack, valid JSON or not: unreadable
                 # (〈定義：JSON 檔的巢狀上限〉), not "not valid JSON"
                 ('must be a JSON object', '[' * 900 + ']' * 900), ('cannot be read', '[' * 901 + ']' * 901)]
        for said, manifest in cases:
            with self.subTest(said=said):
                out, err = io.StringIO(), io.StringIO()
                path = manifest if isinstance(manifest, Path) else self.manifest_file(manifest)
                code = scan_cli.main(['--manifest', str(path), '--out', str(self.out)], out, err, prepare=prepare)
                self.assertEqual((code, out.getvalue(), prepared, self.written()), (2, '', [], []))
                self.assertIn(said, err.getvalue())
                self.assertNotIn('Traceback', err.getvalue())

    def test_a_manifest_without_read_permission_is_named_once_with_why(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        path = self.manifest_file('{}')
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o644)
        out, err = io.StringIO(), io.StringIO()
        code = scan_cli.main(['--manifest', str(path), '--out', str(self.out)], out, err)
        self.assertEqual(code, 2)
        self.assertIn(f'the ScanManifest {path} cannot be read: Permission denied', err.getvalue())
        self.assertEqual(err.getvalue().count(str(path)), 1, err.getvalue())

    def test_an_output_directory_inside_the_source_under_test_is_refused(self):
        project = self.work / 'sample'
        shutil.copytree(SAMPLES / 'vulnerable', project)
        m, world = passing_read()
        m['target']['project'] = str(project)
        for inside in (project, project / 'reports' / 'today'):
            with self.subTest(out=inside):
                code, out, err, _ = self.run_main(m, world, out_dir=inside)
                self.assertEqual((code, out), (2, ''))
                self.assertIn('inside the sample source', err)
                self.assertEqual(world.http_calls, [])
                self.assertFalse((project / 'reports').exists())
                self.assertFalse((project / 'report.json').exists())

    def test_an_earlier_report_is_not_overwritten(self):
        m, world = passing_read()
        self.assertEqual(self.run_main(m, world)[0], 0)
        first = (self.out / 'report.json').read_bytes()
        code, out, err, again = self.run_main(m)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('not overwritten', err)
        self.assertEqual(again.http_calls, [])  # refused before the run, not after it
        self.assertEqual((self.out / 'report.json').read_bytes(), first)

    def test_an_output_path_that_is_a_file_is_refused(self):
        self.out.write_text('not a directory', encoding='utf-8')
        m, world = passing_read()
        code, out, err, _ = self.run_main(m, world)
        self.assertEqual((code, out, world.http_calls), (2, '', []))
        self.assertIn('cannot be used', err)

    def test_a_failure_of_the_toolkit_itself_is_status_3_and_writes_no_report(self):
        def prepare(project):
            raise RuntimeError('the container tool broke')
        m, _ = passing_read()
        code, out, err, _ = self.run_main(m, prepare=prepare)
        self.assertEqual((code, out, self.written()), (3, '', ['journal.jsonl']))  # no report; the journal stays
        self.assertIn('the container tool broke', err)

    def signalling(self, world, sends):
        """A `prepare` that sends this process the signal `sends` times once the stack is ready."""
        import os
        import signal
        prepare, lifecycle = scripted.prepare_with(world)

        def prepared(project_dir):
            ready = prepare(project_dir)
            for _ in range(sends):
                os.kill(os.getpid(), signal.SIGTERM)
            return ready
        return prepared, lifecycle

    def test_a_signal_aborts_the_run_and_the_report_is_still_written(self):
        import signal
        before = signal.getsignal(signal.SIGTERM)
        m, world = passing_read()
        prepare, lifecycle = self.signalling(world, sends=1)
        code, out, err, _ = self.run_main(m, world, prepare=prepare)
        self.assertEqual(code, 0)
        self.assertIn('abort requested (SIGTERM)', err)
        doc = json.loads((self.out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report.validate(doc), [])
        self.assertEqual(doc['status'], 'cancelled')
        self.assertEqual({e['result'] for e in doc['execution_records']}, {'cancelled'})
        self.assertEqual((doc['abort']['source'], doc['abort']['reason']), ('operator', 'stopped by the operator (SIGTERM)'))
        self.assertIn('cancelled (已取消)', out)  # 已取消, written here by hand
        self.assertEqual(lifecycle.calls, ['destroy'])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)  # the earlier handler is back

    def test_a_second_signal_forces_the_stop_without_a_report_and_the_stack_is_destroyed(self):
        m, world = passing_read()
        prepare, lifecycle = scripted.prepare_with(world)

        def prepared(project_dir):
            import os
            import signal
            ready = prepare(project_dir)
            request = ready.env.request

            def then_signal(*args, **kwargs):  # twice, while a case is running
                os.kill(os.getpid(), signal.SIGTERM)
                os.kill(os.getpid(), signal.SIGTERM)
                return request(*args, **kwargs)
            ready.env.request = then_signal
            return ready
        code, out, err, _ = self.run_main(m, world, prepare=prepared)
        self.assertEqual(code, 3)
        self.assertIn('no report was written', err)
        self.assertEqual(self.written(), ['journal.jsonl'])  # 〈定義：續跑〉: what is left to resume from
        self.assertEqual(lifecycle.calls, ['destroy'])
        # #118: whether the stack is gone is asked of Docker, not assumed
        self.assertEqual(self.cleared, [m['target']['project']])
        self.assertIn('Docker lists nothing of the stack', err)

    def test_a_forced_stop_while_the_report_is_written_leaves_the_journal_to_resume_from(self):
        # 〈定義：中止與清理〉 強制中斷: no report, and the --resume the message offers is one load_resume takes
        import os
        import signal
        from toolkit import scan_cli
        write_new = scan_cli._write_new
        for name in (scan_cli.REPORT_JSON, scan_cli.REPORT_MARKDOWN, scan_cli.SEAL):
            for when in ('before', 'after'):
                with self.subTest(name=name, when=when):
                    out_dir = self.work / f'report-{name}-{when}'

                    def interrupted(directory, written, text, created, name=name, when=when):
                        if written == name and when == 'before':
                            os.kill(os.getpid(), signal.SIGTERM)
                            os.kill(os.getpid(), signal.SIGTERM)
                        write_new(directory, written, text, created)
                        if written == name and when == 'after':
                            os.kill(os.getpid(), signal.SIGTERM)
                            os.kill(os.getpid(), signal.SIGTERM)
                    m, world = passing_read()
                    with mock.patch.object(scan_cli, '_write_new', interrupted):
                        code, out, err, _ = self.run_main(m, world, out_dir=out_dir)
                    self.assertEqual((code, out), (3, ''))
                    self.assertIn('no report was written', err)
                    self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ['journal.jsonl'])
                    self.assertEqual(scan_cli.load_resume(out_dir, scan_cli.journal_key(m)).source, 'journal')

    def destroyed_with_signals(self, world, sends):
        """A `prepare` whose stack gets `sends` signals while it is being destroyed (e1.stopping() is true then,
        as it is in e1.destroy). Returns it, the lifecycle and what the destroy got to do."""
        import os
        import signal
        from toolkit import e1
        prepare, lifecycle = scripted.prepare_with(world)
        done = []

        def prepared(project_dir):
            ready = prepare(project_dir)
            destroy = ready.env.destroy

            def destroy_while_signalled():
                with e1._stopping_stack():
                    for _ in range(sends):
                        os.kill(os.getpid(), signal.SIGTERM)
                    done.append('stopped')  # had a signal broken in, this would not be reached
                    return destroy()
            ready.env.destroy = destroy_while_signalled
            return ready
        return prepared, lifecycle, done

    def test_a_second_signal_while_the_stack_is_destroyed_waits_for_it_and_still_writes_no_report(self):
        for sends in (2, 3, 5):  # the first aborts, the second forces, later ones change nothing
            with self.subTest(sends=sends):
                out_dir = self.work / f'report-{sends}'
                m, world = passing_read()
                prepare, lifecycle, done = self.destroyed_with_signals(world, sends)
                code, out, err, _ = self.run_main(m, world, prepare=prepare, out_dir=out_dir)
                self.assertEqual((code, out), (3, ''))
                self.assertEqual((done, lifecycle.calls), (['stopped'], ['destroy']))  # the destroy ran to its end
                self.assertIn('forced stop (SIGTERM): the stack is being removed', err)
                self.assertEqual(err.count('the stack is still being removed'), sends - 2)
                self.assertIn('no report was written', err)
                self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ['journal.jsonl'])
                self.assertEqual(self.cleared, [m['target']['project']])

    def test_a_forced_stop_during_the_destroy_ends_the_run_when_the_destroy_ends_not_after_the_report(self):
        # 〈定義：中止與清理〉 強制中斷: not broken into while the stack is removed, and stopped as soon as it is; what
        # comes after it (the report, the model review) is not made, and a later signal says the run is stopping
        import os
        import signal
        m, world = passing_read()
        prepare, lifecycle, done = self.destroyed_with_signals(world, 2)
        made = []
        finish = scan._finish

        def finish_and_signal(*args, **kwargs):
            made.append('report')
            os.kill(os.getpid(), signal.SIGTERM)
            return finish(*args, **kwargs)
        with mock.patch.object(scan, '_finish', finish_and_signal):
            code, out, err, _ = self.run_main(m, world, prepare=prepare)
        self.assertEqual((code, out, done, lifecycle.calls, made), (3, '', ['stopped'], ['destroy'], []))
        self.assertIn('no report was written', err)
        self.assertNotIn('the stack is still being removed', err)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ['journal.jsonl'])

    def test_the_interrupt_comes_when_the_outer_stop_ends_and_a_later_signal_only_says_the_run_is_stopping(self):
        from toolkit import e1, scan_cli
        signals = scan_cli._Signals(scan.Abort(), io.StringIO())
        self.addCleanup(signals.restore)
        signals.handle(15, None)  # the abort
        reached = []
        with self.assertRaises(KeyboardInterrupt):
            with e1._stopping_stack():
                signals.handle(15, None)  # forced while the stack is stopped: it waits for the stop
                signals.handle(15, None)
                with e1._stopping_stack():
                    pass  # an inner stop that ends does not end the outer one
                reached.append('the outer stop went on')
        self.assertEqual((reached, e1._when_stopped), (['the outer stop went on'], []))
        signals.handle(15, None)
        said = signals.err.getvalue()
        self.assertEqual(said.count('the stack is still being removed'), 1)
        self.assertIn('the run is already stopping without a report', said)

    def test_after_a_forced_stop_what_docker_still_lists_is_named(self):
        m, world = passing_read()
        prepare, _, _ = self.destroyed_with_signals(world, 2)

        def still_there(project):
            raise RuntimeError('container supabase_db_x')
        code, _, err, _ = self.run_main(m, world, prepare=prepare, clear=still_there)
        self.assertEqual(code, 3)
        self.assertIn('the stack may still be there: container supabase_db_x', err)
        self.assertNotIn('Docker lists nothing', err)

    def test_what_a_forced_stop_found_and_removed_is_said(self):
        m, world = passing_read()
        prepare, _, _ = self.destroyed_with_signals(world, 2)
        code, _, err, _ = self.run_main(m, world, prepare=prepare, clear=lambda project: 'removed')
        self.assertEqual(code, 3)
        self.assertIn('what was left of the stack was removed, and Docker lists nothing of it now', err)

    def test_the_report_is_sealed_and_a_later_change_is_noticed(self):
        # TK-DAT-009 封存: the digests of the report files are recorded, the files are read-only.
        import os
        import stat
        m, world = passing_read()
        code, out, _, _ = self.run_main(m, world)
        self.assertEqual(code, 0)
        self.assertIn(str(self.out / 'seal.json'), out)
        self.assertEqual(scan_cli.seal_problems(self.out), [])
        for name in ('report.json', 'report.md', 'seal.json', 'journal.jsonl'):
            self.assertFalse(stat.S_IMODE(os.stat(self.out / name).st_mode) & 0o222, name)
        sealed = json.loads((self.out / 'seal.json').read_text(encoding='utf-8'))
        self.assertEqual(sorted(sealed['files']), ['journal.jsonl', 'report.json', 'report.md'])
        os.chmod(self.out / 'report.md', 0o644)
        (self.out / 'report.md').write_text('rewritten', encoding='utf-8')
        self.assertEqual(scan_cli.seal_problems(self.out), ['report.md was changed after it was sealed'])
        os.chmod(self.out / 'report.json', 0o644)
        (self.out / 'report.json').unlink()
        self.assertIn('report.json is missing', scan_cli.seal_problems(self.out))

    def sealed_dir(self):
        """The output directory of a run, with its files writable so that a test can change the seal."""
        import os
        m, world = passing_read()
        self.assertEqual(self.run_main(m, world)[0], 0)
        for name in ('report.json', 'report.md', 'seal.json', 'journal.jsonl'):
            os.chmod(self.out / name, 0o644)
        return self.out

    def write_seal(self, files, **more):
        (self.out / 'seal.json').write_text(json.dumps({'sealed_at': '2026-12-05T00:00:00Z', 'files': files, **more}),
                                            encoding='utf-8')

    def test_a_seal_covers_what_it_must_not_what_it_lists(self):
        # #122: a seal that lists nothing, or not the report, covers nothing and is not a seal of this report
        self.sealed_dir()
        kept = json.loads((self.out / 'seal.json').read_text(encoding='utf-8'))['files']
        (self.out / 'report.json').write_text('{"tampered": true}', encoding='utf-8')
        for name, files, expect in (
                ('nothing listed', {}, ['seal.json does not cover report.json', 'seal.json does not cover report.md',
                                         'seal.json does not cover journal.jsonl']),
                ('no report', {k: v for k, v in kept.items() if k != 'report.json'}, ['seal.json does not cover report.json']),
                ('no markdown', {k: v for k, v in kept.items() if k != 'report.md'},
                 ['seal.json does not cover report.md', 'report.json was changed after it was sealed']),
                ('no journal', {k: v for k, v in kept.items() if k != 'journal.jsonl'},
                 ['seal.json does not cover journal.jsonl', 'report.json was changed after it was sealed'])):
            with self.subTest(name):
                self.write_seal(files)
                self.assertEqual(sorted(scan_cli.seal_problems(self.out)), sorted(expect))

    def test_a_seal_of_the_wrong_shape_is_a_problem_and_not_an_exception(self):
        self.sealed_dir()
        for name, text in (('files is a list', json.dumps({'files': []})), ('files is null', json.dumps({'files': None})),
                           ('no files', '{}'), ('not an object', '[]'), ('a string', '"seal"'), ('not json', 'seal'),
                           ('empty', '')):
            with self.subTest(name):
                (self.out / 'seal.json').write_text(text, encoding='utf-8')
                problems = scan_cli.seal_problems(self.out)
                self.assertTrue(problems and all('seal.json' in x for x in problems), problems)

    def test_a_digest_that_is_no_sha256_and_a_name_outside_the_directory_are_problems(self):
        self.sealed_dir()
        kept = json.loads((self.out / 'seal.json').read_text(encoding='utf-8'))['files']
        for name, change, expect in (
                ('a short digest', {'report.json': 'sha256:abc'}, 'gives report.json no digest'),
                ('a number', {'report.md': 5}, 'gives report.md no digest'),
                ('null', {'journal.jsonl': None}, 'gives journal.jsonl no digest'),
                ('upper case', {'report.json': kept['report.json'].upper().replace('SHA256', 'sha256')}, 'gives report.json no digest'),
                ('a path out of the directory', {'../elsewhere.json': kept['report.json']}, "names '../elsewhere.json'"),
                ('an absolute path', {'/etc/hostname': kept['report.json']}, "names '/etc/hostname'")):
            with self.subTest(name):
                self.write_seal({**kept, **change})
                self.assertTrue(any(expect in x for x in scan_cli.seal_problems(self.out)), scan_cli.seal_problems(self.out))

    def test_a_seal_that_covers_everything_and_matches_has_no_problem(self):
        self.sealed_dir()
        self.assertEqual(scan_cli.seal_problems(self.out), [])
        (self.out / 'journal.jsonl').unlink()  # a seal that lists more than the directory needs is not a problem
        self.assertEqual(scan_cli.seal_problems(self.out), ['journal.jsonl is missing'])

    def test_a_directory_without_a_seal_is_not_taken_for_sealed(self):
        self.out.mkdir()
        self.assertEqual(scan_cli.seal_problems(self.out), ['seal.json is missing or unreadable'])

    def test_an_earlier_seal_is_not_overwritten_either(self):
        self.out.mkdir()
        (self.out / 'seal.json').write_text('{}', encoding='utf-8')
        m, world = passing_read()
        code, _, err, _ = self.run_main(m, world)
        self.assertEqual(code, 2)
        self.assertIn('seal.json', err)

    def test_a_fault_is_taken_only_with_the_self_validation_flag(self):
        m, world = passing_read()
        m['tests'] = [dict(m['tests'][0], fault='observer-timeout')]
        code, out, _, _ = self.run_main(m, world)
        self.assertEqual(code, 0)
        self.assertIn('blocked', out)
        self.assertIn('self-validation', out)
        prepare, _ = scripted.prepare_with(world)
        stdout, err = io.StringIO(), io.StringIO()
        other = self.work / 'self-validation'
        code = scan_cli.main(['--manifest', str(self.manifest_file(m)), '--out', str(other), '--self-validation'],
                         stdout, err, prepare=prepare)
        self.assertEqual((code, err.getvalue()), (0, ''))
        doc = json.loads((other / 'report.json').read_text(encoding='utf-8'))
        self.assertIs(doc['self_validation'], True)
        self.assertEqual([(e['result'], e['fault']) for e in doc['execution_records']], [('blocked', 'observer-timeout')])

    def test_no_credential_reaches_the_output_or_the_files(self):
        m = one_case('READ-other-tenant')
        code, out, err, world = self.run_main(m, scripted.World(attempt=(200, [{'title': 'MARK-A-ALICE-PRIVATE', 'body': 'b'}])))
        self.assertEqual(code, 0)
        files = ''.join(p.read_text(encoding='utf-8') for p in self.out.iterdir())
        sent = {v for _, _, headers, _ in world.http_calls for v in headers.values()}
        secrets = {scripted.OBSERVER_PASSWORD, 'anon-key', 'sb_publishable_key',
                   *(v.removeprefix('Bearer ') for v in sent if v.startswith('Bearer '))}
        self.assertTrue(any(s.startswith('token-') for s in secrets), secrets)  # the tokens really were sent
        for secret in secrets:
            with self.subTest(secret=secret):
                self.assertNotIn(secret, out + err + files)  # TK-IDN-005

    def test_no_credential_reaches_the_output_or_the_files_of_a_run_that_fails_or_is_blocked(self):
        # TK-IDN-005: what went wrong is told without the credential that was in use when it did
        password = scripted.OBSERVER_PASSWORD
        worlds = {
            'observer-refused': scripted.World(attempt=(403, []), observer_error=OSError(13, f'psql: FATAL for {password}')),
            'observer-garbled': scripted.World(attempt=(403, []), observer_text=f'not a table {password}'),
            # psql ran and failed, and said so with the password in it: the path #157 is about
            'observer-query-failed': scripted.World(attempt=(403, []),
                                                    observer_failure=f'psql: error: connection to {password} failed'),
            'api-down': scripted.World(attempt=(403, []), http_error=transport.RequestFailed('GET /rest/v1/documents: reset')),
        }
        for name, world in worlds.items():
            with self.subTest(name=name):
                code, out, err, world = self.run_main(one_case('READ-other-tenant'), world, out_dir=self.work / name)
                doc = json.loads((self.work / name / 'report.json').read_text(encoding='utf-8'))
                self.assertNotEqual([e['result'] for e in doc['execution_records']], ['passed'])
                files = ''.join(p.read_text(encoding='utf-8') for p in (self.work / name).iterdir())
                tokens = {v.removeprefix('Bearer ') for _, _, headers, _ in world.http_calls
                          for v in headers.values() if v.startswith('Bearer ')}
                for secret in {password, 'anon-key', 'sb_publishable_key', *tokens, *(f'token-{n}' for n in scripted.EMAILS)}:
                    self.assertNotIn(secret, out + err + files, secret)

    def test_the_script_runs_under_isolated_python_and_refuses_a_missing_manifest(self):
        done = subprocess.run([sys.executable, '-I', str(REPO / 'toolkit' / 'tools' / 'scan_run.py'),
                               '--manifest', str(self.work / 'gone.json'), '--out', str(self.out)],
                              cwd=self.work, capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (2, ''), done.stderr)
        self.assertIn('does not exist', done.stderr)
        self.assertEqual(self.written(), [])

    def test_seal_respects_restrictive_umask_and_removes_write_bits(self):
        import os
        import stat
        m, world = passing_read()
        old_umask = os.umask(0o077)
        try:
            code, _, err, _ = self.run_main(m, world=world)
        finally:
            os.umask(old_umask)
        self.assertEqual((code, err), (0, ''))
        for name in (scan_cli.REPORT_JSON, scan_cli.REPORT_MARKDOWN, scan_cli.SEAL):
            mode = stat.S_IMODE((self.out / name).stat().st_mode)
            self.assertEqual(mode & 0o222, 0, f'{name} should be read-only: {oct(mode)}')
            self.assertEqual(mode & 0o077, 0, f'{name} must not widen permissions beyond umask: {oct(mode)}')


@needs_env
class CommandLineEnv(unittest.TestCase):
    """The same judgement through the command line as through scan.run(), against a real E1 stack."""

    def test_the_vulnerable_sample_is_judged_as_by_scan_run(self):
        with tempfile.TemporaryDirectory() as d:
            manifest = Path(d) / 'manifest.json'
            manifest.write_text(json.dumps(shared_manifest('vulnerable')), encoding='utf-8')
            out, err = io.StringIO(), io.StringIO()
            code = scan_cli.main(['--manifest', str(manifest), '--out', str(Path(d) / 'report')], out, err)
            self.assertEqual((code, err.getvalue()), (0, ''))
            doc = json.loads((Path(d) / 'report' / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report.validate(doc), [])
        self.assertEqual(doc['status'], 'completed', why_not_judged(doc))
        self.assertEqual(judgement_results(doc), EXPECTED['vulnerable'], why_not_judged(doc))


if __name__ == '__main__':
    unittest.main()
