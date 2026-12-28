"""Resuming a run (〈定義：續跑〉, TK-RUN-003), through scan.main() over a stack that answers from a script
(tests/scripted.py): no Docker is needed. The journal is tested through toolkit.journal's interface."""
import io
import json
import os
import signal
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import toolkit
from toolkit import e1, journal, report, scan, scan_cli
from toolkit.tests import scripted
from toolkit.tests import test_scan
from toolkit.tests.test_scripted_run import cases

DENIED, LEAKED = (403, []), (200, [{'title': 'MARK-A-ALICE-PRIVATE', 'body': 'b'}])


def three_reads():
    """Three read attempts by the other tenant's user, under their own names."""
    return cases(*(('READ-other-tenant', name, {}) for name in ('R1', 'R2', 'R3')))


def rechain(path, change):
    """Rewrite the journal at path with change(entry) applied to each entry and every digest recomputed, as one who
    can write the output directory but has not the control zone's key would. Returns the path."""
    os.chmod(path, 0o644)
    lines, previous = [], journal.START
    for line in path.read_text(encoding='utf-8').split('\n')[:-1]:
        entry = json.loads(line)
        entry['previous'] = previous
        change(entry)
        text = json.dumps(entry, sort_keys=True)  # ASCII escapes: a forged \\ud800 is written as such
        lines.append(text)
        previous = journal._digest(text)
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


class Resuming(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.cleared = []

    def clear(self, project):
        self.cleared.append(project)
        return 'absent'

    def main(self, manifest, out, world=None, resume=None, signals_at=None, clear=None, prepare=None):
        """One run of the command line. signals_at = (n, times): the process gets SIGTERM `times` times just
        before the n-th request of the run. Returns (exit status, standard error, the world, the lifecycle)."""
        world = world or scripted.World(attempt=DENIED)
        base, lifecycle = scripted.prepare_with(world)

        def prepared(project_dir):
            ready = base(project_dir)
            if signals_at:
                request, seen = ready.env.request, []

                def then_signal(*args, **kwargs):
                    seen.append(1)
                    if len(seen) == signals_at[0]:
                        for _ in range(signals_at[1]):
                            os.kill(os.getpid(), signal.SIGTERM)
                    return request(*args, **kwargs)
                ready.env.request = then_signal
            return ready
        path = self.work / f'manifest-{out}.json'
        path.write_text(json.dumps(manifest), encoding='utf-8')
        argv = ['--manifest', str(path), '--out', str(self.work / out)]
        if resume:
            argv += ['--resume', str(self.work / resume)]
        err = io.StringIO()
        code = scan_cli.main(argv, io.StringIO(), err, prepare=prepare or prepared, clear=clear or self.clear)
        return code, err.getvalue(), world, lifecycle

    def report(self, out):
        doc = json.loads((self.work / out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report.validate(doc), [])
        return doc, {e['test_id']: e for e in doc['execution_records']}

    def entries(self, out):
        found, problem = journal.read(self.work / out)
        self.assertIsNone(problem)
        return found

    def requests_of_one_case(self, manifest):
        _, _, world, _ = self.main(manifest, 'measure')
        return len(world.http_calls) // len(manifest['tests'])

    # --- jobs and the journal -------------------------------------------------------------------------------

    def test_every_case_is_a_job_with_an_identifier_and_an_input_digest(self):
        m = three_reads()
        self.assertEqual(self.main(m, 'a')[0], 0)
        _, by_id = self.report('a')
        jobs = [by_id[t]['job'] for t in ('R1', 'R2', 'R3')]
        self.assertEqual(len({j['job_id'] for j in jobs}), 3)
        self.assertEqual(len({j['input_digest'] for j in jobs}), 3)  # the test's own name is part of its input
        for j in jobs:
            self.assertRegex(j['job_id'], r'^job-[0-9a-f]{16}$')
            self.assertRegex(j['input_digest'], r'^sha256:[0-9a-f]{64}$')
        self.main(m, 'b')
        _, again = self.report('b')
        self.assertEqual([again[t]['job'] for t in ('R1', 'R2', 'R3')], jobs)  # the same inputs, the same jobs

    def test_the_journal_records_each_case_before_it_is_sent_and_with_its_result(self):
        m = three_reads()
        self.main(m, 'a')
        doc, by_id = self.report('a')
        entries = self.entries('a')
        self.assertEqual([e['kind'] for e in entries],
                         ['run', 'dispatched', 'completed', 'dispatched', 'completed', 'dispatched', 'completed', 'ended'])
        head = entries[0]
        self.assertEqual(head['run_id'], doc['run_id'])
        self.assertEqual(sorted(head['inputs']), ['build_recipe', 'commit', 'confirmation_list', 'source_digest',
                                                  'support_matrix', 'toolkit_build', 'toolkit_version'])
        self.assertEqual(head['inputs']['toolkit_version'], toolkit.__version__)
        self.assertEqual(head['inputs']['commit'], m['commit'])
        self.assertEqual(head['inputs']['source_digest'], m['target']['source_digest'])
        for value in head['inputs'].values():
            self.assertTrue(value)
        self.assertEqual([(e['test_id'], e['job_id']) for e in entries if e['kind'] == 'dispatched'],
                         [(t, by_id[t]['job']['job_id']) for t in ('R1', 'R2', 'R3')])
        self.assertEqual([e['execution'] for e in entries if e['kind'] == 'completed'],
                         [by_id[t] for t in ('R1', 'R2', 'R3')])  # what the report holds, no more
        self.assertEqual(entries[-1]['status'], 'completed')

    def test_the_first_request_of_a_case_is_sent_after_its_entry_is_on_disk(self):
        m = three_reads()
        world = scripted.World(attempt=DENIED)
        seen = []
        http = scripted.Transport.http

        def watching(transport, *args, **kwargs):
            found, _ = journal.read(self.work / 'a')
            seen.append(sum(e['kind'] == 'dispatched' for e in found))
            return http(transport, *args, **kwargs)
        with mock.patch.object(scripted.Transport, 'http', watching):
            self.main(m, 'a', world)
        self.assertTrue(seen)
        self.assertGreaterEqual(min(seen), 1)

    def test_the_journal_holds_no_credential(self):
        self.main(three_reads(), 'a')
        text = (self.work / 'a' / journal.FILE).read_text(encoding='utf-8')
        for secret in ('token-owner', 'token-other_tenant_user', 'Bearer', 'observer-password'):
            self.assertNotIn(secret, text)

    # --- resuming after an abort that left a report ------------------------------------------------------

    def test_a_judged_case_is_carried_over_and_not_sent_again(self):
        """TK-RUN-003. Completed requests are never replayed."""
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        code, _, _, _ = self.main(m, 'first', signals_at=(per_case + 1, 1))  # aborted at the start of R2
        self.assertEqual(code, 0)
        first, was = self.report('first')
        self.assertEqual((first['status'], was['R1']['result'], was['R3']['result']), ('cancelled', 'passed', 'cancelled'))
        self.assertEqual(was['R2']['result'], 'error')  # in flight when the abort came: its outcome is unknown

        code, err, world, lifecycle = self.main(m, 'second', resume='first')
        self.assertEqual(code, 0, err)
        doc, by_id = self.report('second')
        self.assertEqual(doc['status'], 'completed')
        self.assertEqual([by_id[t]['result'] for t in ('R1', 'R2', 'R3')], ['passed'] * 3)
        self.assertEqual(len(world.http_calls), 2 * per_case)  # R2 and R3 only
        self.assertEqual(doc['limits']['requests'], 2 * 5)  # counted for the cases this run sent, observer reads included
        carried = by_id['R1']
        self.assertEqual(carried['carried_from'], {'run_id': first['run_id'], 'execution_id': was['R1']['id'],
                                                   'execution_digest': scan._digest(was['R1'])})
        self.assertEqual(carried['evidence'], [])  # 不複製: the evidence stays with the run that took it
        self.assertEqual(carried['checks'], was['R1']['checks'])
        self.assertEqual((carried['started_at'], carried['ended_at']), (was['R1']['started_at'], was['R1']['ended_at']))
        self.assertEqual(carried['run_id'], doc['run_id'])
        self.assertNotIn('carried_from', by_id['R2'])
        self.assertTrue(by_id['R2']['evidence'])
        self.assertEqual(lifecycle.calls, ['destroy'])  # a new environment, prepared from the seed and destroyed

    def test_the_report_tells_carried_results_from_those_of_this_run(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 1))
        first, was = self.report('first')
        self.main(m, 'second', resume='first')
        doc, by_id = self.report('second')
        resume = doc['resume']
        self.assertEqual((resume['previous_run_id'], resume['source'], resume['refused']), (first['run_id'], 'report', []))
        self.assertEqual(resume['report_digest'], scan._file_digest(self.work / 'first' / 'report.json'))
        self.assertEqual(resume['journal_digest'], scan._file_digest(self.work / 'first' / journal.FILE))
        self.assertEqual(resume['carried'], [{'test_id': 'R1', 'job_id': by_id['R1']['job']['job_id'],
                                              **by_id['R1']['carried_from']}])
        self.assertEqual(resume['rerun'], [
            {'test_id': 'R2', 'reason': 'no definite result in the earlier run (error)'},
            {'test_id': 'R3', 'reason': 'not dispatched in the earlier run'}])
        md = (self.work / 'second' / 'report.md').read_text(encoding='utf-8')
        self.assertIn('## 續跑', md)
        self.assertIn(f'- **續跑的對象**：執行 `{first["run_id"]}`，依據：已封存的報告與執行日誌', md)
        self.assertIn('- **沿用的結果（1 個，本次沒有重新派送；證據留在前次執行，本報告不複製）**：', md)
        self.assertIn(f'  - `R1`：前次紀錄 `{was["R1"]["id"]}`', md)
        self.assertIn('- **本次重跑或重新檢查的案例（2 個）**：', md)
        self.assertIn('  - `R3`：not dispatched in the earlier run', md)
        self.assertNotIn('resume', first)
        self.assertNotIn('## 續跑', (self.work / 'first' / 'report.md').read_text(encoding='utf-8'))

    def test_what_the_earlier_run_left_of_its_environment_is_looked_for_before_anything_starts(self):
        m = three_reads()
        self.main(m, 'first')
        order = []

        def clear(project):
            order.append(('clear', project))
            return 'removed'
        base, _ = scripted.prepare_with(scripted.World(attempt=DENIED))

        def prepare(project):
            order.append(('prepare', project))
            return base(project)
        code, err, _, _ = self.main(m, 'second', resume='first', clear=clear, prepare=prepare)
        self.assertEqual(code, 0, err)
        self.assertEqual([o[0] for o in order], ['clear', 'prepare'])
        self.assertEqual(order[0][1], m['target']['project'])
        doc, _ = self.report('second')
        self.assertEqual(doc['resume']['previous_environment'], 'removed')
        self.assertIn('- **前次執行的環境**：有殘留，已移除並查證', (self.work / 'second' / 'report.md').read_text(encoding='utf-8'))
        self.assertIn('its environment: removed', err)

    def test_a_run_whose_cases_were_all_judged_sends_nothing_when_resumed(self):
        m = three_reads()
        self.main(m, 'first')
        code, _, world, _ = self.main(m, 'second', resume='first')
        doc, by_id = self.report('second')
        self.assertEqual((code, doc['status'], doc['limits']['requests']), (0, 'completed', 0))
        self.assertEqual(world.http_calls, [])
        self.assertEqual(len(doc['resume']['carried']), 3)
        self.assertEqual(doc['resume']['rerun'], [])

    def test_a_case_without_a_definite_result_runs_again(self):
        m = three_reads()
        self.main(m, 'first', scripted.World(attempt=DENIED, http_error=e1.transport.RequestFailed('connection reset')))
        first, was = self.report('first')
        self.assertEqual({e['result'] for e in was.values()}, {'error'})
        per_case = self.requests_of_one_case(m)
        _, _, world, _ = self.main(m, 'second', resume='first')
        doc, by_id = self.report('second')
        self.assertEqual([e['result'] for e in by_id.values()], ['passed'] * 3)
        self.assertEqual(len(world.http_calls), 3 * per_case)
        self.assertEqual(doc['resume']['carried'], [])
        self.assertEqual({r['reason'] for r in doc['resume']['rerun']}, {'no definite result in the earlier run (error)'})

    def test_a_failed_case_is_carried_with_its_finding_and_the_evidence_is_said_to_be_elsewhere(self):
        m = three_reads()
        self.main(m, 'first', scripted.World(attempt=LEAKED))
        first, was = self.report('first')
        self.assertEqual(len(first['findings']), 1)
        _, _, world, _ = self.main(m, 'second', scripted.World(attempt=LEAKED), resume='first')
        doc, by_id = self.report('second')
        self.assertEqual(world.http_calls, [])
        self.assertEqual([e['result'] for e in by_id.values()], ['failed'] * 3)
        finding = doc['findings'][0]
        self.assertEqual((finding['fingerprint'], finding['status']), (first['findings'][0]['fingerprint'], first['findings'][0]['status']))
        self.assertEqual(finding['execution_record_ids'], [e['id'] for e in by_id.values()])
        package = {i['item']: i for i in doc['evidence_package']}
        self.assertEqual(package['reproduction_steps']['status'], 'missing')  # not counted as held on trust
        self.assertIn('carried', package['reproduction_steps']['note'])
        self.assertEqual(package['requests_and_responses']['status'], 'missing')  # this run made no request

    def judged_then_resumed_under(self, authorization, write='UPDATE-other-tenant'):
        """U1 (a write) judged and two reads not, then the same plan resumed under another authorization."""
        m = cases((write, 'U1', {}), ('READ-other-tenant', 'R2', {}), ('READ-other-tenant', 'R3', {}))
        per_case = self.requests_of_one_case(cases((write, 'U1', {})))
        self.main(m, 'first', signals_at=(per_case + 1, 1))  # aborted at the start of R2
        _, was = self.report('first')
        self.assertEqual(was['U1']['result'], 'passed')
        code, err, _, _ = self.main({**m, 'authorization': test_scan.authorized(m['target']['project'], authorization)},
                                    'second', resume='first')
        self.assertEqual(code, 0, err)
        return self.report('second')

    def test_a_case_this_run_does_not_let_run_is_not_carried_over(self):
        # 〈定義：續跑〉: this run's preflight comes first; the authorization is no input of the job
        no_patch = {**test_scan.AUTHORIZATION, 'operations': [{'resource': 'documents', 'methods': ['GET']},
                                                              {'resource': 'announcements', 'methods': ['GET']}]}
        doc, by_id = self.judged_then_resumed_under(no_patch)
        self.assertEqual(by_id['U1']['result'], 'blocked')
        self.assertIn("PATCH on 'documents' is not in the test authorization", by_id['U1']['error'])
        self.assertNotIn('carried_from', by_id['U1'])
        self.assertEqual(doc['resume']['carried'], [])
        rerun = {r['test_id']: r['reason'] for r in doc['resume']['rerun']}
        self.assertIn('not carried over: this run does not let it run (blocked:', rerun['U1'])
        self.assertIn('the earlier run had it passed', rerun['U1'])

    def test_a_carried_case_names_the_approval_this_run_lets_it_run_under(self):
        # the earlier run deleted under APR-DELETE; this run's authorization has the same approval under another id
        renamed = {**test_scan.AUTHORIZATION, 'extra_approvals': [{**test_scan.DELETE_APPROVAL, 'approval_id': 'APR-DELETE-2'}]}
        doc, by_id = self.judged_then_resumed_under(renamed, write='DELETE-other-tenant')  # report() validated it
        self.assertEqual((by_id['U1']['result'], by_id['U1']['approval_id']), ('passed', 'APR-DELETE-2'))
        self.assertIn('carried_from', by_id['U1'])

    def test_a_test_the_earlier_run_did_not_have_is_run(self):
        m = three_reads()
        self.main(m, 'first')
        more = json.loads(json.dumps(m))
        more['tests'].append(dict(m['tests'][0], test_id='R4'))
        per_case = self.requests_of_one_case(m)
        code, err, world, _ = self.main(more, 'second', resume='first')
        self.assertEqual(code, 0, err)
        doc, by_id = self.report('second')
        self.assertEqual(len(world.http_calls), per_case)
        self.assertEqual(doc['resume']['rerun'], [{'test_id': 'R4', 'reason': 'not in the earlier run'}])
        self.assertEqual(by_id['R4']['result'], 'passed')

    def test_a_resumed_run_can_be_resumed_and_names_the_run_before_it(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 1))
        self.main(m, 'second', resume='first', signals_at=(per_case + 1, 1))  # R1 carried, R2 judged, R3 in flight
        second, was = self.report('second')
        self.assertEqual([was[t]['result'] for t in ('R1', 'R2', 'R3')], ['passed', 'passed', 'error'])
        _, _, world, _ = self.main(m, 'third', resume='second')
        doc, by_id = self.report('third')
        self.assertEqual(doc['status'], 'completed')
        self.assertEqual(len(world.http_calls), per_case)
        self.assertEqual({by_id[t]['carried_from']['run_id'] for t in ('R1', 'R2')}, {second['run_id']})
        self.assertEqual(by_id['R1']['carried_from']['execution_digest'], scan._digest(was['R1']))

    # --- resuming after a forced stop: the journal is all there is -------------------------------------------

    def test_a_forced_stop_leaves_a_journal_that_says_which_case_was_sent_without_a_result(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        code, err, _, lifecycle = self.main(m, 'first', signals_at=(per_case + 1, 2))  # twice, at the start of R2
        self.assertEqual(code, 3)
        self.assertIn('--resume', err)
        self.assertEqual(sorted(p.name for p in (self.work / 'first').iterdir()), ['journal.jsonl'])
        self.assertEqual([(e['kind'], e.get('test_id')) for e in self.entries('first')],
                         [('run', None), ('dispatched', 'R1'), ('completed', 'R1'), ('dispatched', 'R2')])
        self.assertEqual(lifecycle.calls, ['destroy'])

    def test_resuming_a_forced_stop_carries_the_judged_case_and_runs_the_unfinished_one_again(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        earlier = self.entries('first')
        code, err, world, _ = self.main(m, 'second', resume='first')
        self.assertEqual(code, 0, err)
        self.assertIn('1 cases have a recorded result, 1 were sent without one (R2)', err)
        doc, by_id = self.report('second')
        self.assertEqual(doc['status'], 'completed')
        self.assertEqual(len(world.http_calls), 2 * per_case)  # R1 is not sent again
        resume = doc['resume']
        self.assertEqual((resume['source'], resume['report_digest']), ('journal', None))
        self.assertEqual(resume['previous_run_id'], earlier[0]['run_id'])
        self.assertEqual([c['test_id'] for c in resume['carried']], ['R1'])
        self.assertEqual(by_id['R1']['carried_from']['execution_digest'], scan._digest(earlier[2]['execution']))
        self.assertEqual(resume['rerun'], [
            {'test_id': 'R2', 'reason': 'unfinished in the earlier run: dispatched without a recorded result'},
            {'test_id': 'R3', 'reason': 'not dispatched in the earlier run'}])
        self.assertIn('依據：執行日誌（前次執行被強制中斷，沒有報告）', (self.work / 'second' / 'report.md').read_text(encoding='utf-8'))
        # once after the forced stop, to see what was left of its stack (#118), and once before the resume
        self.assertEqual(self.cleared, [m['target']['project']] * 2)

    def test_a_process_killed_while_writing_an_entry_leaves_that_case_without_a_result(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        path = self.work / 'first' / journal.FILE
        whole = path.read_text(encoding='utf-8')
        path.write_text(whole + '{"n": 5, "kind": "completed", "test_id": "R2", "execu', encoding='utf-8')  # torn
        _, _, world, _ = self.main(m, 'second', resume='first')
        doc, _ = self.report('second')
        self.assertEqual([c['test_id'] for c in doc['resume']['carried']], ['R1'])
        self.assertEqual(len(world.http_calls), 2 * per_case)

    # --- when the two runs differ, nothing is carried and nothing is started -----------------------------------

    def refused(self, manifest, expect, resume='first', **patches):
        prepared = []

        def prepare(project):
            prepared.append(project)
            raise AssertionError('the environment must not be prepared')
        with mock.patch.multiple(scan, **patches) if patches else mock.patch.object(scan, 'SOURCE_ID', scan.SOURCE_ID):
            code, err, world, _ = self.main(manifest, 'second', resume=resume, prepare=prepare)
        self.assertEqual(code, 0, err)  # a report says why
        doc, by_id = self.report('second')
        self.assertEqual(doc['status'], 'blocked')
        self.assertIn('resume refused', doc['status_reason'])
        self.assertIn(expect, doc['status_reason'])
        self.assertTrue(any(expect in x for x in doc['resume']['refused']), doc['resume'])
        self.assertEqual((doc['resume']['carried'], doc['resume']['rerun']), ([], []))
        self.assertEqual({e['result'] for e in by_id.values()}, {'blocked'})
        self.assertFalse(any('carried_from' in e for e in by_id.values()))
        self.assertEqual((prepared, world.http_calls), ([], []))
        self.assertNotIn('environment', doc)
        md = (self.work / 'second' / 'report.md').read_text(encoding='utf-8')
        self.assertIn('- **拒絕續跑**：兩次執行的下列項目不同，沒有沿用任何結果，也沒有啟動環境：', md)
        return doc

    def test_another_commit_refuses_the_resume(self):
        m = three_reads()
        self.main(m, 'first')
        self.refused({**m, 'commit': 'test-commit-0002'}, 'commit differs')

    def test_another_toolkit_version_refuses_the_resume(self):
        m = three_reads()
        self.main(m, 'first')
        with mock.patch.object(toolkit, '__version__', '9.9.9'):
            self.refused(m, 'toolkit_version differs')

    def test_another_support_matrix_or_build_recipe_refuses_the_resume(self):
        m = three_reads()
        self.main(m, 'first')
        real = scan._file_digest
        for name, changed in (('support_matrix', e1.SUPPORT_MATRIX), ('build_recipe', Path(m['target']['project']) / e1.RECIPE_FILE)):
            with self.subTest(name=name):
                other = self.work / 'second'
                if other.exists():
                    for f in other.iterdir():
                        os.chmod(f, 0o644)
                        f.unlink()
                    other.rmdir()
                self.refused(m, f'{name} differs',
                             _file_digest=lambda path: 'sha256:' + 'e' * 64 if Path(path) == changed else real(path))

    def test_another_confirmation_list_refuses_the_resume(self):
        m = three_reads()
        self.main(m, 'first')
        entries = self.entries('first')
        path = self.work / 'first' / journal.FILE
        # the earlier run rested on another list: rewrite its journal the way that run would have written it
        head = dict(entries[0], inputs={**entries[0]['inputs'], 'confirmation_list': {'list_version': 1, 'digest': 'sha256:' + 'c' * 64}})
        os.chmod(self.work / 'first' / 'seal.json', 0o644)
        for name in ('report.json', 'report.md', 'seal.json'):
            os.chmod(self.work / 'first' / name, 0o644)
            (self.work / 'first' / name).unlink()
        os.chmod(path, 0o644)
        path.unlink()
        log = journal.Journal(self.work / 'first', scan_cli.journal_key(m))  # as the run itself writes it
        for e in [head] + entries[1:]:
            log.write(e['kind'], **{k: v for k, v in e.items() if k not in ('n', 'previous', 'kind', 'at', 'mac')})
        log.close()
        self.refused(m, 'confirmation_list differs')

    def test_a_test_whose_definition_changed_refuses_the_resume(self):
        m = three_reads()
        self.main(m, 'first')
        changed = json.loads(json.dumps(m))
        changed['tests'][1]['limits'] = {'timeout_seconds': 3}
        doc = self.refused(changed, 'test R2 is not the test the earlier run had under that name')
        self.assertEqual(len(doc['resume']['refused']), 1)

    def test_resume_refuses_when_earlier_run_had_extra_input_keys(self):
        # P0-B: _resume_differences must compare keys present in resume.inputs even when absent in state.inputs
        m = three_reads()
        self.main(m, 'first')
        entries = self.entries('first')
        path = self.work / 'first' / journal.FILE
        head = dict(entries[0], inputs={**entries[0]['inputs'], 'candidate_declarations': 'sha256:' + 'a' * 64})
        for name in ('report.json', 'report.md', 'seal.json'):
            os.chmod(self.work / 'first' / name, 0o644)
            (self.work / 'first' / name).unlink()
        os.chmod(path, 0o644)
        path.unlink()
        log = journal.Journal(self.work / 'first', scan_cli.journal_key(m))  # as the run itself writes it
        for e in [head] + entries[1:]:
            log.write(e['kind'], **{k: v for k, v in e.items() if k not in ('n', 'previous', 'kind', 'at', 'mac')})
        log.close()
        self.refused(m, 'candidate_declarations differs')

    def test_resuming_a_candidate_sourced_test_preserves_candidate_provenance(self):
        # P0-B: _carry() must copy candidate metadata onto carried ExecutionRecords so report.validate() succeeds
        import io as _io
        from toolkit import control, declaration_decisions as decisions
        from toolkit.tests.test_declaration_decisions import NOW, PROJECT, sealed_report
        from toolkit.tests.test_scripted_run import cases
        seed = self.work / 'seed'
        seed.mkdir()
        sealed_report(str(seed))
        proposals = seed / 'report' / 'candidate-declarations.json'
        record_path = seed / 'control' / 'declaration-decisions.json'
        file = json.loads(proposals.read_text(encoding='utf-8'))
        group_id = file['groups'][0]['group_id']
        entry = file['groups'][0]['declarations'][0]
        cand_id = entry['declaration']['test_id']
        code = decisions.main(
            ['accept', '--proposals', str(proposals), '--record', str(record_path), '--project', str(PROJECT),
             '--manifest', str(seed / 'manifest.json'), '--confirmer', 'alice', '--reason', 'needed', '--declaration', cand_id, '--new'],
            _io.StringIO(), now=NOW)
        self.assertEqual(code, 0)
        m = cases(('READ-other-tenant', 'EXTRA-read', {}))
        m['tests'] = [{**entry['declaration'], 'candidate_group': group_id}, *m['tests']]
        m['candidate_declarations'] = {'path': str(proposals), 'digest': control.file_digest(proposals)}
        m['declaration_decisions'] = {'path': str(record_path), 'digest': control.file_digest(record_path)}
        self.assertEqual(self.main(m, 'first')[0], 0)
        code, err, _, _ = self.main(json.loads(json.dumps(m)), 'second', resume='first')
        self.assertEqual(code, 0, err)
        _, by_id = self.report('second')
        self.assertIn('carried_from', by_id[cand_id])
        self.assertIn('candidate', by_id[cand_id])

    def test_changed_toolkit_build_digest_refuses_resume_even_with_same_version(self):
        # P1-1: judging/rule code change must invalidate resume even when toolkit.__version__ stays '0.1.0a0'
        import toolkit
        m = three_reads()
        self.assertEqual(self.main(m, 'first')[0], 0)
        with mock.patch.object(toolkit, 'build_digest', return_value='sha256:' + 'f' * 64):
            self.refused(m, 'toolkit_build differs')

    # --- what cannot be relied on is not resumed from: nothing is started, nothing is written ----------------

    def not_started(self, manifest, expect, resume='first', clear=None):
        prepared = []

        def prepare(project):
            prepared.append(project)
            raise AssertionError('the environment must not be prepared')
        code, err, _, _ = self.main(manifest, 'second', resume=resume, prepare=prepare, clear=clear)
        self.assertEqual(code, 2)
        self.assertIn('not started: cannot resume', err)
        self.assertIn(expect, err)
        self.assertEqual(prepared, [])
        second = self.work / 'second'
        self.assertEqual(sorted(p.name for p in second.iterdir()) if second.exists() else [], [])

    def test_a_directory_without_a_journal_is_not_resumed_from(self):
        (self.work / 'first').mkdir()
        self.not_started(three_reads(), 'journal.jsonl cannot be read')

    def test_a_journal_that_was_changed_is_not_resumed_from(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        path = self.work / 'first' / journal.FILE
        lines = path.read_text(encoding='utf-8').split('\n')
        for change in (lambda ls: [ls[0], ls[1].replace('R1', 'R3'), *ls[2:]],   # an entry rewritten
                       lambda ls: [ls[0], *ls[2:]],                             # an entry dropped
                       lambda ls: [ls[0], ls[2], ls[1], *ls[3:]],               # two entries swapped
                       lambda ls: [ls[0], ls[1], ls[2].replace('"passed"', '"failed"'), *ls[3:]]):
            with self.subTest(change=change):
                path.write_text('\n'.join(change(lines)), encoding='utf-8')
                self.not_started(m, 'does not follow the entry before it')

    def test_a_report_that_no_longer_matches_its_seal_is_not_resumed_from(self):
        m = three_reads()
        self.main(m, 'first')
        for name in ('report.json', journal.FILE):
            with self.subTest(name=name):
                path = self.work / 'first' / name
                kept = path.read_bytes()
                os.chmod(path, 0o644)
                path.write_bytes(kept + (b'\n' if name == 'report.json' else b''))
                if name == journal.FILE:  # one more entry that follows the chain, added after the seal
                    entries = self.entries('first')
                    path.write_text(path.read_text(encoding='utf-8') + json.dumps(
                        {'n': len(entries) + 1, 'previous': journal._digest(path.read_text(encoding='utf-8').split('\n')[-2]),
                         'kind': 'completed'}) + '\n', encoding='utf-8')
                self.not_started(m, 'does not match its seal')
                path.write_bytes(kept)

    def test_a_seal_that_covers_nothing_or_is_not_a_seal_refuses_the_resume_and_does_not_raise(self):
        # #122: the seal does not decide what it covers, and a seal of the wrong shape is a refusal, not a crash
        m = three_reads()
        self.main(m, 'first')
        seal = self.work / 'first' / 'seal.json'
        kept = seal.read_bytes()
        os.chmod(seal, 0o644)
        for name, text in (('empty list', json.dumps({'files': {}})), ('a list', json.dumps({'files': []})),
                           ('null', json.dumps({'files': None})), ('not json', 'x')):
            with self.subTest(name):
                seal.write_text(text, encoding='utf-8')
                self.not_started(m, 'does not match its seal')
        seal.write_bytes(kept)

    # --- the control zone's key (#212) ---------------------------------------------------------------------

    def forge(self, out, change):
        return rechain(self.work / out / journal.FILE, change)

    def test_a_journal_forged_with_its_digests_recomputed_is_not_resumed_from(self):
        """A forced stop leaves a journal alone; a failed case is turned into a passed one and the chain made whole
        again. The run would carry the forged result if the journal were taken on its digests."""
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))

        def turned(entry):  # the judged result turned the other way, as one who wanted the other verdict would
            if entry['kind'] == 'completed':
                entry['execution']['result'] = 'failed' if entry['execution']['result'] == 'passed' else 'passed'
        self.forge('first', turned)
        self.not_started(m, 'is not authenticated by the key of this control zone')

    def test_a_report_and_seal_rewritten_together_are_not_resumed_from(self):
        """After a finished run the seal names each file's digest; changing a file and its digest in the seal is
        noticed by the seal's own code."""
        m = three_reads()
        self.main(m, 'first')
        seal = self.work / 'first' / 'seal.json'
        doc = json.loads(seal.read_text(encoding='utf-8'))
        report_path = self.work / 'first' / 'report.json'
        os.chmod(report_path, 0o644)
        report_path.write_bytes(report_path.read_bytes() + b'\n')
        from toolkit import control
        doc['files']['report.json'] = control.file_digest(report_path)
        os.chmod(seal, 0o644)
        seal.write_text(json.dumps(doc), encoding='utf-8')
        self.not_started(m, 'does not match its seal')
        doc.pop('mac')
        seal.write_text(json.dumps(doc), encoding='utf-8')
        self.not_started(m, 'does not match its seal')

    def test_a_seal_no_code_can_be_made_for_refuses_the_resume_and_does_not_raise(self):
        """Rule 22: a seal holding a lone surrogate escape (valid JSON, not UTF-8) and a code: a refusal, exit 2."""
        m = three_reads()
        self.main(m, 'first')
        seal = self.work / 'first' / 'seal.json'
        doc = json.loads(seal.read_text(encoding='utf-8'))
        doc['sealed_at'] = '\ud800'
        os.chmod(seal, 0o644)
        seal.write_text(json.dumps(doc), encoding='ascii')
        self.not_started(m, 'does not match its seal')

    def test_a_run_of_another_control_zone_is_not_resumed_from(self):
        from toolkit.tests.test_scan import project_salt
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        other = dict(m, secret_salt=project_salt(Path(m['target']['project']), 'another-control-zone-salt-0123456789'))
        self.not_started(other, 'is not authenticated by the key of this control zone')

    def test_a_run_whose_manifest_names_no_secret_salt_cannot_be_resumed(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        bare = {k: v for k, v in m.items() if k != 'secret_salt'}
        self.not_started(bare, 'secret_salt')

    def test_a_journal_written_before_it_had_codes_is_not_resumed_from(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        self.forge('first', lambda entry: entry.pop('mac'))
        self.not_started(m, 'is not authenticated by the key of this control zone')

    def test_a_journal_with_its_codes_is_resumed_from(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        self.assertTrue(all(e['mac'].startswith('hmac-sha256:') for e in self.entries('first')))
        code, err, _, _ = self.main(m, 'second', resume='first')
        self.assertEqual(code, 0, err)
        self.assertIn('resuming run', err)

    def test_a_run_blocked_before_its_tests_has_nothing_to_resume(self):
        m = three_reads()
        blocked = {k: v for k, v in m.items() if k != 'limits'}
        self.assertEqual(self.main(blocked, 'first')[0], 0)
        self.not_started(m, 'does not record a run that got as far as its tests')

    def test_a_run_that_may_still_be_going_is_not_resumed(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        path = self.work / 'first' / journal.FILE
        entries = self.entries('first')
        path.unlink()
        log = journal.Journal(self.work / 'first', scan_cli.journal_key(m))  # as the run itself writes it
        for e in [dict(entries[0], pid=os.getppid())] + entries[1:]:  # a process that is there
            log.write(e['kind'], **{k: v for k, v in e.items() if k not in ('n', 'previous', 'kind', 'at', 'mac')})
        log.close()
        self.not_started(m, 'is still there')

    def test_an_environment_of_the_earlier_run_that_cannot_be_removed_stops_the_resume(self):
        m = three_reads()
        self.main(m, 'first')

        def clear(project):
            raise RuntimeError('container supabase_db_maz-object-authz-vulnerable')
        self.not_started(m, 'could not be removed: container supabase_db_maz-object-authz-vulnerable', clear=clear)

    def test_the_output_directory_cannot_be_the_one_resumed_from(self):
        m = three_reads()
        per_case = self.requests_of_one_case(m)
        self.main(m, 'first', signals_at=(per_case + 1, 2))
        self.cleared.clear()  # the forced stop's own check of what its stack left (#118)
        code, err, _, _ = self.main(m, 'first', resume='first')
        self.assertEqual(code, 2)
        self.assertIn('already holds journal.jsonl', err)
        self.assertEqual(self.cleared, [])  # refused before anything of the earlier run was touched


class TheJournal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)

    def written(self, *entries):
        log = journal.Journal(self.work)
        for kind, fields in entries:
            log.write(kind, **fields)
        log.close()
        return self.work / journal.FILE

    def test_entries_come_back_in_order_each_naming_the_one_before(self):
        self.written(('run', {'run_id': 'r'}), ('dispatched', {'test_id': 'T'}), ('completed', {'test_id': 'T', 'x': '中文'}))
        entries, problem = journal.read(self.work)
        self.assertIsNone(problem)
        self.assertEqual([(e['n'], e['kind']) for e in entries], [(1, 'run'), (2, 'dispatched'), (3, 'completed')])
        self.assertEqual(entries[0]['previous'], journal.START)
        self.assertEqual(entries[2]['x'], '中文')
        self.assertEqual(len({e['previous'] for e in entries}), 3)

    def test_an_entry_is_on_disk_when_write_returns(self):
        log = journal.Journal(self.work)
        log.write('run', run_id='r')
        entries, _ = journal.read(self.work)  # read while the journal is still open
        self.assertEqual([e['kind'] for e in entries], ['run'])
        log.close()

    def test_a_journal_is_never_written_over(self):
        self.written(('run', {}))
        with self.assertRaises(FileExistsError):
            journal.Journal(self.work)

    def test_a_last_line_that_is_not_whole_is_left_out(self):
        path = self.written(('run', {}), ('dispatched', {'test_id': 'T'}))
        path.write_text(path.read_text(encoding='utf-8') + '{"n": 3, "kind": "comp', encoding='utf-8')
        entries, problem = journal.read(self.work)
        self.assertIsNone(problem)
        self.assertEqual(len(entries), 2)

    def test_a_changed_dropped_or_added_entry_is_noticed(self):
        path = self.written(('run', {}), ('dispatched', {'test_id': 'T'}), ('completed', {'test_id': 'T'}))
        lines = path.read_text(encoding='utf-8').split('\n')
        for changed in ([lines[0].replace('run', 'ran'), *lines[1:]], [lines[0], *lines[2:]], ['not json', *lines[1:]],
                        [*lines[:3], json.dumps({'n': 4, 'previous': journal.START, 'kind': 'completed'}), ''],
                        ['[]', *lines[1:]]):
            with self.subTest(changed=changed[:1]):
                path.write_text('\n'.join(changed), encoding='utf-8')
                self.assertEqual(journal.read(self.work)[0], None)
                self.assertTrue(journal.read(self.work)[1])

    # --- the control zone's key (#212) ---------------------------------------------------------------------

    KEY = journal.key_from_salt(b'a control-zone salt of 32 bytes!')

    def keyed(self, *entries, key=None):
        log = journal.Journal(self.work, key=key or self.KEY)
        for kind, fields in entries:
            log.write(kind, **fields)
        log.close()
        return self.work / journal.FILE

    def test_a_journal_written_with_the_key_reads_back_with_it(self):
        self.keyed(('run', {'run_id': 'r'}), ('completed', {'test_id': 'T', 'x': '中文', 'f': 0.5}))
        entries, problem = journal.read(self.work, key=self.KEY)
        self.assertIsNone(problem)
        self.assertEqual([e['kind'] for e in entries], ['run', 'completed'])
        self.assertEqual(entries[1]['x'], '中文')

    def test_a_chain_of_digests_recomputed_without_the_key_is_refused(self):
        """Whoever can write the output directory can rewrite a result and every digest after it; without the key
        the codes of the entries cannot follow."""
        path = self.keyed(('run', {'run_id': 'r'}), ('completed', {'test_id': 'T', 'result': 'failed'}))
        kept = path.read_text(encoding='utf-8')

        def passed(entry):
            if entry['kind'] == 'completed':
                entry['result'] = 'passed'
        rechain(path, passed)
        self.assertIsNone(journal.read(self.work)[1])  # the chain itself holds: only the key tells
        entries, problem = journal.read(self.work, key=self.KEY)
        self.assertIsNone(entries)
        self.assertIn('line 2 is not authenticated', problem)
        path.write_text(kept, encoding='utf-8')
        rechain(path, lambda entry: entry.pop('mac'))  # the same entries, with the codes left out
        entries, problem = journal.read(self.work, key=self.KEY)
        self.assertIsNone(entries)
        self.assertIn('line 1 is not authenticated', problem)

    def test_a_code_that_is_not_text_or_an_entry_no_code_can_be_made_for_is_refused_not_raised(self):
        """Rule 22: forged shapes of an entry. A lone surrogate (a \\ud800 escape) is valid JSON text that UTF-8
        cannot encode; it, a code that is a number, and an empty code all fail the check without an exception."""
        for change in (lambda e: e.update(mac=5), lambda e: e.update(mac=''), lambda e: e.update(mac=None),
                       lambda e: e.update(note='\ud800'), lambda e: e.update(mac='\udfff')):
            with self.subTest(change=change):
                path = self.keyed(('run', {'run_id': 'r'}))
                try:
                    rechain(path, change)
                    entries, problem = journal.read(self.work, key=self.KEY)
                    self.assertIsNone(entries)
                    self.assertIn('line 1 is not authenticated', problem)
                finally:
                    path.unlink()

    def test_a_journal_of_another_control_zone_or_written_without_a_key_is_refused(self):
        self.keyed(('run', {'run_id': 'r'}), key=journal.key_from_salt(b'another control zone, other salt'))
        self.assertIn('not authenticated', journal.read(self.work, key=self.KEY)[1])
        (self.work / journal.FILE).unlink()
        self.written(('run', {'run_id': 'r'}))  # as before #212: no key
        self.assertIn('not authenticated', journal.read(self.work, key=self.KEY)[1])
        self.assertIsNone(journal.read(self.work)[1])  # read without a key, the chain is all there is to check

    def test_the_key_is_not_the_salt_and_depends_on_it(self):
        salt = b'a control-zone salt of 32 bytes!'
        self.assertNotEqual(journal.key_from_salt(salt), salt)
        self.assertNotEqual(journal.key_from_salt(salt), journal.key_from_salt(salt + b'x'))
        self.assertEqual(journal.key_from_salt(salt), journal.key_from_salt(salt))

    def test_a_missing_journal_is_a_problem_not_an_empty_one(self):
        entries, problem = journal.read(self.work)
        self.assertIsNone(entries)
        self.assertIn('cannot be read', problem)


if __name__ == '__main__':
    unittest.main()
