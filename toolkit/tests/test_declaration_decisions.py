"""The confirmation record of candidate test declarations (〈定義：候選測試宣告的確認紀錄〉, #193; TK-HRV-003,
TK-THR-004): through the command line of the tool, over the sealed report directory of a scripted run."""
import copy
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from toolkit import adapters, control, declaration_decisions as decisions, scan, scan_cli
from toolkit.tests import scripted
from toolkit.tests.test_candidate_declarations import sample_map
from toolkit.tests.test_e1 import SAMPLES
from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded
from toolkit.tests.test_scan_cli import resealed
from toolkit.tests.test_scripted_run import cases

REPO = Path(__file__).resolve().parents[2]
PROJECT = SAMPLES / 'vulnerable'
NOW = '2026-12-12T04:00:00Z'


def sealed_report(directory):
    """A report directory with a candidate declarations file of four declarations, as the command line writes it."""
    work = Path(directory)
    (work / 'manifest.json').write_text(json.dumps(cases(('READ-other-tenant', 'TENANT-READ', {}))), encoding='utf-8')
    adapter = adapters.Replay(recorded(documents=blocks(output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'}))))
    prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])), declaration_map=sample_map())
    run = scan.run
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(scan, 'run', lambda *a, **k: run(*a, **{**k, 'model': adapter})):
        code = scan_cli.main(['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report')], out, err,
                             prepare=prepare, clear=lambda project: 'absent')
    assert (code, err.getvalue()) == (0, ''), err.getvalue()
    return work / 'report'


class Decisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.made = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.made.cleanup)
        sealed_report(cls.made.name)

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.work = Path(d.name)
        shutil.copytree(Path(self.made.name) / 'report', self.work / 'report')
        self.manifest = self.work / 'manifest.json'  # the run's, in the control zone: its salt keys the seal (#218)
        shutil.copy(Path(self.made.name) / 'manifest.json', self.manifest)
        self.proposals = self.work / 'report' / 'candidate-declarations.json'
        self.record = self.work / 'control' / 'declaration-decisions.json'
        self.doc = json.loads(self.proposals.read_text(encoding='utf-8'))
        self.group = self.doc['groups'][0]
        self.ids = [e['declaration']['test_id'] for e in self.group['declarations']]
        self.assertEqual(len(self.ids), 4)

    def run_tool(self, action, *ids, reason='the read case is the path the candidate claims', confirmer='alice',
                 new=False, record=None, proposals=None, project=PROJECT, manifest=None):
        """(exit status, standard output, standard error) of the tool."""
        out, err = io.StringIO(), io.StringIO()
        argv = [action, '--proposals', str(proposals or self.proposals), '--record', str(record or self.record),
                '--project', str(project), '--manifest', str(manifest or self.manifest)]
        if action not in ('list', 'export'):
            argv += [x for t in ids for x in ('--declaration', t)] + ['--confirmer', confirmer, '--reason', reason]
            argv += ['--new'] if new else []
        code = decisions.main(argv, out, err, now=NOW)
        return code, out.getvalue(), err.getvalue()

    def refused(self, expect, *args, **options):
        """The tool wrote nothing and said why."""
        before = self.record.read_bytes() if self.record.exists() else None
        code, out, err = self.run_tool(*args, **options)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('nothing was written', err)
        self.assertIn(expect, err)
        self.assertEqual(self.record.read_bytes() if self.record.exists() else None, before)
        self.assertEqual(list(self.record.parent.glob('*.partial')) if self.record.parent.exists() else [], [])

    def stored(self):
        record = json.loads(self.record.read_text(encoding='utf-8'))
        self.assertEqual(decisions.validate(record), [])
        return record

    def held(self, test_id):
        entry = next(e for e in self.group['declarations'] if e['declaration']['test_id'] == test_id)
        return decisions.last(self.stored(), self.doc['commit'], self.group['group_id'], entry['digest'])

    def test_an_acceptance_is_written_with_what_binds_it_and_its_digest_is_printed(self):
        code, out, err = self.run_tool('accept', self.ids[0], new=True)
        self.assertEqual((code, err), (0, ''))
        entry = self.group['declarations'][0]
        self.assertEqual(self.stored(), {'schema_version': '1', 'decisions': [
            {'decision': 'accept', 'confirmer': 'alice', 'decided_at': NOW,
             'reason': 'the read case is the path the candidate claims', 'commit': self.doc['commit'],
             'group_id': self.group['group_id'], 'declaration_digest': control.json_digest(entry['declaration'])}]})
        # the digest printed is the one a ScanManifest references the record by
        self.assertIn(f'confirmation record {self.record}: {control.file_digest(self.record)}', out)
        self.assertEqual(control.read(self.record, control.file_digest(self.record), PROJECT), self.stored())

    def test_a_rejection_is_written_the_same_way(self):
        code, _, _ = self.run_tool('reject', self.ids[1], self.ids[2], reason='the delete case is not wanted here', new=True)
        self.assertEqual(code, 0)
        self.assertEqual([(d['decision'], d['reason']) for d in self.stored()['decisions']],
                         [('reject', 'the delete case is not wanted here')] * 2)
        self.assertEqual(self.held(self.ids[1])['decision'], 'reject')
        self.assertIsNone(self.held(self.ids[0]))  # a declaration nobody decided on has no decision

    def test_the_record_only_grows_and_the_last_decision_holds(self):
        self.run_tool('accept', self.ids[0], new=True)
        first = self.stored()['decisions']
        self.assertEqual(self.run_tool('reject', self.ids[0], reason='on reflection, not this one', confirmer='bob')[0], 0)
        self.assertEqual(self.stored()['decisions'][:1], first)  # the earlier decision is kept as it was
        self.assertEqual(len(self.stored()['decisions']), 2)
        self.assertEqual((self.held(self.ids[0])['decision'], self.held(self.ids[0])['confirmer']), ('reject', 'bob'))

    def test_a_decision_is_bound_to_the_commit_the_group_and_the_content(self):
        self.run_tool('accept', self.ids[0], new=True)
        record, entry = self.stored(), self.group['declarations'][0]
        commit, group, digest = self.doc['commit'], self.group['group_id'], entry['digest']
        self.assertEqual(decisions.last(record, commit, group, digest)['decision'], 'accept')
        changed = control.json_digest(dict(entry['declaration'], actor_ref='owner'))  # any field changed: another digest
        for other in ((commit[:-1] + ('0' if commit[-1] != '0' else '1'), group, digest), (commit, 'CG-other', digest),
                      (commit, group, changed)):
            with self.subTest(other=other):
                self.assertIsNone(decisions.last(record, *other))

    def test_a_decision_without_a_reason_or_a_confirmer_is_not_written(self):
        for reason in ('', '   '):
            with self.subTest(reason=reason):
                self.refused('a decision needs a reason', 'accept', self.ids[0], reason=reason, new=True)
        self.refused('needs the name of who made it', 'reject', self.ids[0], confirmer=' ', new=True)
        self.assertFalse(self.record.exists())

    def test_a_record_inside_the_source_under_test_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            source = Path(d) / 'project'
            source.mkdir()
            inside = source / 'declaration-decisions.json'
            for action in ('accept', 'list'):
                with self.subTest(action=action):
                    code, _, err = self.run_tool(action, self.ids[0], new=True, record=inside, project=source)
                    self.assertEqual(code, 1)
                    self.assertIn('is inside the sample source', err)
            self.assertFalse(inside.exists())

    def test_a_declaration_whose_content_was_changed_is_refused(self):
        # changed in the file, with the seal left as it was: the directory no longer matches its seal
        self.proposals.chmod(0o644)
        self.proposals.write_text(self.proposals.read_text(encoding='utf-8').replace('same_tenant_non_owner', 'owner'),
                                  encoding='utf-8')
        self.refused('candidate-declarations.json was changed after it was sealed', 'accept', self.ids[0], new=True)

    def test_a_changed_declaration_under_a_seal_made_again_is_refused_by_its_own_digest(self):
        doc = copy.deepcopy(self.doc)
        doc['groups'][0]['declarations'][0]['declaration']['actor_ref'] = 'owner'
        self.reseal(doc)
        self.refused('its content was changed after it was listed', 'accept', self.ids[0], new=True)

    def test_a_file_nested_too_deeply_under_its_seal_is_refused_as_unreadable(self):
        # deeper than Python 3.14 reads on its stack: before transport.loads_bounded it raised RecursionError
        self.reseal('[' * 100000 + ']' * 100000)
        self.refused('cannot be read', 'accept', self.ids[0], new=True)

    def test_a_file_that_does_not_exist_is_refused_as_missing_not_unreadable(self):
        # a seal that does not cover the file, so it is the read that finds the file is not there
        directory = self.proposals.parent
        for name in ('candidate-declarations.json', 'seal.json'):
            (directory / name).chmod(0o644)
        self.proposals.unlink()
        seal = json.loads((directory / 'seal.json').read_text(encoding='utf-8'))
        del seal['files']['candidate-declarations.json']
        (directory / 'seal.json').write_text(json.dumps(self.coded(seal)), encoding='utf-8')
        self.assertEqual(scan_cli.seal_problems(directory, self.key()), [])
        self.refused(f'{self.proposals} does not exist', 'accept', self.ids[0], new=True)

    def test_a_file_without_read_permission_is_refused_as_unreadable_not_missing(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        os.chmod(self.proposals, 0)
        self.addCleanup(os.chmod, self.proposals, 0o444)
        self.refused(f'candidate-declarations.json cannot be read: Permission denied', 'accept', self.ids[0], new=True)
        code, out, err = self.run_tool('accept', self.ids[0], new=True)
        self.assertNotIn('is missing', err)

    def test_a_seal_naming_a_file_no_path_can_hold_is_a_problem_not_a_traceback(self):
        # 〈定義：最低證據包的項目〉 封存: what does not hold is reported as a problem, never as an exception. A name
        # with a NUL is no file of this directory (清單列了不在輸出目錄內的檔名), not a file that cannot be read.
        seal_file = self.proposals.parent / 'seal.json'
        seal_file.chmod(0o644)
        seal = json.loads(seal_file.read_text(encoding='utf-8'))
        seal['files']['a\u0000b'] = 'sha256:' + '0' * 64
        seal_file.write_text(json.dumps(seal), encoding='utf-8')
        self.refused('does not match its seal', 'accept', self.ids[0], new=True)
        code, out, err = self.run_tool('accept', self.ids[0], new=True)
        self.assertIn("'a\\x00b', which is not a file of this directory", err)

    def test_a_seal_nested_too_deeply_is_refused_as_unreadable(self):
        # deeper than Python 3.14 reads on its stack: before the fixed limit it raised RecursionError, a traceback
        seal_file = self.proposals.parent / 'seal.json'
        seal_file.chmod(0o644)
        seal_file.write_text('[' * 100000 + ']' * 100000, encoding='utf-8')
        self.refused('seal.json is missing or unreadable', 'accept', self.ids[0], new=True)

    def reseal(self, doc):
        """Write doc (or the text given) as the candidate declarations file and make the seal again, as someone who
        may write there can."""
        for name in ('candidate-declarations.json', 'seal.json'):
            (self.proposals.parent / name).chmod(0o644)
        self.proposals.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding='utf-8')
        seal_file = self.proposals.parent / 'seal.json'
        seal = json.loads(seal_file.read_text(encoding='utf-8'))
        seal['files']['candidate-declarations.json'] = control.file_digest(self.proposals)
        seal_file.write_text(json.dumps(self.coded(seal)), encoding='utf-8')
        self.assertEqual(scan_cli.seal_problems(self.proposals.parent, self.key()), [])

    def key(self):
        """The key of the seal: the journal key the run's ScanManifest gives."""
        return scan_cli.journal_key(json.loads(self.manifest.read_text(encoding='utf-8')))

    def coded(self, seal):
        """seal with the keyed code the control zone gives it, as a seal the run made over what is there now."""
        from toolkit import journal
        return {**seal, 'mac': journal.mac(self.key(), seal)}

    def test_a_file_and_its_seal_rewritten_without_the_key_decide_nothing(self):
        """#218: one who may write the report directory changes a declaration, puts its digest in the seal and
        drops the seal's code, or leaves the code that no longer fits. Nothing is listed, exported or decided."""
        doc = copy.deepcopy(self.doc)
        doc['groups'][0]['declarations'][0]['declaration']['actor_ref'] = 'owner'
        for code in (False, True):
            resealed(self.proposals.parent, 'candidate-declarations.json', json.dumps(doc).encode(), code=code)
            for action in ('list', 'export', 'accept'):
                with self.subTest(code=code, action=action):
                    self.refused('is not authenticated by the key of this control zone', action, self.ids[0], new=True)

    def test_a_manifest_that_references_no_secret_salt_decides_nothing(self):
        m = json.loads(self.manifest.read_text(encoding='utf-8'))
        del m['secret_salt']
        self.manifest.write_text(json.dumps(m), encoding='utf-8')
        for action in ('list', 'export', 'accept'):
            with self.subTest(action=action):
                self.refused('references no secret salt that can be read', action, self.ids[0], new=True)

    def test_a_file_without_a_seal_or_of_another_name_is_refused(self):
        loose = self.work / 'loose' / 'candidate-declarations.json'
        loose.parent.mkdir()
        shutil.copy(self.proposals, loose)
        self.refused('does not match its seal: seal.json is missing or unreadable', 'accept', self.ids[0], new=True,
                     proposals=loose)
        self.refused('is not a candidate-declarations.json of a report directory', 'accept', self.ids[0], new=True,
                     proposals=self.proposals.parent / 'report.json')

    def test_a_declaration_the_file_does_not_hold_is_refused_and_nothing_of_the_call_is_written(self):
        self.refused('CAND-made-up not in the candidate declarations file', 'accept', self.ids[0], 'CAND-made-up', new=True)
        self.refused('none was named', 'accept', new=True)
        self.refused(f'{self.ids[0]} named more than once', 'accept', self.ids[0], self.ids[0], new=True)
        self.assertFalse(self.record.exists())

    def test_a_group_that_was_not_listed_takes_no_decision(self):
        doc = copy.deepcopy(self.doc)
        doc['groups'][0]['result'] = 'needs_manual'
        self.reseal(doc)
        self.refused('of a group whose result is not listed', 'accept', self.ids[0], new=True)

    def test_a_record_is_started_only_when_asked_and_never_replaced(self):
        self.refused('does not exist', 'accept', self.ids[0])  # no record yet, and --new was not given
        self.assertEqual(self.run_tool('accept', self.ids[0], new=True)[0], 0)
        self.refused('a new record never replaces one', 'accept', self.ids[1], new=True)
        self.assertEqual(len(self.stored()['decisions']), 1)

    def test_a_record_that_is_not_one_is_not_added_to(self):
        self.record.parent.mkdir(parents=True)
        for name, text in (('not JSON', '{'), ('another shape', '{"schema_version": "1", "decisions": [{"decision": "accept"}]}'),
                           ('a decision that is neither', json.dumps({'schema_version': '1', 'decisions': [
                               {'decision': 'maybe', 'confirmer': 'a', 'decided_at': NOW, 'reason': 'r', 'commit': 'c',
                                'group_id': 'g', 'declaration_digest': 'sha256:' + '0' * 64}]})),
                           ('a time that is none', json.dumps({'schema_version': '1', 'decisions': [
                               {'decision': 'accept', 'confirmer': 'a', 'decided_at': 'yesterday', 'reason': 'r', 'commit': 'c',
                                'group_id': 'g', 'declaration_digest': 'sha256:' + '0' * 64}]}))):
            with self.subTest(name):
                self.record.write_text(text, encoding='utf-8')
                self.refused(str(self.record), 'accept', self.ids[0])

    def test_list_shows_each_declaration_and_the_decision_that_holds(self):
        code, out, _ = self.run_tool('list')
        self.assertEqual(code, 0)
        self.assertEqual([line.split('\t')[0] for line in out.splitlines()], self.ids)
        self.assertTrue(all(line.endswith('\tundecided') for line in out.splitlines()))
        self.assertFalse(self.record.exists())  # list writes nothing
        self.run_tool('accept', self.ids[0], new=True)
        self.run_tool('reject', self.ids[3], confirmer='bob')
        lines = self.run_tool('list')[1].splitlines()
        self.assertEqual(lines[0].split('\t'), [self.ids[0], self.group['group_id'], 'cross-user-read-v1',
                                                'same_tenant_non_owner', 'MARK-A-ALICE-PRIVATE', f'accept by alice at {NOW}'])
        self.assertTrue(lines[1].endswith('\tundecided'))
        self.assertTrue(lines[3].endswith(f'\treject by bob at {NOW}'))

    def test_list_refuses_a_record_that_is_there_but_cannot_be_reached(self):
        # 〈定義：JSON 檔的巢狀上限〉: there but cannot be opened is unreadable, not "no decision yet";
        # Path.exists() said False for a record whose directory cannot be searched
        import os
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        self.run_tool('accept', self.ids[0], new=True)
        os.chmod(self.record.parent, 0o600)  # readable, not searchable
        try:
            code, out, err = self.run_tool('list')
        finally:
            os.chmod(self.record.parent, 0o700)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('cannot be read', err)

    def test_a_new_record_is_refused_where_one_is_there_but_cannot_be_reached(self):
        # --new never replaces a record; one that may be there but cannot be reached is not known to be absent
        import os
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        self.run_tool('accept', self.ids[0], new=True)
        before = self.record.read_bytes()
        os.chmod(self.record.parent, 0o600)  # readable, not searchable
        try:
            code, out, err = self.run_tool('accept', self.ids[1], new=True)
        finally:
            os.chmod(self.record.parent, 0o700)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('cannot be read', err)
        self.assertEqual(self.record.read_bytes(), before)

    def test_a_record_path_no_file_can_have_is_refused_not_a_traceback(self):
        # control.present looked with os.stat, which raises ValueError for a NUL, and let it out of the tool
        code, out, err = self.run_tool('accept', self.ids[0], new=True, record=self.work / 'control' / 'r\x00.json')
        self.assertEqual((code, out), (1, ''))
        self.assertIn('nothing was written', err)

    def test_the_script_runs_under_isolated_python(self):
        proc = subprocess.run([sys.executable, '-I', str(REPO / 'toolkit' / 'tools' / 'declaration_decisions.py'), 'accept',
                               '--proposals', str(self.proposals), '--record', str(self.record), '--project', str(PROJECT),
                               '--manifest', str(self.manifest), '--declaration', self.ids[0], '--confirmer', 'alice',
                               '--reason', 'tried by hand', '--new'],
                              capture_output=True, text=True, check=False)
        self.assertEqual((proc.returncode, proc.stderr), (0, ''))
        self.assertIn(control.file_digest(self.record), proc.stdout)
        self.assertRegex(self.stored()['decisions'][0]['decided_at'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')


if __name__ == '__main__':
    unittest.main()
