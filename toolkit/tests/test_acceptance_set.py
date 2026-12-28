"""The maintainer's run and review sheet of the samples' acceptance set (toolkit/tests/acceptance_set.py): the plan
of every run of the ground truth, the sheet a second reviewer reads (TK-VAL-013), and the eight scans and their
evaluation through the command line. No test here needs Docker: the scans are answered from a script."""
import io
import json
import tempfile
import unittest
from pathlib import Path

from toolkit import acceptance, scan_cli
from toolkit.tests import acceptance_set, scripted, test_scan


class ThePlanOfEachRun(unittest.TestCase):
    def setUp(self):
        self.truth = acceptance_set.load()

    def test_every_run_of_the_ground_truth_has_a_plan_that_holds_its_cases(self):
        self.assertEqual(len(self.truth['runs']), 8)
        for run in self.truth['runs']:
            with self.subTest(run=run['run']):
                manifest, self_validation = acceptance_set.manifest_of(run)
                planned = {t['test_id'] for t in manifest['tests']}
                self.assertLessEqual({c['test_id'] for c in run['cases']}, planned)
                self.assertEqual(manifest['target']['project'], str(test_scan.SAMPLES / run['sample_version']))
                self.assertEqual(self_validation, run.get('kind') == 'undeterminable')

    def test_no_run_holds_a_case_the_ground_truth_does_not_judge(self):
        for run in self.truth['runs']:
            with self.subTest(run=run['run']):
                self.assertEqual(acceptance_set.unjudged(run, acceptance_set.manifest_of(run)[0]), [])

    def test_a_case_of_a_plan_that_the_ground_truth_leaves_out_is_named(self):
        run = next(r for r in self.truth['runs'] if r['run'] == 'vulnerable')
        fewer = dict(run, cases=[c for c in run['cases'] if not c['test_id'].startswith('CREATE-anonymous')])
        self.assertEqual(acceptance_set.unjudged(fewer, acceptance_set.manifest_of(fewer)[0]),
                         ['CREATE-anonymous-anon-jwt', 'CREATE-anonymous-publishable'])

    def test_the_faults_of_the_undeterminable_run_are_planned_in_the_order_the_ground_truth_gives(self):
        run = next(r for r in self.truth['runs'] if r.get('kind') == 'undeterminable')
        manifest, _ = acceptance_set.manifest_of(run)
        self.assertEqual([t['test_id'] for t in manifest['tests']], [c['test_id'] for c in run['cases']])
        self.assertEqual({t['test_id']: t.get('fault') for t in manifest['tests']},
                         {name: change.get('fault') for name, change in acceptance_set.FAULTS.items()})
        reordered = dict(run, cases=list(reversed(run['cases'])))
        with self.assertRaisesRegex(ValueError, 'the faults are run as'):
            acceptance_set.manifest_of(reordered)

    def test_a_case_the_plan_does_not_have_is_refused_by_name(self):
        for name in ('vulnerable', 'leaky-denial'):
            run = next(r for r in self.truth['runs'] if r['run'] == name)
            changed = dict(run, cases=[*run['cases'], {'test_id': 'NO-SUCH-CASE', 'expected': 'passed', 'basis': 'x'}])
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'NO-SUCH-CASE'):
                acceptance_set.manifest_of(changed)


class TheReviewSheet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.truth = acceptance_set.load()
        cls.sheet = acceptance_set.sheet(cls.truth)

    def test_every_case_is_a_row_with_its_expected_result_and_its_basis(self):
        for run in self.truth['runs']:
            section = self.sheet.split(f'## 執行 `{run["run"]}`', 1)[1].split('\n## ', 1)[0]
            for case in run['cases']:
                with self.subTest(run=run['run'], case=case['test_id']):
                    row = next(line for line in section.splitlines() if line.startswith(f'| `{case["test_id"]}` |'))
                    self.assertIn(f'| `{case["expected"]}` |', row)
                    self.assertIn(case['basis'].replace('|', '\\|'), row)
        for case in self.truth['protection']:
            row = next(line for line in self.sheet.splitlines() if line.startswith(f'| `{case["case_id"]}` |'))
            self.assertIn(f'`{case["requirement"]}`', row)

    def test_each_row_says_who_asks_for_what(self):
        section = self.sheet.split('## 執行 `vulnerable`', 1)[1].split('\n## ', 1)[0]
        row = next(line for line in section.splitlines() if line.startswith('| `READ-same-tenant` |'))
        for part in ('`S2-OWNER-ONLY@documents`', '`same_tenant_non_owner`', '`cross-user-read-v1`', '`MARK-A-ALICE-PRIVATE`'):
            self.assertIn(part, row)
        faulted = next(line for line in self.sheet.splitlines() if line.startswith('| `READ-observer-down` |'))
        self.assertIn('fault `observer-unavailable`', faulted)

    def test_the_policies_of_each_sample_version_are_quoted_from_its_migrations_once(self):
        for version in sorted({r['sample_version'] for r in self.truth['runs']}):
            with self.subTest(version=version):
                self.assertEqual(self.sheet.count(f'### `{version}` 的政策'), 1)
                section = self.sheet.split(f'### `{version}` 的政策', 1)[1].split('| 案例 |', 1)[0]
                migrations = (test_scan.SAMPLES / version / 'supabase' / 'migrations').glob('*.sql')
                policies = [line.strip() for path in migrations for line in path.read_text(encoding='utf-8').splitlines()
                            if line.lower().startswith('create policy')]
                self.assertTrue(policies)
                for line in policies:
                    self.assertIn(line, section)
        self.assertIn('政策與上方樣本版本 `patched` 相同', self.sheet)  # the undeterminable run is of that version

    def test_it_says_which_cases_of_a_run_no_group_compares_and_what_the_reviewer_fills_in(self):
        self.assertNotIn('不在基準答案中', self.sheet)  # every plan is covered (#161)
        truth = json.loads(json.dumps(self.truth))
        truth['runs'][0]['cases'] = [c for c in truth['runs'][0]['cases'] if not c['test_id'].startswith('CREATE-anonymous')]
        fewer = acceptance_set.sheet(truth)
        self.assertIn('另有 2 個案例不在基準答案中', fewer)
        for name in ('`CREATE-anonymous-anon-jwt`', '`CREATE-anonymous-publishable`'):
            self.assertIn(name, fewer.split('不在基準答案中', 1)[1].split('\n', 1)[0])
        for word in ('`reviewed_by`', '`reviewed_at`', '不得與標記者相同', '尚未覆核'):
            self.assertIn(word, self.sheet)

    def test_a_review_that_was_made_is_shown_and_the_sheet_holds_no_table_breaking_text(self):
        truth = json.loads(json.dumps(self.truth))
        truth['source'].update(reviewed_by='second-reader', reviewed_at='2026-12-10')
        truth['runs'][0]['cases'][0]['basis'] = 'a | b\nc'
        sheet = acceptance_set.sheet(truth)
        self.assertIn('**覆核者**：second-reader（2026-12-10）', sheet)
        self.assertIn('a \\| b c', sheet)


def seeded_world():
    """A stack that refuses every attempt, with the rows of the seed the plans read: alice's private document,
    dave's, which he left in tenant A (#234), and erin's (#236)."""
    world = scripted.World(attempt=(403, []))
    world.rows['MARK-A-DAVE-PRIVATE'] = ('dave', 'tenant-a', 'f', 'digest-d')
    world.rows['MARK-A-ERIN-PRIVATE'] = ('erin', 'tenant-a', 'f', 'digest-e')  # erin, a member of both (#236)
    return world


class TheCommand(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.addCleanup(setattr, test_scan, 'CONTROL', test_scan.CONTROL)  # run_set points it at its own directory

    def main(self, *argv, world=None):
        out, err = io.StringIO(), io.StringIO()
        prepare = scripted.prepare_with(world or seeded_world())[0]
        return acceptance_set.main(list(argv), out, err, prepare=prepare), out.getvalue(), err.getvalue()

    def test_the_sheet_goes_to_standard_output_or_to_a_new_file_never_over_one(self):
        code, out, err = self.main('sheet')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(out, acceptance_set.sheet(acceptance_set.load()))
        target = self.work / 'sheet.md'
        self.assertEqual(self.main('sheet', '--out', str(target))[0], 0)
        self.assertEqual(target.read_text(encoding='utf-8'), out)
        target.write_text('annotated by the reviewer', encoding='utf-8')
        code, _, err = self.main('sheet', '--out', str(target))
        self.assertEqual(code, 2)
        self.assertEqual(target.read_text(encoding='utf-8'), 'annotated by the reviewer')

    def test_a_run_scans_every_run_of_the_ground_truth_into_a_sealed_directory_and_evaluates_them(self):
        out_dir = self.work / 'set'
        code, out, err = self.main('run', '--out', str(out_dir))
        truth = acceptance_set.load()
        names = [r['run'] for r in truth['runs']]
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(scan_cli.seal_problems(out_dir / name), [])
                self.assertTrue((out_dir / 'control' / f'manifest-{name}.json').is_file())
                self.assertIn(f'scan {name}: exit status 0', out)
        undeterminable = json.loads((out_dir / 'undeterminable' / 'report.json').read_text(encoding='utf-8'))
        self.assertIs(undeterminable['self_validation'], True)
        self.assertIsNot(json.loads((out_dir / 'vulnerable' / 'report.json').read_text(encoding='utf-8')).get('self_validation'), True)
        record = json.loads((out_dir / 'acceptance' / acceptance.ACCEPTANCE_JSON).read_text(encoding='utf-8'))
        self.assertEqual([r['run'] for r in record['set']['runs']], names)
        self.assertEqual([r['problem'] for r in record['set']['runs']], [None] * len(names))
        # each report is given with its run's ScanManifest, so each seal is checked with the key of its salt (#218)
        self.assertEqual(record['seals'], {name: 'authenticated' for name in names})
        # the script answers every attempt with a refusal, so the cases expected to fail are unmet: exit status 1
        self.assertEqual((code, record['result']), (1, 'not_passed'))
        # the records each run rests on are kept beside its report
        manifest = json.loads((out_dir / 'control' / 'manifest-vulnerable.json').read_text(encoding='utf-8'))
        for record_name in ('confirmation_list', 'authorization', 'secret_salt'):
            path = Path(manifest[record_name]['path'])
            self.assertTrue(path.is_file() and out_dir / 'control' in path.parents, path)

    def test_release_mode_reaches_the_evaluation(self):
        target = self.work / 'release'
        from toolkit.tools import env_tests
        log = self.work / 'run.log'
        log.write_text(f'# env-tests name=x head={env_tests._head()} args=[] total=1 started=2026-12-23T00:00:00Z\n'
                       'test_no_undeterminable_case_gets_a_verdict (toolkit.tests.test_acceptance.AcceptanceEnv.'
                       'test_no_undeterminable_case_gets_a_verdict) ... ok\nRan 1 test in 1s\n'
                       '# end exit=0 wall=1.0 ended=2026-12-23T00:00:01Z\n')
        from unittest.mock import patch
        # Exercise the log parser and release decision without recursively running the E1 suites.
        with patch('toolkit.tests.release_groups.collect', return_value=None) as controls:
            code, _, _ = self.main('run', '--mode', 'release', '--out', str(target), '--env-log', str(log))
        controls.assert_called_once_with()
        self.assertEqual(code, 1)
        record = json.loads((target / 'acceptance/acceptance.json').read_text())
        self.assertEqual(record['mode'], 'release')
        self.assertIn('other_groups', record['blockers'])
        self.assertEqual(record['group_evidence']['groups']['AG-02']['case_result'], 'passed')
        self.assertIn('AG-03', record['blockers'])
        self.assertIn('live_model_acceptance', record['blockers'])

    def test_a_run_refuses_a_directory_that_holds_something(self):
        (self.work / 'kept').write_text('x', encoding='utf-8')
        code, out, err = self.main('run', '--out', str(self.work))
        self.assertEqual((code, out), (2, ''))
        self.assertIn('is not empty', err)
        self.assertEqual(sorted(p.name for p in self.work.iterdir()), ['kept'])

    def test_a_scan_that_writes_no_report_ends_the_set_without_an_evaluation(self):
        out_dir = self.work / 'set'
        (out_dir / 'patched').mkdir(parents=True)
        (out_dir / 'patched' / 'report.json').write_text('{}', encoding='utf-8')  # the second scan is refused
        truth = acceptance_set.load()
        out, err = io.StringIO(), io.StringIO()
        prepare = scripted.prepare_with(seeded_world())[0]
        code = acceptance_set.run_set(truth, out_dir, out, err, prepare)
        self.assertEqual(code, 3)
        self.assertIn('scan patched wrote no report', err.getvalue() + out.getvalue())
        self.assertFalse((out_dir / 'acceptance').exists())
        self.assertFalse((out_dir / 'legit').exists())


if __name__ == '__main__':
    unittest.main()
