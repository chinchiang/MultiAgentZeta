"""TK-VAL-004. Local evidence may only attest to the cases actually run."""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from toolkit.tools import group_evidence


class GroupEvidence(unittest.TestCase):
    def test_catalog_entries_resolve_to_real_cases(self):
        loader = unittest.TestLoader()
        for group in group_evidence.definitions().values():
            for case in group['cases']:
                with self.subTest(case=case['test']):
                    suite = loader.loadTestsFromName(case['test'])
                    self.assertEqual([test.id() for test in suite], [case['test']])
        self.assertEqual(loader.errors, [])

    def test_every_mandatory_group_and_component_has_a_case(self):
        groups = group_evidence.definitions()
        self.assertEqual([g for g, row in groups.items() if not row['cases']], ['AG-09', 'AG-22'])
        self.assertEqual([g for g, row in groups.items() if not row['requirements']], ['AG-09', 'AG-22'])
        self.assertIn('TK-ARC-003', groups['AG-03']['requirements'])
        self.assertIn('TK-VAL-013', groups['AG-01']['requirements'])
        self.assertEqual(sum(len(g['requirements']) for g in groups.values()), 141)
        self.assertEqual({c['component'] for g in groups.values() for c in g['cases']} - {'-'},
                         set('controller policy extractor scanner worker threats generator provisioner '
                             'executor observer judge evidence'.split()))

    def test_skips_missing_failures_and_unfinished_runs_cannot_supply_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'run.log'
            case = group_evidence.definitions()['AG-02']['cases'][0]['test']
            header = '# env-tests name=x head=123 args=[] total=1 started=2026-12-23T00:00:00Z\n'
            end = '\nRan 1 test in 1s\n# end exit=0 wall=1.0 ended=2026-12-23T00:00:01Z\n'
            line = f'{case.split(".")[-1]} ({case}) ... '
            for result, status in [('ok', 'passed'), ("skipped 'disabled'", 'incomplete')]:
                path.write_text(header + line + result + end)
                record = group_evidence.collect([path])
                self.assertEqual(record['groups']['AG-02']['case_result'], status)
                self.assertFalse(group_evidence.complete(record))
            with patch.object(group_evidence.env_tests, '_head', return_value='other'):
                with self.assertRaisesRegex(ValueError, 'another revision'):
                    group_evidence.for_release([path])
            with self.assertRaisesRegex(ValueError, 'repeated run'):
                group_evidence.collect([path, path])
            for content in (header, header + line + 'FAIL' + end, header + line + 'ok' + end.replace('exit=0', 'exit=1')):
                path.write_text(content)
                with self.assertRaises(ValueError):
                    group_evidence.collect([path])
