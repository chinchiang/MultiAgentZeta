"""The release policy requires evidence for every component, including failures of the tools."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from toolkit.tools import rtm, supply_chain_evidence as supply_chain


class Evidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        self.write('inventory.json', {'components': [
            {'component': 'demo', 'version': '1', 'kind': 'python_package'},
            {'component': 'db', 'kind': 'service_image', 'source': 'repo/db:1', 'digest': 'upstream', 'runtime_id': 'pinned'}], 'cargo': []})
        self.write('source.cdx.json', {'bomFormat': 'CycloneDX', 'components': [{'name': 'demo', 'version': '1'}]})
        self.write('source-advisories.json', {'Results': [{'Type': 'python-pkg'}]})

    def write(self, name, data):
        if name.endswith('-advisories.json'):
            data = {'ArtifactType': 'cyclonedx', 'ArtifactName': name.replace('-advisories.json', '.cdx.json'), **data}
        (self.out / name).write_text(json.dumps(data))

    def test_another_artifacts_clean_report_cannot_supply_coverage(self):
        for mismatch in ({'ArtifactName': 'other.cdx.json'}, {'ArtifactType': 'container_image'}):
            self.write('source-advisories.json', {'Results': [{'Type': 'python-pkg'}], **mismatch})
            with self.assertRaisesRegex(ValueError, 'expected SBOM'):
                supply_chain.check(self.out, False)

    def test_missing_bom_or_unassessed_package_blocks(self):
        supply_chain.check(self.out, False)
        with self.assertRaisesRegex(ValueError, 'db:'):
            supply_chain.check(self.out, True)
        self.write('source.cdx.json', {'bomFormat': 'CycloneDX', 'components': [{'name': 'demo', 'version': '2'}]})
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            supply_chain.check(self.out, False)

    def test_image_identity_and_support_lifetime_are_checked_even_with_zero_hits(self):
        target = {'type': 'container', 'name': 'repo/db', 'version': 'pinned'}
        report = {'Results': [{'Type': 'alpine'}]}
        self.write('db-advisories.json', report)
        for change in ({}, {'name': 'other'}, {'version': 'stale'}, {'version': 'upstream'}, {'type': 'file'}):
            self.write('db.cdx.json', {'bomFormat': 'CycloneDX', 'components': [{'name': 'tool'}],
                                       'metadata': {'component': {**target, **change}}})
            if change:
                with self.assertRaisesRegex(ValueError, 'SBOM image'):
                    supply_chain.check(self.out, True)
            else:
                supply_chain.check(self.out, True)
                self.write('db-advisories.json', {**report, 'Metadata': {'OS': {'EOSL': True}}})
                with self.assertRaisesRegex(ValueError, 'support lifetime'):
                    supply_chain.check(self.out, True)

    def test_unknown_and_high_severity_block(self):
        for severity in ('UNKNOWN', 'CRITICAL', 'HIGH', None):
            self.write('source-advisories.json', {'Results': [{'Type': 'python-pkg', 'Vulnerabilities': [
                {'Severity': severity, 'VulnerabilityID': 'demo'}]}]})
            with self.assertRaisesRegex(ValueError, 'unresolved'):
                supply_chain.check(self.out, False)
            summary = json.loads((self.out / 'advisory-summary.json').read_text())
            self.assertEqual(summary['source']['blockers'][0]['VulnerabilityID'], 'demo')

    def test_fixture_exception_cannot_hide_different_content_or_a_different_rule(self):
        path = self.out / 'fixture'
        path.write_bytes(b'dummy')
        baseline = self.out / 'exceptions'
        baseline.write_text('fixture key ' + hashlib.sha256(path.read_bytes()).hexdigest())
        for rule, body in [('key', b'dummy'), ('key', b'changed'), ('other', b'dummy')]:
            path.write_bytes(body)
            self.write('secrets.json', [{'File': 'source/fixture', 'StartLine': 1, 'EndLine': 1, 'RuleID': rule}])
            if body == b'dummy' and rule == 'key':
                supply_chain.check_secrets(self.out, self.out, baseline)
            else:
                with self.assertRaises(ValueError):
                    supply_chain.check_secrets(self.out, self.out, baseline)

    def test_rtm_check_detects_a_stale_file_without_writing_to_it(self):
        path = self.out / 'rtm.md'
        self.assertFalse(rtm.current([], path))
        path.write_text(rtm.render_markdown([]))
        self.assertTrue(rtm.current([], path))
        path.write_text('stale')
        self.assertFalse(rtm.current([], path))
        self.assertEqual(path.read_text(), 'stale')
