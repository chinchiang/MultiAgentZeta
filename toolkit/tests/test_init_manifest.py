"""Tests for init_manifest DX tool and strengthened secrets_scan rules & bounded timeout (P3)."""
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from toolkit import control, secrets_scan
from toolkit.tools import init_manifest


class StrengthenedSecretsScanTests(unittest.TestCase):
    def test_common_provider_and_cloud_key_patterns_are_masked(self):
        scanner = secrets_scan.Scanner('p3-secret-salt-0123456789')
        text = (
            'OPENAI_KEY="sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
            'GOOGLE_KEY="AIzaSyDummyKeyForTestingPurposes1234567"\n'
            'GH_TOKEN="ghp_abcdefghijklmnopqrstuvwxyz012345"\n'
            'AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n'
        )
        masked, hits = scanner.mask(text)
        self.assertEqual([h['type'] for h in hits], ['openai_key', 'google_api_key', 'github_token', 'aws_access_key'])
        for token in ('sk-proj-', 'AIzaSy', 'ghp_', 'AKIAIOSFODNN7EXAMPLE'):
            self.assertNotIn(token, masked)

    def test_hanging_scanner_is_interrupted_at_time_limit(self):
        scanner = secrets_scan.Scanner('p3-secret-salt-0123456789')

        def slow_mask(text):
            time.sleep(0.5)
            return text, []

        with mock.patch.object(secrets_scan, 'TIME_LIMIT', 0.05), mock.patch.object(scanner, 'mask', slow_mask):
            with self.assertRaisesRegex(secrets_scan.ScanFailed, 'longer than'):
                secrets_scan.mask_text(scanner, 'hello')


class InitManifestTests(unittest.TestCase):
    """toolkit/tools/init_manifest.py (#137): it starts a control zone and issues nothing. 〈定義：測試授權紀錄〉:
    the record is issued by the application owner; TK-SEC-003: the salt of a project does not change."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.proj = self.root / 'project'
        self.proj.mkdir()
        (self.proj / 'README.md').write_text('sample\n', encoding='utf-8')
        self.ctrl = self.root / 'control'

    def scaffold(self):
        return init_manifest.scaffold(self.proj, self.ctrl, sample_id='object-authz/vulnerable')

    def issued(self):
        """The template as an application owner would fill it in."""
        doc = json.loads((self.ctrl / 'authorization.template.json').read_text(encoding='utf-8'))
        doc.update(data_scope='synthetic sample data only', valid_from='2026-12-01T00:00:00Z',
                   valid_until='2026-12-08T00:00:00Z', operations=[{'resource': 'documents', 'methods': ['GET']}],
                   roles={'app_owner': 'Ada Owner', 'operator': 'Oren Operator'}, issued_by='Ada Owner',
                   issued_at='2026-12-01T00:00:00Z')
        return doc

    def contents(self):
        return {p.name: p.read_bytes() for p in sorted(self.ctrl.iterdir())}

    def test_the_salt_and_the_manifest_are_written_and_the_salt_is_referenced(self):
        paths = self.scaffold()
        self.assertEqual(sorted(p.name for p in self.ctrl.iterdir()),
                         ['authorization.template.json', 'manifest.json', 'secret-salt.json'])
        manifest = json.loads(paths['manifest'].read_text(encoding='utf-8'))
        salt = secrets_scan.read_salt(manifest['secret_salt']['path'], manifest['secret_salt']['digest'], self.proj)
        self.assertGreaterEqual(len(salt), secrets_scan.MIN_SALT_BYTES)

    def test_no_authorization_is_issued(self):
        from toolkit import authorization
        paths = self.scaffold()
        self.assertFalse((self.ctrl / 'authorization.json').exists())  # the record's name is left to the owner
        template = json.loads(paths['authorization_template'].read_text(encoding='utf-8'))
        self.assertEqual(template['targets'], ['object-authz/vulnerable'])
        for field in ('issued_by', 'issued_at', 'valid_from', 'valid_until', 'data_scope'):
            self.assertEqual(template[field], '', field)
        self.assertEqual((template['operations'], template['roles']), ([], {'app_owner': '', 'operator': ''}))
        self.assertTrue(authorization.validate(template))  # as written it is no valid record
        manifest = json.loads(paths['manifest'].read_text(encoding='utf-8'))
        self.assertEqual(manifest['authorization'], {'path': str(self.ctrl / 'authorization.json'), 'digest': None})
        self.assertEqual(manifest['scope']['allowed_operations'], [])  # which operations are in scope is not preset

    def test_a_scan_of_the_fresh_control_zone_is_not_started(self):
        import io
        from toolkit import scan_cli
        paths = self.scaffold()
        prepared = []
        code = scan_cli.main(['--manifest', str(paths['manifest']), '--out', str(self.root / 'report')], io.StringIO(),
                             io.StringIO(), prepare=lambda project: prepared.append(project))
        self.assertEqual(prepared, [])  # no environment
        doc = json.loads((self.root / 'report' / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual((code, doc['status']), (0, 'blocked'))
        self.assertIn('authorization', doc['status_reason'])
        self.assertEqual(doc['execution_records'], [])

    def test_a_control_zone_that_is_already_started_is_not_touched(self):
        self.scaffold()
        (self.ctrl / 'authorization.json').write_text(json.dumps(self.issued()), encoding='utf-8')
        before = self.contents()
        with self.assertRaisesRegex(init_manifest.Refused, 'already holds .*nothing was written'):
            self.scaffold()
        self.assertEqual(self.contents(), before)  # the salt, the manifest and the owner's record are as they were

    def test_any_one_file_that_exists_stops_the_tool_before_it_writes_another(self):
        for name in ('manifest.json', 'secret-salt.json', 'authorization.template.json', 'authorization.json'):
            with self.subTest(name=name):
                shutil.rmtree(self.ctrl, ignore_errors=True)
                self.ctrl.mkdir()
                (self.ctrl / name).write_text('kept', encoding='utf-8')
                with self.assertRaisesRegex(init_manifest.Refused, name):
                    self.scaffold()
                self.assertEqual(self.contents(), {name: b'kept'})

    def test_the_command_line_says_refused_and_exits_2(self):
        import contextlib
        import io
        args = ['--project', str(self.proj), '--control-dir', str(self.ctrl)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(init_manifest.main(args), 0)
        before, err = self.contents(), io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(init_manifest.main(args), 2)
        self.assertIn('refused:', err.getvalue())
        self.assertEqual(self.contents(), before)

    def test_a_project_that_is_no_directory_is_refused_and_nothing_is_written(self):
        # its digest would be the one of no file at all: a manifest no run of that project could use
        afile = self.root / 'a-file'
        afile.write_text('x', encoding='utf-8')
        for project in (self.root / 'does-not-exist', afile):
            with self.subTest(project=project.name):
                with self.assertRaisesRegex(init_manifest.Refused, 'is not a directory; nothing was written'):
                    init_manifest.scaffold(project, self.ctrl)
                self.assertFalse(self.ctrl.exists())

    def test_the_salt_is_readable_by_its_owner_only_whatever_the_umask(self):
        # 〈定義：機密掃描與遮罩〉 鹽值: the key of every fingerprint; created so, never readable by more for a while
        import os
        import stat
        before = os.umask(0)
        try:
            paths = self.scaffold()
        finally:
            os.umask(before)
        self.assertEqual(stat.S_IMODE(paths['secret_salt'].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(paths['manifest'].stat().st_mode), 0o644)

    def test_a_control_directory_inside_the_project_is_refused(self):
        with self.assertRaises(control.RecordUnusable):
            init_manifest.scaffold(self.proj, self.proj / 'inside')

    # --- the record the owner issued is referenced -------------------------------------------------------------

    def test_the_issued_record_is_referenced_by_its_digest_and_can_then_be_read(self):
        from toolkit import authorization
        self.scaffold()
        (self.ctrl / 'authorization.json').write_text(json.dumps(self.issued(), indent=2), encoding='utf-8')
        digest = init_manifest.reference_authorization(self.ctrl)
        manifest = json.loads((self.ctrl / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['authorization'], {'path': str(self.ctrl / 'authorization.json'), 'digest': digest})
        record = authorization.read(manifest['authorization']['path'], digest, self.proj)
        self.assertEqual(record['issued_by'], 'Ada Owner')
        self.assertEqual(manifest['id'], 'scan-manifest-1')  # the rest of the manifest is as it was

    def test_a_record_that_is_missing_unfilled_or_malformed_is_not_referenced(self):
        self.scaffold()
        template = (self.ctrl / 'authorization.template.json').read_text(encoding='utf-8')
        for name, text, said in (('missing', None, 'cannot be read'), ('the template as it is', template, 'not a valid test authorization'),
                                 ('not json', 'record', 'cannot be read'), ('not an object', '[]', 'not a valid test authorization')):
            with self.subTest(name):
                record = self.ctrl / 'authorization.json'
                record.unlink(missing_ok=True)
                if text is not None:
                    record.write_text(text, encoding='utf-8')
                before = (self.ctrl / 'manifest.json').read_bytes()
                with self.assertRaisesRegex(init_manifest.Refused, said):
                    init_manifest.reference_authorization(self.ctrl)
                self.assertEqual((self.ctrl / 'manifest.json').read_bytes(), before)

    def test_without_a_manifest_there_is_nothing_to_put_the_reference_in(self):
        self.ctrl.mkdir()
        with self.assertRaisesRegex(init_manifest.Refused, 'manifest.json cannot be read'):
            init_manifest.reference_authorization(self.ctrl)


if __name__ == '__main__':
    unittest.main()
