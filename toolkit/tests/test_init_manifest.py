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
    def test_scaffold_writes_valid_control_zone_files_and_refuses_inside_project(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        proj = root / 'project'
        proj.mkdir()
        (proj / 'README.md').write_text('sample\n', encoding='utf-8')
        ctrl = root / 'control'

        paths = init_manifest.scaffold(proj, ctrl, sample_id='object-authz/vulnerable')
        manifest = json.loads(paths['manifest'].read_text(encoding='utf-8'))
        salt_bytes = secrets_scan.read_salt(manifest['secret_salt']['path'], manifest['secret_salt']['digest'], proj)
        self.assertGreaterEqual(len(salt_bytes), secrets_scan.MIN_SALT_BYTES)
        auth_doc = control.read(manifest['authorization']['path'], manifest['authorization']['digest'], proj, 'authorization')
        self.assertEqual(auth_doc['targets'], ['object-authz/vulnerable'])

        with self.assertRaises(control.RecordUnusable):
            init_manifest.scaffold(proj, proj / 'inside')


if __name__ == '__main__':
    unittest.main()
