"""Tests for toolkit/tools/confirmation_list.py CLI and pyproject.toml entry points."""
import importlib
import io
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import toolkit
from toolkit.tools import confirmation_list, init_manifest

REPO = Path(__file__).resolve().parents[2]
SAMPLE = REPO / 'samples' / 'object-authz' / 'vulnerable'


class ConfirmationListCliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.ctrl = self.root / 'control'
        init_manifest.scaffold(SAMPLE, self.ctrl, sample_id='object-authz/vulnerable')

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = confirmation_list.main(list(argv), out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_no_accept_all_action(self):
        # TK-REQ-015: no shortcut to a decision on the whole list.
        import contextlib
        self.run_cli('generate', '--control-dir', str(self.ctrl))
        path = self.ctrl / 'confirmation-list.json'
        original = path.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            self.run_cli('accept-all', '--control-dir', str(self.ctrl))
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(path.read_bytes(), original)

    def test_generate_creates_pending_list_and_refuses_overwrite(self):
        code, out, err = self.run_cli('generate', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 0, err)
        self.assertIn('generated:', out)
        lpath = self.ctrl / 'confirmation-list.json'
        self.assertTrue(lpath.is_file())
        doc = json.loads(lpath.read_text(encoding='utf-8'))
        self.assertTrue(doc['items'])
        self.assertTrue(all(i['status'] == 'pending' for i in doc['items']))
        manifest = json.loads((self.ctrl / 'manifest.json').read_text(encoding='utf-8'))
        self.assertRegex(manifest['confirmation_list']['digest'], r'^sha256:[0-9a-f]{64}$')

        # Second generate must refuse so existing reviews cannot be wiped
        code2, _, err2 = self.run_cli('generate', '--control-dir', str(self.ctrl))
        self.assertEqual(code2, 2)
        self.assertIn('already exists', err2)

    def test_reference_status_and_update_preserve_human_reviews(self):
        self.assertEqual(self.run_cli('generate', '--control-dir', str(self.ctrl))[0], 0)
        lpath = self.ctrl / 'confirmation-list.json'
        doc = json.loads(lpath.read_text(encoding='utf-8'))
        # Simulate application owner accepting the first item
        doc['items'][0]['status'] = 'accepted'
        doc['items'][0]['review']['by'] = 'app-owner'
        doc['items'][0]['review']['at'] = '2026-12-09T00:00:00Z'
        accepted_id = doc['items'][0]['item_id']
        lpath.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

        # Status before reference notices digest mismatch
        code, out, err = self.run_cli('status', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)['manifest_digest_matches'])

        # Reference records the new digest
        code, out, err = self.run_cli('reference', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 0, err)
        self.assertIn('confirmation_list:', out)
        code, out, err = self.run_cli('status', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 0, err)
        info = json.loads(out)
        self.assertTrue(info['manifest_digest_matches'])
        self.assertEqual(info['summary']['S2']['accepted'], 1)

        # Adding a new resource to manifest scope and running update keeps the accepted item and adds pending ones
        mpath = self.ctrl / 'manifest.json'
        manifest = json.loads(mpath.read_text(encoding='utf-8'))
        manifest['scope']['resources'].append({'name': 'invoices', 'impact': ['payment']})
        mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        code, out, err = self.run_cli('update', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 0, err)
        updated = json.loads(lpath.read_text(encoding='utf-8'))
        self.assertEqual(updated['list_version'], 2)
        by_id = {i['item_id']: i for i in updated['items']}
        self.assertEqual(by_id[accepted_id]['status'], 'accepted')
        self.assertTrue(any(i['resource'] == 'invoices' and i['status'] == 'pending' for i in updated['items']))

    def test_refuses_confirmation_list_inside_project_source_and_invalid_list(self):
        mpath = self.ctrl / 'manifest.json'
        manifest = json.loads(mpath.read_text(encoding='utf-8'))
        manifest['confirmation_list'] = {'path': str(SAMPLE / 'confirmation-list.json')}
        mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        code, _, err = self.run_cli('generate', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 2)
        self.assertIn('inside the sample source', err)

        # Restore control-zone path and write malformed JSON
        lpath = self.ctrl / 'confirmation-list.json'
        manifest['confirmation_list'] = {'path': str(lpath)}
        mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        lpath.write_text('{"schema_version": "1", "items": "bad"}\n', encoding='utf-8')
        code, _, err = self.run_cli('reference', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 2)
        self.assertIn('not a valid confirmation list', err)

    def test_a_list_that_does_not_exist_is_refused_as_missing_not_unreadable(self):
        lpath = self.ctrl / 'confirmation-list.json'
        self.assertFalse(lpath.exists())
        for action in ('reference', 'status'):
            with self.subTest(action=action):
                code, _, err = self.run_cli(action, '--control-dir', str(self.ctrl))
                self.assertEqual(code, 2)
                self.assertIn(f'{lpath} does not exist', err)
                self.assertNotIn('cannot be read', err)

    def test_a_list_or_manifest_without_read_permission_names_its_path_once(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        self.assertEqual(self.run_cli('generate', '--control-dir', str(self.ctrl))[0], 0)
        mpath, lpath = self.ctrl / 'manifest.json', self.ctrl / 'confirmation-list.json'
        for path, actions in ((lpath, ('reference', 'status')), (mpath, ('reference',))):
            os.chmod(path, 0)
            try:
                for action in actions:
                    with self.subTest(path=path.name, action=action):
                        code, _, err = self.run_cli(action, '--control-dir', str(self.ctrl))
                        self.assertEqual(code, 2)
                        self.assertIn(f'{path} cannot be read: Permission denied', err)
                        self.assertEqual(err.count(str(path)), 1, err)
            finally:
                os.chmod(path, 0o644)

    def test_a_list_or_manifest_nested_too_deeply_is_refused_as_unreadable(self):
        # deeper than Python 3.14 reads on its stack: before the fixed limit it raised RecursionError, a traceback
        deep = '[' * 100000 + ']' * 100000
        self.assertEqual(self.run_cli('generate', '--control-dir', str(self.ctrl))[0], 0)
        mpath, lpath = self.ctrl / 'manifest.json', self.ctrl / 'confirmation-list.json'
        manifest = mpath.read_bytes()
        lpath.write_text(deep, encoding='utf-8')
        for action in ('reference', 'status'):
            with self.subTest(action=action):
                code, _, err = self.run_cli(action, '--control-dir', str(self.ctrl))
                self.assertEqual(code, 2)
                self.assertIn(f'{lpath} cannot be read', err)
                self.assertEqual(mpath.read_bytes(), manifest)
        mpath.write_text(deep, encoding='utf-8')
        code, _, err = self.run_cli('reference', '--control-dir', str(self.ctrl))
        self.assertEqual(code, 2)
        self.assertIn(f'{mpath} cannot be read', err)


class PyprojectPackagingTests(unittest.TestCase):
    def test_pyproject_version_and_cli_entry_points_resolve(self):
        data = tomllib.loads((REPO / 'pyproject.toml').read_text(encoding='utf-8'))
        self.assertEqual(data['project']['version'], toolkit.__version__)
        scripts = data['project']['scripts']
        self.assertEqual(set(scripts), {'maz-secrets-scan', 'maz-scan', 'maz-init', 'maz-confirmation', 'maz-acceptance', 'maz-review'})
        for name, target in scripts.items():
            with self.subTest(script=name):
                mod_name, _, attr = target.partition(':')
                mod = importlib.import_module(mod_name)
                self.assertTrue(callable(getattr(mod, attr, None)), f'{target} is not callable')


class TheControlZoneIsOutsideTheProject(unittest.TestCase):
    """#166 (TK-SBX-005): the tool rewrites manifest.json with the list's digest. A ScanManifest inside the source
    under test could be written by the code under test, so no subcommand acts on one or writes beside it."""

    def setUp(self):
        import shutil
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.project = Path(self.dir.name) / 'project'
        shutil.copytree(SAMPLE, self.project)
        self.ctrl = self.project / 'control'  # inside the project
        self.ctrl.mkdir()
        outside = Path(self.dir.name) / 'outside'
        init_manifest.scaffold(self.project, outside, sample_id='object-authz/vulnerable')
        manifest = json.loads((outside / 'manifest.json').read_text(encoding='utf-8'))
        manifest['confirmation_list'] = {'path': str(outside / 'confirmation-list.json')}  # the list itself is outside
        self.manifest = self.ctrl / 'manifest.json'
        self.manifest.write_text(json.dumps(manifest), encoding='utf-8')
        self.outside = outside

    def files(self):
        return {str(p.relative_to(self.dir.name)): p.read_bytes() for p in Path(self.dir.name).rglob('*') if p.is_file()}

    def test_every_subcommand_refuses_and_changes_nothing(self):
        for command in ('generate', 'update', 'reference', 'status'):
            with self.subTest(command=command):
                before = self.files()
                out, err = io.StringIO(), io.StringIO()
                code = confirmation_list.main([command, '--control-dir', str(self.ctrl)], out=out, err=err)
                self.assertEqual(code, 2, err.getvalue())
                self.assertIn('inside the sample source', err.getvalue())
                self.assertIn('ScanManifest', err.getvalue())
                self.assertEqual(self.files(), before)

    def test_a_manifest_named_by_option_inside_the_project_is_refused_too(self):
        before = self.files()
        out, err = io.StringIO(), io.StringIO()
        code = confirmation_list.main(['generate', '--control-dir', str(self.outside), '--manifest', str(self.manifest)],
                                      out=out, err=err)
        self.assertEqual(code, 2, err.getvalue())
        self.assertEqual(self.files(), before)


class ThePackageDataCoversWhatTheToolkitLoads(unittest.TestCase):
    """#166: every file under toolkit/ that is not Python, tests apart, is named by the package data, so the
    package holds what toolkit/ itself reads at run time (requirements.lock was left out, and the acceptance
    reads it)."""

    def test_every_tracked_non_python_file_of_the_toolkit_is_package_data(self):
        import fnmatch
        import subprocess
        patterns = tomllib.loads((REPO / 'pyproject.toml').read_text(encoding='utf-8'))['tool']['setuptools']['package-data']['toolkit']
        listed = subprocess.run(['git', 'ls-files', 'toolkit'], cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
        files = [f.removeprefix('toolkit/') for f in listed if not f.endswith('.py') and not f.startswith('toolkit/tests/')]
        self.assertIn('requirements.lock', files)
        self.assertGreater(len(files), 10)
        for name in files:
            with self.subTest(name=name):
                # a pattern names files of one directory: '*' does not cross a '/'
                self.assertTrue(any(fnmatch.fnmatchcase(name, p) and name.count('/') == p.count('/') for p in patterns), name)

    def test_the_only_supported_install_is_said_to_be_the_editable_one(self):
        text = (REPO / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('Only an editable install from a checkout of the repository is supported', text)


if __name__ == '__main__':
    unittest.main()
