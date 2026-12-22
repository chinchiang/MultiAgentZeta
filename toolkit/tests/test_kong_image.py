"""Kong compatibility must retain the source user and match all three pins."""
import io
import json
import tarfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from toolkit import e1, kong_image as kong, transport


class KongImage(unittest.TestCase):
    def setUp(self):
        self.pin = e1.load_matrix()['services']['kong']['compatibility']

    def test_reviewed_layer(self):
        layer = kong.compatibility_layer()
        self.assertEqual(kong.digest(layer), self.pin['layer'])
        with tarfile.open(fileobj=io.BytesIO(layer)) as archive:
            home, script = archive.getmembers()
            self.assertEqual((home.name, home.mode, home.uid, home.gid), ('home/kong', 0o700, 1001, 1001))
            self.assertTrue(home.isdir())
            self.assertEqual((script.name, script.mode, script.uid), ('opt/maz-kong/docker-entrypoint.sh', 0o555, 0))
            self.assertEqual(archive.extractfile(script).read(), kong.START)

    def test_invalid_pins_never_reach_docker(self):
        run = Mock()
        for field in self.pin:
            with self.assertRaises(ValueError):
                kong.prepare(run, self.pin['base_id'], dict(self.pin, **{field: 'latest'}))
        run.assert_not_called()

    def test_cache_mismatch_blocks(self):
        run = Mock(return_value=CompletedProcess([], 0, self.pin['base_id']))
        with self.assertRaisesRegex(ValueError, 'verify'):
            kong.prepare(run, self.pin['base_id'], self.pin)
        run.assert_called_once()

    def test_tagless_archive_preserves_user_and_checks_digest_before_load(self):
        raw = json.dumps({'os': 'linux', 'architecture': 'amd64', 'config': {'User': 'kong'},
                          'rootfs': {'diff_ids': []}, 'history': []}).encode()
        base = kong.digest(raw)
        calls = []

        def run(cmd, **kwargs):
            calls.append(cmd[2])
            if cmd[2] == 'save':
                with tarfile.open(cmd[4], 'w') as archive:
                    kong._add(archive, 'manifest.json', b'[{"Config":"config.json","Layers":[]}]')
                    kong._add(archive, 'config.json', raw)
            if cmd[2] == 'load':
                with tarfile.open(cmd[4]) as archive:
                    manifest, = transport.loads_bounded(kong._read(archive, 'manifest.json'))
                    self.assertEqual(manifest['RepoTags'], [])
                    config = transport.loads_bounded(kong._read(archive, manifest['Config']))
                    self.assertEqual(config['config']['User'], 'kong')
                    self.assertEqual(config['rootfs']['diff_ids'], [self.pin['layer']])
            return CompletedProcess(cmd, int(len(calls) == 1), cmd[-1])

        pin = dict(self.pin, base_id=base)
        with self.assertRaisesRegex(ValueError, 'runtime digest'):
            kong.prepare(run, base, pin)
        self.assertEqual(calls, ['inspect', 'save'])
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            run(['docker', 'image', 'save', '-o', source])
            pin['runtime_id'] = kong.assemble(source, Path(directory) / 'dst', base)
        calls.clear()
        self.assertEqual(kong.prepare(run, base, pin), pin['runtime_id'])
        self.assertEqual(calls, ['inspect', 'save', 'load', 'inspect'])
