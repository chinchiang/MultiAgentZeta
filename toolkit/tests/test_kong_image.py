"""Kong compatibility must retain the source user and match all three pins."""
import io
import json
import tarfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from toolkit import e1, kong_image as kong, transport


class KongImage(unittest.TestCase):
    def setUp(self):
        self.pin = e1.load_matrix()['services']['kong']['compatibility']

    def test_rest_locale_is_bound_to_the_config_and_inherited_overrides_are_rejected(self):
        base = dict(os='linux', architecture='amd64', config=dict(User='1000', Env=[]),
                    rootfs=dict(diff_ids=[]), history=[])
        config = json.loads(kong.runtime_config(json.dumps(base).encode(), 'rest', 'layer'))
        self.assertEqual(config['config']['Env'], ['LC_ALL=C.UTF-8', 'GHCRTS=-M1024m'])
        base['config']['Env'] = ['LC_ALL=yi_US']
        with self.assertRaises(ValueError):
            kong.runtime_config(json.dumps(base).encode(), 'rest', 'layer')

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
                    self.assertEqual(config['rootfs']['diff_ids'], [pin['update'], self.pin['layer']])
            return CompletedProcess(cmd, int(len(calls) == 1), cmd[-1])

        update = b'test'
        installed = patch.object(kong.security_layer, 'build', return_value=update)
        installed.start()
        self.addCleanup(installed.stop)
        pin = dict(self.pin, base_id=base, update=kong.digest(update))
        with self.assertRaisesRegex(ValueError, 'runtime digest'):
            kong.prepare(run, base, pin)
        self.assertEqual(calls, ['inspect', 'save'])
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            run(['docker', 'image', 'save', '-o', source])
            pin['runtime_id'] = kong.assemble(source, Path(directory) / 'dst', base, 'kong', update)
        calls.clear()
        self.assertEqual(kong.prepare(run, base, pin), pin['runtime_id'])
        self.assertEqual(calls, ['inspect', 'save', 'load', 'inspect'])

    def test_reproducible_metadata_and_rejected_path(self):
        def archive(name, time):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w') as t:
                info = tarfile.TarInfo(name)
                info.mtime = time
                info.size = 4
                t.addfile(info, io.BytesIO(b'data'))
            return buf.getvalue()

        normalize = kong.security_layer.normalize
        self.assertEqual(normalize(archive('bin/tool', 1)), normalize(archive('bin/tool', 2)))
        for path in ('bin/../tmp/file', '/etc/file', 'tmp/test'):
            with self.assertRaises(ValueError):
                normalize(archive(path, 1))

    def test_modified_distribution_package_cannot_be_installed(self):
        with patch.object(kong.security_layer.urllib.request, 'urlopen', return_value=io.BytesIO(b'changed')), \
                patch.object(kong.security_layer.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                kong.security_layer.build('kong', self.pin['base_id'])
            run.assert_not_called()

    def test_pinned_ancestry_for_every_updated_service(self):
        services = e1.load_matrix()['services'] | e1.load_matrix()['build_images']
        self.assertEqual(set(kong.security_layer.pins()), {'auth', 'db', 'kong', 'busybox'})
        for name, update in kong.security_layer.pins().items():
            pin = services[name]['compatibility']
            self.assertEqual(pin['base_id'], update['base_id'])
            self.assertNotEqual(pin['base_id'], pin['runtime_id'])
            with self.assertRaises(ValueError):
                kong.prepare(Mock(), pin['runtime_id'], pin, name)
