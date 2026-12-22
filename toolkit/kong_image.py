"""Local Kong compatibility layer for the pinned Supabase CLI (TK-SUP-002, TK-SBX-002).

The CLI copies its config to /home/kong and its non-root startup script writes there.
The fixed CLI template also needs the Kong 3 DB-less LMDB include. Keep the original entrypoint and user.
"""
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from toolkit import security_layer, transport


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


# CLI 2.122.0 runs ./docker-entrypoint.sh from the working directory after writing its template.
# Preserve the CLI routes and TLS configuration and add Kong 3's stock LMDB configuration.
START = b"""#!/bin/sh
set -eu
template=/home/kong/custom_nginx.template
test "$*" = "kong docker-start --nginx-conf $template"
sed -i -e "1i include 'nginx-inject.conf';" -e '/^events {/a worker_connections 4096;' "$template"
exec /docker-entrypoint.sh "$@"
"""


def compatibility_layer():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        home = tarfile.TarInfo('home/kong')
        home.type = tarfile.DIRTYPE
        home.uid = home.gid = 1001
        home.mode = 0o700
        archive.addfile(home)
        launcher = tarfile.TarInfo('opt/maz-kong/docker-entrypoint.sh')
        launcher.mode = 0o555
        launcher.size = len(START)
        archive.addfile(launcher, io.BytesIO(START))
    return data.getvalue()


def _add(archive, name, data):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    archive.addfile(entry, io.BytesIO(data))


def _read(archive, name):
    entry = archive.getmember(name)
    if not entry.isfile() or entry.size > 1024 * 1024:
        raise ValueError('invalid Docker metadata')
    return archive.extractfile(entry).read()


# CVE-2026-146838 affects specific glibc character sets. Keep both the image and
# the CLI-created container on a fixed locale, including after a database reset.
REST_LOCALE = 'LC_ALL=C.UTF-8'
# Reserve half of the E1 2048 MiB container budget for native allocations
# and other non-heap use. HSEC-2023-0007 remains a blocking advisory.
REST_HEAP = 'GHCRTS=-M1024m'


def runtime_config(raw, name, update):
    config = transport.loads_bounded(raw)
    user = {'kong': 'kong', 'auth': 'supabase', 'db': '', 'rest': '1000', 'busybox': ''}[name]
    if (config['os'], config['architecture'], config['config'].get('User', '')) != ('linux', 'amd64', user):
        raise ValueError('unsupported service image')
    config['rootfs']['diff_ids'].append(update)
    label = 'rebuild PostgREST' if name == 'rest' else 'distribution security updates'
    config['history'].append({'created_by': 'MultiAgentZeta: ' + label})
    if name == 'rest':
        if config['config'].get('Env') != []:
            raise ValueError('unexpected PostgREST base environment')
        config['config']['Env'] = [REST_LOCALE, REST_HEAP]
    if name == 'auth':
        config['rootfs']['diff_ids'].append(security_layer.binary_pin(name)['layer'])
        config['history'].append({'created_by': 'MultiAgentZeta: rebuild GoTrue with pgx v5'})
    if name == 'kong':
        config['rootfs']['diff_ids'].append(digest(compatibility_layer()))
        config['config']['WorkingDir'] = '/opt/maz-kong'
        config['history'].append({'created_by': 'MultiAgentZeta: Kong 3 compatibility for CLI 2.122.0'})
    return json.dumps(config, sort_keys=True, separators=(',', ':')).encode()


def assemble(source, target, base_id, service, update):
    """Write a tagless Docker archive. Docker verifies each layer against the config during load."""
    with tarfile.open(source, 'r:') as src, tarfile.open(target, 'w') as dst:
        manifest, = transport.loads_bounded(_read(src, 'manifest.json'))
        raw = _read(src, manifest['Config'])
        if digest(raw) != base_id:
            raise ValueError('unexpected base image')
        config = transport.loads_bounded(raw)
        if len(manifest['Layers']) != len(config['rootfs']['diff_ids']):
            raise ValueError('invalid layer count')
        layers = []
        for index, path in enumerate(manifest['Layers']):
            member = src.getmember(path)
            if not member.isfile():
                raise ValueError('invalid layer')
            entry = tarfile.TarInfo(f'{index}/layer.tar')
            entry.size = member.size
            dst.addfile(entry, src.extractfile(member))
            layers.append(entry.name)
        raw = runtime_config(raw, service, digest(update))
        name = digest(raw)[7:] + '.json'
        _add(dst, name, raw)
        _add(dst, 'updates/layer.tar', update)
        layers.append('updates/layer.tar')
        if service == 'auth':
            binary = security_layer.binary_layer(service)
            if digest(binary) != security_layer.binary_pin(service)['layer']:
                raise ValueError('GoTrue binary layer mismatch')
            _add(dst, 'auth/layer.tar', binary)
            layers.append('auth/layer.tar')
        if service == 'kong':
            _add(dst, 'home/layer.tar', compatibility_layer())
            layers.append('home/layer.tar')
        record = {'Config': name, 'RepoTags': [], 'Layers': layers}
        _add(dst, 'manifest.json', json.dumps([record]).encode())
        return digest(raw)


def prepare(run, base_id, pin, service='kong'):
    fields = ('base_id', 'runtime_id', 'update') + (('layer',) if service in ('kong', 'auth') else ())
    if not isinstance(pin, dict) or not all(re.fullmatch('sha256:[0-9a-f]{64}', pin.get(k, '')) for k in fields):
        raise ValueError('invalid image digest')
    if base_id != pin['base_id'] or (service == 'kong' and digest(compatibility_layer()) != pin['layer']):
        raise ValueError('unrecognized base or layer')
    if service == 'auth' and pin['layer'] != security_layer.binary_pin(service)['layer']:
        raise ValueError('unrecognized base or layer')
    expected = pin['runtime_id']
    inspect = ['docker', 'image', 'inspect', '--format', '{{.Id}}', expected]
    result = run(inspect, timeout=60)
    if result.returncode:
        with TemporaryDirectory() as temp:
            src, dst = Path(temp) / 'source.tar', Path(temp) / 'runtime.tar'
            update = security_layer.build(service, base_id)
            if digest(update) != pin['update']:
                raise ValueError('security layer digest mismatch')
            if run(['docker', 'image', 'save', '-o', str(src), base_id]).returncode:
                raise ValueError('cannot save base')
            if assemble(src, dst, base_id, service, update) != expected:
                raise ValueError('runtime digest mismatch')
            if run(['docker', 'image', 'load', '-i', str(dst)]).returncode:
                raise ValueError('cannot load runtime')
        result = run(inspect, timeout=60)
    if result.returncode or result.stdout.strip() != expected:
        raise ValueError('cannot verify runtime')
    return expected
