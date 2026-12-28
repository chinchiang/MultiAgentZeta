"""Prepare the E1 service binaries from locked sources, before scanning or starting a sample."""
import argparse
import concurrent.futures
import gzip
import hashlib
from http.client import IncompleteRead
import io
import json
import re
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from toolkit import transport

LOCK = ROOT / 'toolkit/rebuild'
OUT = ROOT / 'scratch/service-updates'
COMPILER = 'registry-1.docker.io/library/haskell@sha256:163f0f5d06a062fcaa73ead99181d76405c6a8a0de93e3c8a3057621c7f4bc5c'
GO = ('https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz',
      '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91')
AUTH = ('https://codeload.github.com/supabase/auth/tar.gz/2732acc2ae3ded09b71f5964decc631b8a2fe6bb',
        'ab833d2e584e6ffd3477cd620308c978b71167780bf49aa233517f04ba3f1630')
REST = {
    'headers.deb': ('https://snapshot.debian.org/archive/debian/20261223T210000Z/pool/main/l/linux/linux-libc-dev_7.3.11-1_all.deb',
                    '6a674c8381c174c280cc5e8779d67113c485246568cf5ddf2e0c2acac183f697'),
    'zlib1g.deb': ('https://deb.debian.org/debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb',
                    '8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb'),
    'zlib1g-dev.deb': ('https://deb.debian.org/debian/pool/main/z/zlib/zlib1g-dev_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb',
                    '88ebb839a7a54c97dceb647e2a2bfa2451d6f440801ceef3d56f654022637eb9'),
    'ffi.tgz': ('https://github.com/libffi/libffi/releases/download/v3.8.3/libffi-3.8.3.tar.gz',
                'ec4eced49619165c5a18a66b00a0a501250e74eb1b0e7b6547c8beabf95a98e2'),
    'seccomp.deb': ('https://deb.debian.org/debian/pool/main/libs/libseccomp/libseccomp2_2.6.2-2_amd64.deb',
                    '1cc62d1a95fb8acc883f05f5141afc2be1ad6222acf7076ce7b0325716ae7170'),
    'xz.tar.xz': ('https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5.tar.xz',
                  '753b33d20371fc0765e202763ef7771000b255fcb0b73951cf8c2baa86be47d2'),
    'acl.tar.xz': ('https://deb.debian.org/debian/pool/main/a/acl/acl_2.4.0.orig.tar.xz',
                   'e661131456d2708a01c614a0f400e11d7d1bfaeb6f3e74b75bb980b72f0161a3'),
    'attr.deb': ('https://deb.debian.org/debian/pool/main/a/attr/libattr1-dev_2.5.1-4_amd64.deb',
                 'ffc3e0e0edb84dd05c6a594b27a36448af6ecad2c50ebf7fc3527e4542a8c474'),
    'rest.tgz': ('https://codeload.github.com/PostgREST/postgrest/tar.gz/c1ea2f684ac2a8c7b7820a3462bc0e2fcef6f11f',
                 'd96570b76b474fe13f1632cd09c29ecb292f2188cc8b5a5d74553be2892cb476'),
    'postgres.tar.bz2': ('https://security.debian.org/debian-security/pool/updates/main/p/postgresql-15/postgresql-15_15.20.orig.tar.bz2',
                         '30e65cbbb771a39b553ed2df7e65622e65647aed55dbc19bd0fe853ff0a08442'),
    'ssl.deb': ('https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl-dev_3.0.22-1~deb12u2_amd64.deb',
                'c5f948bf6cd6e8e6e8539364bed3280ff67bc2e058de484a1f6cce8d5afcc90e'),
}


def checked(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('source checksum mismatch')
    return data


def fetch(cache, url, expected):
    path = cache / expected
    limit = 128 * 1024 * 1024
    if path.is_symlink():
        raise ValueError('symlink in source cache')
    if path.is_file():
        with path.open('rb') as stream:
            return checked(transport.read_bounded(stream, limit), expected)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=90) as response:
                data = checked(transport.read_bounded(response, limit), expected)
            with tempfile.TemporaryDirectory(dir=cache) as staging:
                download = Path(staging) / 'source'
                download.write_bytes(data)
                download.replace(path)
            return data
        except (OSError, IncompleteRead):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def check_fork(fork, files):
    """Bind every production Go file of the local replacement to the reviewed source inventory."""
    production = {p.name for p in fork.glob('*.go') if not p.name.endswith('_test.go')}
    if production != {'godotenv.go', 'parser.go'} or set(files) != production | {'go.mod'}:
        raise ValueError('unexpected godotenv source inventory')
    for filename, digest in files.items():
        checked((fork / filename).read_bytes(), digest)


def fork_version(evidence):
    files = evidence['files']
    if (evidence['module'] != './internal/forks/godotenv'
            or not AUTH[0].endswith('/' + evidence['revision']) or len(evidence['revision']) != 40
            or set(files) != {'godotenv.go', 'parser.go', 'go.mod'}
            or not all(re.fullmatch('[0-9a-f]{64}', value) for value in files.values())):
        raise ValueError('unexpected local module identity')
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    version = 'sha256:' + hashlib.sha256(encoded).hexdigest()
    if version != evidence['fork_version']:
        raise ValueError('local module version mismatch')
    return version


def check_embedded_fork(metadata):
    lines = [line.split() for line in metadata.splitlines()]
    pins = [i for i, line in enumerate(lines) if line[:2] == ['dep', 'github.com/joho/godotenv']]
    if (len(pins) != 1 or lines[pins[0]][2:] != ['v1.5.1']
            or lines[pins[0] + 1:pins[0] + 2] != [['=>', './internal/forks/godotenv', '(devel)']]):
        raise ValueError('missing embedded godotenv replacement')


def fork_receipt(source, executable):
    review = source['fork_review']
    checked((LOCK / 'godotenv_test.go.txt').read_bytes(), review['tests'])
    if (review['revision'] != source['revision'] or review['version'] != fork_version(source)
            or review['binary'] != executable):
        raise ValueError('stale fork review')
    return {'review': review, 'tests_passed': True}


def auth(cache, work):
    for dep in (GO, AUTH):
        with tarfile.open(fileobj=io.BytesIO(fetch(cache, *dep))) as source:
            source.extractall(work, filter='data')
    source, = work.glob('auth-*')
    fork = source / 'internal/forks/godotenv'
    evidence = transport.read_json(ROOT / 'toolkit/auth-source.json')
    fork_version(evidence)
    check_fork(fork, evidence['files'])
    for path in ('internal/utilities/postgres.go', 'internal/hooks/hookspgfunc/hookspgfunc_test.go'):
        file = source / path
        text = file.read_text()
        if text.count('"github.com/jackc/pgconn"') != 1:
            raise ValueError('unexpected pgconn imports')
        file.write_text(text.replace('"github.com/jackc/pgconn"', '"github.com/jackc/pgx/v5/pgconn"'))
    for file in ('go.mod', 'go.sum'):
        shutil.copyfile(LOCK / file, source / file)
    env = {'PATH': str(work / 'go/bin') + os.pathsep + os.defpath, 'HOME': str(work),
           'GOPATH': str(cache / 'gopath'), 'GOCACHE': str(cache / 'gocache'),
           'GOTOOLCHAIN': 'local', 'CGO_ENABLED': '0', 'GOAMD64': 'v1', 'GOOS': 'linux', 'GOARCH': 'amd64',
           'GOPROXY': 'https://proxy.golang.org|direct', 'GIT_TERMINAL_PROMPT': '0'}
    def go(*args):
        subprocess.run(['go', *args], env=env, cwd=source, check=True, timeout=1200)
    # Verify cached module digests before compiling or executing any Go code from GOPATH.
    go('mod', 'download')
    go('mod', 'verify')
    # An assembly include in gnark-crypto leaks the absolute module cache path even with -trimpath.
    check = fork / 'maz_fork_test.go'
    with check.open('xb') as stream:
        stream.write((LOCK / 'godotenv_test.go.txt').read_bytes())
    subprocess.run(['go', 'test', '-count=1', '-tags=purego', '-mod=readonly', './...'], cwd=fork,
                   env=dict(env, GOPROXY='off'), check=True, timeout=300)
    check.unlink()
    go('build', '-tags=purego', '-mod=readonly', '-buildvcs=false', '-trimpath', '-ldflags',
       '-X github.com/supabase/auth/internal/utilities.Version=v2.200.0-maz.1', '-o', str(work / 'auth'), '.')
    metadata = subprocess.check_output(['go', 'version', '-m', str(work / 'auth')], env=env, cwd=source,
                                       text=True, timeout=30)
    check_embedded_fork(metadata)
    if any((source / file).read_bytes() != (LOCK / file).read_bytes() for file in ('go.mod', 'go.sum')):
        raise ValueError('Go lock changed')
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        go('test', '-tags=purego', '-mod=readonly', './internal/utilities')


def add(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))


def package(cache, key, pin):
    name, version = key.split('/')
    pkg = f'{name}-{version}'
    url = 'https://hackage.haskell.org/package/' + pkg + '/'
    data = fetch(cache, url + pkg + '.tar.gz', pin['archive'])
    if pin['revision']:
        revision = fetch(cache, url + 'revision/' + str(pin['revision']) + '.cabal', pin['cabal'])
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as arc:
            revision = checked(arc.extractfile(f'{pkg}/{name}.cabal').read(), pin['cabal'])
    return pkg, data, key + '/' + name + '.cabal', revision


def check_numeric_sources(data):
    """Reject direct references even if the linker would inline or discard them."""
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for entry in archive:
            if entry.isfile() and entry.name.endswith(('.hs', '.lhs', '.hsc')):
                count += 1
                if re.search(rb'\breadFloat\b', transport.read_bounded(archive.extractfile(entry), 16 * 1024 * 1024)):
                    raise ValueError('review readFloat reference before rebuilding')
    return count


def sources(cache, path):
    pins = transport.read_json(LOCK / 'hackage.json')
    with tarfile.open(path, 'w') as arc:
        add(arc, 'rest.sh', (LOCK / 'rest.sh').read_bytes())
        add(arc, 'minimize.sh', (LOCK / 'minimize.sh').read_bytes())
        for name, pin in REST.items():
            data = fetch(cache, *pin)
            if name == 'rest.tgz' and not check_numeric_sources(data):
                raise ValueError('missing PostgREST sources')
            if name.endswith('.tgz'):
                add(arc, name[:-4] + '.tar', gzip.decompress(data))
            else:
                add(arc, name, data)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as index, concurrent.futures.ThreadPoolExecutor(6) as pool:
            for pkg, data, filename, revision in pool.map(lambda key: package(cache, key, pins[key]), sorted(pins)):
                check_numeric_sources(data)
                add(arc, f'package/{pkg}.tar.gz', data)
                add(index, filename, revision)
        add(arc, '00-index.tar.gz', stream.getvalue())


EVIDENCE = ('initial.status', 'builder.status', 'os-release', 'debian_version', 'headers.list', 'zlib.symbols',
            'numeric.symbols', 'numeric.map', 'core.modules', 'linked.txt', 'native.sha256')


def validate_numeric_map(data):
    """Check both discarded sections and a live control in the same GHC object."""
    expected = {}
    for fn, phase in [('Float', 'discarded'), ('Hex', 'linked')]:
        for section, suffix in [('text', 'info'), ('data', 'closure')]:
            expected[f'.{section}.ghczminternal_GHCziInternalziNumeric_read{fn}_{suffix}'] = phase
    origins = set()
    for line in data.decode('ascii').splitlines():
        phase, section, address, size, archive = line.split()
        if (expected.pop(section, None) != phase or not archive.endswith('.a(Numeric.o)')
                or not address.startswith('0x') or not size.startswith('0x') or int(size, 16) <= 0
                or (int(address, 16) == 0) != (phase == 'discarded')):
            raise ValueError('unexpected GHC link map entry')
        origins.add(archive)
    if expected or len(origins) != 1:
        raise ValueError('missing or inconsistent GHC link map evidence')


def validate_evidence(files, binary, lock):
    if lock['compiler'] != COMPILER or set(files) != set(EVIDENCE) or set(lock['files']) != set(EVIDENCE):
        raise ValueError('unexpected compiler evidence')
    if hashlib.sha256(binary).hexdigest() != lock['rest']:
        raise ValueError('PostgREST binary checksum mismatch')
    for name, data in files.items():
        if not data or len(data) > 2 ** 20:
            raise ValueError('invalid builder evidence size')
        if hashlib.sha256(data).hexdigest() != lock['files'][name]:
            raise ValueError(f'compiler evidence checksum mismatch: {name}')
    validate_numeric_map(files['numeric.map'])
    if b'GHCziInternalziNumeric_readFloat_info' not in files['numeric.symbols']:
        raise ValueError('no positive control for readFloat')
    if b'zipOpenNewFileInZip' in files['zlib.symbols'] or b' deflate' not in files['zlib.symbols']:
        raise ValueError('unexpected zlib symbol table')
    if not all(path in (b'/.', b'/usr') or path.startswith((b'/usr/include/', b'/usr/share/', b'/usr/lib/linux/uapi/'))
               or path in (b'/usr/include', b'/usr/share', b'/usr/lib', b'/usr/lib/linux', b'/usr/lib/linux/uapi') for path in files['headers.list'].splitlines()):
        raise ValueError('unexpected kernel header package content')


def rest(cache, work):
    path = work / 'inputs.tar'
    sources(cache, path)
    subprocess.run(['docker', 'pull', COMPILER], check=True, timeout=1200)
    with path.open('rb') as source, (work / 'result.tar').open('wb') as out:
        subprocess.run(['docker', 'run', '--rm', '--network=none', '--security-opt=no-new-privileges', '-i',
                        '-w', '/build', '--entrypoint', 'bash', COMPILER, '-ec',
                        'tar xf - && bash rest.sh >&2 && cp -L /etc/os-release /etc/debian_version . && '
                        'tar cf - rest postgrest/dist-newstyle/cache/plan.json ' + ' '.join(EVIDENCE)], stdin=source, stdout=out,
                       check=True, timeout=6500)
    with tarfile.open(work / 'result.tar') as result:
        plan = transport.loads_bounded(result.extractfile('postgrest/dist-newstyle/cache/plan.json').read())
        units = sorted({entry['pkg-name'] + '/' + entry['pkg-version'] for entry in plan['install-plan']})
        if units != transport.read_json(LOCK / 'units.json'):
            raise ValueError('Cabal plan differs from lock')
        binary = result.extractfile('rest').read(128 * 1024 * 1024 + 1)
        files = {name: result.extractfile(name).read(2 ** 20 + 1) for name in EVIDENCE}
        validate_evidence(files, binary, transport.read_json(LOCK / 'builder.json'))
        for name, data in files.items():
            (work / name).write_bytes(data)
        (work / 'rest').write_bytes(binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=ROOT / 'scratch/service-cache')
    parser.add_argument('--only', choices=['auth', 'rest'])
    args = parser.parse_args()
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, build in [('auth', auth), ('rest', rest)]:
        if args.only and name != args.only:
            continue
        with tempfile.TemporaryDirectory(dir=OUT) as tmp:
            work = Path(tmp)
            print('Building', name, flush=True)
            try:
                build(cache, work)
            except (OSError, IncompleteRead, ValueError, subprocess.SubprocessError) as error:
                print(f'::error::Service build failed {name} {type(error).__name__}', flush=True)
                raise
            expected = transport.read_json(LOCK / 'binaries.json')[name]['sha256']
            actual = hashlib.sha256((work / name).read_bytes()).hexdigest()
            if actual != expected:
                print(f'::error::Unexpected {name} digest {actual}', flush=True)
                raise ValueError('executable checksum mismatch')
            if name == 'auth':
                receipt = fork_receipt(transport.read_json(ROOT / 'toolkit/auth-source.json'), actual)
                path = work / 'fork-review.json'
                path.write_text(json.dumps(receipt), encoding='utf-8')
                path.replace(OUT / path.name)
            if name == 'rest':
                for file in EVIDENCE:
                    (work / file).replace(OUT / file)
            (work / name).replace(OUT / name)


if __name__ == '__main__':
    main()
