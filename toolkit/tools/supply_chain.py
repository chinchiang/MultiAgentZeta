"""Build the toolkit SBOM, provenance and advisory report (TK-SUP-002 through TK-SUP-004).

Run from the checkout with .venv/bin/python -I. Only isolated, offline package managers run in the pinned base images.
The offline inventory is deliberately separate from a passing audit.
"""
import argparse
import datetime as dt
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

import toolkit
from toolkit import acceptance, e1, image_guard, kong_image, security_layer, transport
from toolkit.tools import candidate, independent_review, rebuild_services as rebuild

SCHEMA_URL = 'https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json'
SCHEMA_HASH = '3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93'
DB = 'ghcr.io/aquasecurity/trivy-db:2'
ERRORS = (AttributeError, tarfile.TarError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, subprocess.SubprocessError, RecursionError)
SEVERITIES = {'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def now():
    return dt.datetime.now(dt.UTC)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def run(*cmd, cwd=ROOT, timeout=600):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, timeout=timeout).stdout


def source():
    """Commit alone would misidentify a local build with outstanding edits."""
    paths = run('git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard').split(b'\0')
    digest = hashlib.sha256()
    for name in sorted(set(paths) - {b''}):
        path = ROOT / os.fsdecode(name)
        digest.update(name + b'\0')
        if path.is_symlink():
            digest.update(b'link:' + os.fsencode(os.readlink(path)))
        else:
            digest.update(sha(path).encode() if path.is_file() else b'deleted')
        digest.update(b'\0')
    return {'commit': run('git', 'rev-parse', 'HEAD').decode().strip(),
            'dirty': bool(run('git', 'status', '--porcelain')), 'tree_sha256': digest.hexdigest()}


# Set by policy: the same limit as the candidate signing reads the artifact with (candidate.LIMIT). The local debug
# build was 12.8 MB on 2026-12-25 (rust/target/debug/maz-secrets); the release build is smaller.
PREBUILT_LIMIT = candidate.LIMIT
# What builds a prebuilt maz-secrets (#211): the job of supply-chain.yml that runs only the checkout, the toolchain
# check and cargo.
PREBUILT_BUILDER = 'https://github.com/chinchiang/MultiAgentZeta/.github/workflows/supply-chain.yml#build-maz-secrets'


def build(out, fetch=False, prebuilt=None):
    """Put maz-secrets in out and return the source it is of (TK-SUP-002). prebuilt is (path, 'sha256:<hex>'): CI's
    build job made the file apart from the audit (#211), which then takes exactly those bytes at that digest and runs
    no cargo. The toolchain is still checked: the provenance records the rustc version, and both jobs check the same
    pinned toolchain."""
    before = source()
    run(sys.executable, '-I', 'toolkit/tools/check_rust_toolchain.py')
    if prebuilt:
        path, expected = prebuilt
        with Path(path).open('rb') as stream:
            data = stream.read(PREBUILT_LIMIT + 1)
        require(len(data) <= PREBUILT_LIMIT, f'prebuilt maz-secrets is larger than {PREBUILT_LIMIT} bytes')
        require(re.fullmatch('sha256:[0-9a-f]{64}', expected or '')
                and 'sha256:' + hashlib.sha256(data).hexdigest() == expected,
                'prebuilt maz-secrets does not match the digest of the build job')
        target = out / 'maz-secrets'
        target.write_bytes(data)  # the bytes whose digest was checked, not the file read again
        target.chmod(0o755)
    else:
        if fetch:
            run('cargo', 'fetch', '--locked', '--manifest-path', 'rust/Cargo.toml')
        # A fresh target directory prevents an old binary from being attributed to this run.
        with tempfile.TemporaryDirectory() as target:
            run('cargo', 'build', '--release', '--locked', '--offline', '--manifest-path', 'rust/Cargo.toml',
                '--target-dir', target)
            shutil.copy2(Path(target) / 'release/maz-secrets', out / 'maz-secrets')
    require(before == source(), 'source changed during build')
    return before


def statement(out, revision, prebuilt=None):
    """The unsigned provenance of the three outputs. prebuilt: the digest a prebuilt maz-secrets was taken at, whose
    builder is then the build job (#211), not this tool."""
    materials = ['toolkit/requirements.lock', 'toolkit/bedrock.lock', 'rust/Cargo.lock', 'rust-toolchain.toml',
                 'toolkit/support-matrix.json', 'toolkit/kong_image.py', 'toolkit/image_guard.py', 'toolkit/security_layer.py', 'toolkit/security-updates.json', 'toolkit/image-evidence.json', 'toolkit/auth-source.json', '.github/supply-exceptions.toml', 'toolkit/tools/supply_chain.py',
                 'toolkit/tools/rebuild_services.py', 'toolkit/tools/supply_chain_evidence.py',
                 'toolkit/tools/independent_review.py',
                 'toolkit/tools/supply-chain.sh', 'toolkit/tools/install.sh', 'toolkit/tools/synthetic-fixtures.sha256']
    materials.extend('toolkit/rebuild/' + file for file in (
        'binaries.json', 'builder.json', 'applicability.json', 'godotenv_test.go.txt', 'native-fixes.json', 'minimize.sh', 'go.mod', 'go.sum', 'hackage.json', 'rest.sh', 'units.json'))
    return {'_type': 'https://in-toto.io/Statement/v1',
            'subject': [{'name': n, 'digest': {'sha256': sha(out / n)}}
                        for n in ('maz-secrets', 'bom.cdx.json', 'audit.json')],
            'predicateType': 'https://slsa.dev/provenance/v1',
            'predicate': {'buildDefinition': {
                'buildType': 'https://github.com/chinchiang/MultiAgentZeta/build/maz-secrets/v1',
                'externalParameters': {'source': revision, 'profile': 'release', 'locked': True, 'offline': True,
                                       **({'prebuilt': prebuilt} if prebuilt else {})},
                'resolvedDependencies': [{'uri': 'file:' + n, 'digest': {'sha256': sha(ROOT / n)}} for n in materials]},
                'runDetails': {'builder': {'id': PREBUILT_BUILDER if prebuilt else
                                           'https://github.com/chinchiang/MultiAgentZeta/toolkit/tools/supply_chain.py',
                                           'version': {'rustc': run('rustc', '--version').decode().strip(),
                                                       'python': sys.version.split()[0]}},
                               'metadata': {'finishedOn': now().isoformat()}}}}


def verify(out):
    doc = transport.read_json(out / 'provenance.json')
    expected = statement(out, source(), doc['predicate']['buildDefinition']['externalParameters'].get('prebuilt'))
    for key in ('_type', 'subject', 'predicateType'):
        require(doc[key] == expected[key], f'provenance mismatch: {key}')
    require(doc['predicate']['runDetails']['builder'] == expected['predicate']['runDetails']['builder'],
            'build tool versions differ')
    require(doc['predicate']['buildDefinition'] == expected['predicate']['buildDefinition'], 'build inputs differ')


def component(kind, name, version, ref, digest=None, **properties):
    item = {'type': kind, 'name': name, 'version': version, 'bom-ref': ref}
    if digest:
        require(re.fullmatch('[0-9a-f]{64}', digest), 'invalid SHA-256')
        item['hashes'] = [{'alg': 'SHA-256', 'content': digest}]
    if properties:
        item['properties'] = [{'name': 'maz:' + k, 'value': str(v)} for k, v in properties.items()]
    return item


def bedrock_packages():
    """Include the isolated smoke environment in SBOM and advisory matching."""
    lock = (ROOT / 'toolkit/bedrock.lock').read_text().replace(chr(92) + '\n', '')
    packages = {}
    for line in lock.splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        pin = re.fullmatch(r'([a-z0-9-]+)==([0-9.]+) +--hash=(sha256:[0-9a-f]{64})', line)
        require(pin and pin[1] not in packages, 'invalid Bedrock lock')
        packages[pin[1]] = dict(kind='python_package', component=pin[1], version=pin[2],
                                digest=pin[3], source='PyPI, toolkit/bedrock.lock')
    require('boto3' in packages, 'missing Bedrock SDK')
    return list(packages.values())


def inventory(found, crates, artifact):
    """Distinguish alternative locked wheels from a hash of an actual file."""
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())
    direct = set(project['project']['dependencies'] + project['build-system']['requires'])
    test_only = set(project['project'].get('optional-dependencies', {}).get('test', []))
    for line in (ROOT / 'toolkit/requirements.lock').read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            require(acceptance.LOCKED.match(line) or re.fullmatch(r'--hash=sha256:[0-9a-f]{64}(?: +\\)?', line),
                    'unsupported lock entry')
    locked = {c['component'] + '==' + c['version'] for c in found if c['kind'] == 'python_package'}
    require(direct | test_only <= locked, 'declared dependency missing or inconsistent with lock')
    items = []
    for c in found:
        kind, name, version = c['kind'], c['component'], c['version']
        ref = f'{kind}:{name}@{version}'
        typ = 'container' if kind.endswith('_image') else 'application' if kind == 'tool' else 'library'
        digest = c['digest']
        actual = digest[7:] if re.fullmatch('sha256:[0-9a-f]{64}', digest or '') else None
        item = component(typ, name, version, ref, actual, category=kind, source=c['source'], pin=digest)
        if kind == 'python_package':
            item['purl'] = f'pkg:pypi/{name}@{version}'
            pin = f'{name}=={version}'
            scope = ('optional' if c['source'].endswith('bedrock.lock') else 'installer' if name == 'pip'
                     else 'direct' if pin in direct else 'test' if pin in test_only else 'transitive')
            item['properties'].append({'name': 'maz:dependency', 'value': scope})
        items.append(item)
    for crate in crates:
        name, version = crate['name'], crate['version']
        item = component('library' if 'source' in crate else 'application', name, version,
                         f'cargo:{name}@{version}', crate.get('checksum'), source=crate.get('source', 'workspace'))
        if 'source' in crate:
            item['purl'] = f'pkg:cargo/{name}@{version}'
        items.append(item)
    versions = [c['version'] for c in crates if c['name'] == 'maz-secrets' and 'source' not in c]
    require(len(versions) == 1, 'missing or ambiguous maz-secrets version')
    items.append(component('file', 'maz-secrets', versions[0], 'artifact:maz-secrets', sha(artifact)))
    require(len({i['bom-ref'] for i in items}) == len(items), 'ambiguous component identity')
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'metadata': {'timestamp': now().isoformat(), 'component': {
                'name': 'multiagentzeta-toolkit', 'version': toolkit.__version__, 'type': 'application'}},
            'components': items, 'compositions': [{'aggregate': 'incomplete'}]}


def download(url, dest, expected):
    if dest.is_file() and sha(dest) == expected:
        return
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        path = Path(temp) / 'download'
        with urllib.request.urlopen(url, timeout=120) as response, path.open('wb') as output:
            remaining = 256 * 1024 * 1024
            while chunk := response.read(1024 * 1024):
                remaining -= len(chunk)
                require(remaining >= 0, 'download exceeds 256 MiB')
                output.write(chunk)
        require(sha(path) == expected, 'download checksum mismatch')
        path.replace(dest)


def scanner(cache, pin):
    """Only execute a verified Linux x86_64 binary, including on cache hits."""
    binary = cache / 'trivy'
    if not binary.is_file() or sha(binary) != pin['binary_sha256']:
        archive = cache / 'trivy.tar.gz'
        download(pin['source'], archive, pin['archive_sha256'])
        with tempfile.TemporaryDirectory(dir=cache) as temp, tarfile.open(archive, 'r:gz') as tar:
            path = Path(temp) / 'trivy'
            member = tar.getmember('trivy')
            require(member.isfile() and member.size <= 512 * 1024 * 1024, 'invalid Trivy executable')
            with tar.extractfile(member) as stream, path.open('wb') as output:
                shutil.copyfileobj(stream, output)
            require(sha(path) == pin['binary_sha256'], 'Trivy checksum mismatch')
            path.chmod(0o700)
            path.replace(binary)
    return binary


def db_info(cache, clock):
    info = transport.read_json(cache / 'db/db/metadata.json')
    require(info['Version'] == 2 and dt.datetime.fromisoformat(info['UpdatedAt']) <= clock
            < dt.datetime.fromisoformat(info['NextUpdate']), 'database missing, expired or from the future')
    return info


def database(cache, binary):
    try:
        return db_info(cache, now())
    except ERRORS:
        run(binary, 'image', '--cache-dir', cache / 'db', '--download-db-only', '--db-repository', DB,
            '--no-progress', cwd=cache)
        return db_info(cache, now())


def pypi(c):
    name, version = c['component'], c['version']
    require(re.fullmatch(r'[a-zA-Z0-9_.-]+', name) and re.fullmatch(r'[a-zA-Z0-9_.+-]+', version), 'invalid pin')
    url = f'https://pypi.org/pypi/{name}/{version}/json'
    with urllib.request.urlopen(url, timeout=30) as reply:
        raw = transport.read_bounded(reply, 16 * 1024 * 1024)
    doc = transport.loads_bounded(raw)
    require(doc['info']['version'] == version and doc['info']['yanked'] is False, 'withdrawn or mismatched version')
    hashes = {'sha256:' + f['digests']['sha256'] for f in doc['urls'] if not f['yanked'] and f['packagetype'] == 'bdist_wheel'}
    require(set(c['digest'].split(', ')) <= hashes, 'locked wheel unavailable or hash mismatch')
    require(isinstance(doc['vulnerabilities'], list), 'missing advisory list')
    findings = [{'id': v['id'], 'package': name, 'version': version, 'severity': 'UNKNOWN',
                 'fixed': v.get('fixed_in', [])} for v in doc['vulnerabilities'] if not v.get('withdrawn')]
    return {'source': url, 'snapshot_sha256': hashlib.sha256(raw).hexdigest(), 'findings': findings}


def parse_scan(doc, ref, expected_crates=None, *, runtime=None, builder=False):
    require(doc['SchemaVersion'] == 2, 'unsupported Trivy report')
    if builder:
        require(runtime is None and expected_crates is None and doc['ArtifactType'] == 'filesystem'
                and doc['Metadata']['OS']['Family'] == 'debian'
                and any(r.get('Class') == 'os-pkgs' and r.get('Type') == 'debian' for r in doc['Results']),
                'missing compiler distribution inventory')
    elif runtime is not None:
        layers = [runtime['update']] + ([runtime['layer']] if 'layer' in runtime else [])
        require(doc['ArtifactType'] == 'container_image' and doc['Metadata']['ImageID'] == runtime['runtime_id']
                and doc['Metadata']['DiffIDs'][-len(layers):] == layers, 'runtime content mismatch')
    elif expected_crates is None:
        require(doc['ArtifactType'] == 'container_image' and ref in doc['Metadata']['RepoDigests'],
                'image digest not confirmed')
    results = doc.get('Results', [])
    require(isinstance(results, list), 'invalid results')
    packages, findings, gaps = {}, [], []
    for result in results:
        for p in result.get('Packages', []):
            name, version = p['Name'], p.get('Version')
            require(isinstance(name, str) and name, 'missing package identity')
            if version and p.get('Release'):
                version = (str(p['Epoch']) + ':' if p.get('Epoch') else '') + version + '-' + p['Release']
            if not version:
                gaps.append(f'unversioned component: {name}')
                version = 'unknown'
            packages[name, version] = p.get('Identifier', {}).get('PURL')
        for v in result.get('Vulnerabilities', []):
            require(v['Severity'] in SEVERITIES and v['VulnerabilityID'], 'invalid advisory')
            findings.append({'id': v['VulnerabilityID'], 'package': v['PkgName'], 'version': v['InstalledVersion'],
                             'severity': v['Severity'], 'fixed': v.get('FixedVersion', '')})
    if not packages:
        gaps.append('no identifiable package inventory')
    if expected_crates is not None and not expected_crates.issubset(packages.keys()):
        gaps.append('unmatched Cargo.lock packages')
    if doc.get('Metadata', {}).get('OS', {}).get('EOSL'):
        gaps.append('operating system no longer supported')
    return {'source': ref, 'findings': findings, 'gaps': gaps, 'package_count': len(packages),
            'image_id': doc.get('Metadata', {}).get('ImageID'), 'diff_ids': doc.get('Metadata', {}).get('DiffIDs'),
            'os': doc.get('Metadata', {}).get('OS')}, packages


def scan(binary, cache, ref, crates=None, *, archive=None, runtime=None):
    with tempfile.TemporaryDirectory() as td:
        if archive is not None:
            require(runtime, 'unverified archive')
            args, target = ['image'], '--input=' + str(archive)
        elif crates is None:
            args = ['image', '--image-src', 'remote', '--platform', 'linux/amd64']
            target = ref
        else:
            shutil.copyfile(ROOT / 'rust/Cargo.lock', Path(td) / 'Cargo.lock')
            args, target = ['fs'], '.'
        raw = run(binary, *args, '--cache-dir', cache / 'db', '--skip-db-update', '--skip-version-check',
                  '--no-progress', '--offline-scan', '--scanners', 'vuln', '--list-all-pkgs',
                  '--format', 'json', target, cwd=td)
        return parse_scan(transport.loads_bounded(raw), ref, crates, runtime=runtime)


def references(c):
    repo = c['source'].rsplit(':', 1)[0]
    yield image_guard.digest_reference(c['source'], c['digest'])
    for prefix, mirror in [('public.ecr.aws/supabase/', 'ghcr.io/supabase/'),
                           ('public.ecr.aws/docker/library/', 'registry-1.docker.io/library/')]:
        if repo.startswith(prefix):
            yield mirror + repo[len(prefix):] + '@' + c['digest']


def hackage_findings(evidence):
    """Reviewed HSEC snapshot for the pinned binary. Numeric Cabal versions, exclusive fixed bound."""
    def parts(version):
        return tuple(int(n) for n in version.split('.'))

    # CVSS 3.1 classifications for reviewed vectors. New vectors default to blocking unknown.
    prefix = 'CVSS:3.1/AV:N/AC:'
    severity = {prefix + 'L/PR:N/UI:N/S:U/C:H/I:H/A:L': 'CRITICAL',
                prefix + 'L/PR:N/UI:N/S:U/C:N/I:N/A:H': 'HIGH',
                prefix + 'H/PR:N/UI:N/S:U/C:L/I:H/A:N': 'MEDIUM'}
    for advisory in evidence['hsec']:
        package = advisory['package']
        version = evidence['haskell_units'][package]
        for bounds in advisory['versions']:
            fixed = bounds.get('fixed', '')
            if parts(version) >= parts(bounds['introduced']) and (not fixed or parts(version) < parts(fixed)):
                yield {'id': advisory['id'], 'package': package, 'version': version, 'fixed': fixed,
                       'severity': severity.get(advisory['cvss'], 'UNKNOWN'), 'cvss': advisory['cvss'],
                       'source_commit': evidence['hsec_commit'], 'source_sha256': advisory['sha256']}
                break


def identify_fork(item, record, receipt=None):
    source = record['local_module_source']
    module = source['module']
    gap = 'unversioned component: ' + module
    if 'rebuilt_binary' not in record or gap not in record['gaps']:
        return
    require(record['rebuilt_binary'] == security_layer.binary_pin('auth') and record.get('verified_go_snapshot')
            and record['gaps'].count(gap) == 1, 'unverified Auth build')
    version = rebuild.fork_version(source)
    entries = [c for c in item['components'] if c['name'] == module and c['version'] == 'unknown']
    require(len(entries) == 1, 'ambiguous local module')
    entries[0]['version'] = version
    entries[0].pop('purl', None)
    record['fork_identity'] = dict(version=version, revision=source['revision'], module=module,
                                   executable=record['rebuilt_binary']['sha256'])
    record['gaps'].remove(gap)
    if receipt is None:
        record['gaps'].append('fork-specific advisory review pending: ' + module)
    else:
        require(receipt.get('tests_passed') is True
                and receipt == rebuild.fork_receipt(source, record['rebuilt_binary']['sha256']), 'invalid fork receipt')
        record['fork_review'] = receipt


def supplement(c, item, record):
    # These are reviewed observations of the pinned amd64 filesystem, not advisory coverage.
    name = c['component']
    if 'upstream' in record and name in ('rest', 'auth', 'busybox'):
        section = 'build_images' if name == 'busybox' else 'services'
        pin = e1.load_matrix()[section][name]
        require(c['digest'] == pin['digest'] and record['image_id'] == pin['compatibility']['runtime_id'],
                'unverified derived image')
        if name == 'busybox':
            return  # APK inventory checked in updated_scan. Never attach the old standalone SPDX.
        binary = security_layer.binary_pin(name)
        record['rebuilt_binary'] = binary
        item.setdefault('components', []).append(component(
            'file', binary['path'], binary['version'], item['bom-ref'] + '/rebuilt',
            binary['sha256'], evidence='toolkit/rebuild/binaries.json'))
    if name == 'auth':
        source = transport.read_json(ROOT / 'toolkit/auth-source.json')
        require(source['index_digest'] == c['digest'] and source['image_id'] == record.get('upstream', record)['image_id'],
                'stale GoTrue source evidence')
        record['local_module_source'] = source
        item.setdefault('components', []).append(component(
            'library', source['module'], 'git-tree:' + source['tree'], item['bom-ref'] + '/local-module',
            source=source['repository'] + '/tree/' + source['revision'] + source['module'][1:],
            evidence=source['slsa_blob'], limitations=source['limitations']))
        return
    if c['component'] == 'kong':
        pin = e1.load_matrix()['services']['kong']['compatibility']
        require(record['image_id'] == pin['runtime_id'] and pin['layer'] == kong_image.digest(kong_image.compatibility_layer()),
                'Kong base or compatibility layer differs')
        record['compatibility'] = pin
        item['properties'].extend({'name': 'maz:kong:' + k, 'value': v} for k, v in pin.items())
        item.setdefault('components', []).append(component(
            'file', 'opt/maz-kong/docker-entrypoint.sh', '1', item['bom-ref'] + '/launcher',
            hashlib.sha256(kong_image.START).hexdigest(), source='toolkit/kong_image.py'))
        return
    if c['component'] not in ('rest', 'busybox'):
        return
    evidence = transport.read_json(ROOT / 'toolkit/image-evidence.json')[c['component']]
    if 'rebuilt_binary' in record:
        base = record['upstream']
        require(base['image_id'] == evidence['image_id'] and base['diff_ids'] == evidence['diff_ids']
                and evidence['index_digest'] == c['digest'], 'unexpected PostgREST base')
        base['findings'].extend(hackage_findings(evidence))
        units = transport.read_json(ROOT / 'toolkit/rebuild/units.json')
        archives = transport.read_json(ROOT / 'toolkit/rebuild/hackage.json')
        require(archives.keys() <= set(units),
                'inconsistent Cabal plan')
        record['hsec_commit'] = evidence['hsec_commit']
        record['build_plan_units'] = len(units)
        for advisory in evidence['hsec']:
            matches = [key.split('/')[1] for key in units if key.split('/')[0] == advisory['package']]
            require(matches, 'missing reviewed package')
            for version in matches:
                record['findings'].extend(hackage_findings(dict(
                    evidence, hsec=[advisory], haskell_units={advisory['package']: version})))
        record['gaps'].append('static native library advisory coverage incomplete')
        for unit in units:
            package, version = unit.split('/')
            entry = archives.get(package + '/' + version, {})
            item['components'].append(component('library', package, version, item['bom-ref'] + '/unit/' + unit,
                                                entry.get('archive'), evidence='toolkit/rebuild/units.json'))
        return
    require(evidence['index_digest'] == c['digest'] and record['image_id'] == evidence['image_id']
            and record['diff_ids'] == evidence['diff_ids'] and evidence['files'], 'stale image evidence')
    for f in evidence['files']:
        path = f['path']
        item.setdefault('components', []).append(component(
            'file', path, f.get('version', 'unknown'), item['bom-ref'] + '/elf/' + path,
            f['sha256'], evidence='toolkit/image-evidence.json'))
    record['supplemental_elf_files'] = len(evidence['files'])
    if c['component'] == 'busybox':
        record['upstream_spdx'] = evidence['spdx']
        item.setdefault('properties', []).append({'name': 'maz:spdx-blob', 'value': evidence['spdx']['blob']})
    else:
        record['hsec_commit'] = evidence['hsec_commit']
        record['observed_haskell_units'] = len(evidence['haskell_units'])
        for name, version in evidence['haskell_units'].items():
            item['components'].append(component('library', name, version, item['bom-ref'] + '/hackage/' + name,
                                                evidence='GHC unit identifier in ' + evidence['files'][0]['sha256']))
        record['findings'].extend(hackage_findings(evidence))


def check_installed(name, packages):
    """A clean scan is insufficient if the scanner missed the updated packages."""
    expected = set()
    for filename in security_layer.pins()[name]['packages']:
        if filename.endswith('.apk'):
            pkg, version = re.fullmatch(r'(.+)-([0-9.]+-r[0-9]+)\.apk', filename).groups()
        else:
            pkg, version, arch = filename.split('_')
            require(arch == 'amd64.deb' and name == 'kong', 'unexpected distribution package')
            version = '1:' + version  # Ubuntu shadow epoch, omitted from pool filenames.
        expected.add((pkg, version))
    require(expected and expected.issubset(packages.keys()), 'missing installed security updates')


def updated_scan(binary, cache, name, ref, base, syft=None):
    section = 'build_images' if name == 'busybox' else 'services'
    pin = e1.load_matrix()[section][name]['compatibility']
    require(base['image_id'] == pin['base_id'], 'base config mismatch')
    run('docker', 'pull', '--platform=linux/amd64', ref)
    with tempfile.TemporaryDirectory() as directory:
        source, target = Path(directory) / 'base.tar', Path(directory) / 'updated.tar'
        update = security_layer.build(name, pin['base_id'])
        require(kong_image.digest(update) == pin['update'], 'security layer digest mismatch')
        run('docker', 'image', 'save', '-o', source, pin['base_id'])
        require(kong_image.assemble(source, target, pin['base_id'], name, update) == pin['runtime_id'],
                'runtime config mismatch')
        record, packages = scan(binary, cache, ref, archive=target, runtime=pin)
        if syft:
            # TK-SUP-002. Use the identical verified archive for both scanners, never a second tag lookup.
            executable, directory = syft
            run(executable, 'scan', 'docker-archive:' + str(target), '-q', '--source-name', ref.split('@')[0],
                '--source-version', pin['runtime_id'], '-o', f'cyclonedx-json={directory}/{name}.cdx.json')
    require(record['diff_ids'] == base['diff_ids'] + [pin['update']] + ([pin['layer']] if 'layer' in pin else []),
            'runtime ancestry mismatch')
    if name != 'rest':
        check_installed(name, packages)
    if name == 'auth':
        require({('github.com/jackc/pgx/v5', 'v5.13.0'), ('github.com/gobuffalo/pop/v6', 'v6.4.1')} <= packages.keys()
                and all(pkg != 'github.com/jackc/pgproto3/v2' for pkg, _ in packages), 'unexpected Go module graph')
    record['upstream'] = base
    record['security_update'] = {'packages': {}} if name == 'rest' else security_layer.pins()[name]
    record['gaps'].extend(gap for gap in base['gaps'] if gap not in record['gaps'])
    return record, packages


def verify_go_snapshot(cache, snapshot):
    """Reproduce the upstream module search. A local fork still needs independent review."""
    source, digest = snapshot['source'], snapshot['sha256']
    require(re.fullmatch(r'https://codeload[.]github[.]com/golang/vulndb/tar[.]gz/[a-f0-9]{40}', source)
            and re.fullmatch('[a-f0-9]{64}', digest) and snapshot['query'] == 'joho/godotenv',
            'invalid Go advisory source')
    prefix = 'vulndb-' + source.rsplit('/', 1)[1] + '/data/reports/'
    reports, matches = set(), []
    data = rebuild.fetch(cache, source, digest)
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for entry in archive:
            if not entry.name.startswith(prefix) or not entry.name.endswith('.yaml'):
                continue
            name = entry.name[len(prefix):]
            require(entry.isfile() and name not in reports and '/' not in name and 0 < entry.size <= 2 ** 20,
                    'invalid Go advisory entry')
            reports.add(name)
            if b'joho/godotenv' in archive.extractfile(entry).read().lower():
                matches.append(name)
    require(reports and type(snapshot['reports']) is int and len(reports) == snapshot['reports'], 'incomplete Go advisory snapshot')
    require(not matches and snapshot['matches'] == [], 'Go advisory match requires review')
    return dict(reports=len(reports), matches=matches, sha256=digest, source=source)


def image_scan(binary, cache, c, item, syft=None):
    for ref in references(c):
        try:
            record, packages = scan(binary, cache, ref)
        except subprocess.CalledProcessError:
            continue
        if c['component'] in ('auth', 'db', 'kong', 'rest', 'busybox'):
            try:
                record, packages = updated_scan(binary, cache, c['component'], ref, record, syft)
                item['properties'].append({'name': 'maz:runtime-id', 'value': record['image_id']})
                for filename, digest in record['security_update']['packages'].items():
                    item['properties'].append({'name': 'maz:package-sha256:' + filename, 'value': digest})
            except ERRORS as error:
                record['gaps'].append('runtime scan failed: ' + reason(error))
        if packages:
            item['components'] = []
            for i, ((name, version), purl) in enumerate(sorted(packages.items())):
                lib = component('library', name, version, item['bom-ref'] + f'/{i}')
                if purl:
                    lib['purl'] = purl
                item['components'].append(lib)
        try:
            supplement(c, item, record)
            if c['component'] == 'auth':
                snapshot = record['local_module_source']['advisory_snapshot']
                record['verified_go_snapshot'] = verify_go_snapshot(cache, snapshot)
                identify_fork(item, record, transport.read_json(rebuild.OUT / 'fork-review.json'))
        except ERRORS as error:
            record['gaps'].append('supplemental inventory: ' + reason(error))
        return record
    raise ValueError('pinned image unavailable from approved sources')


def exceptions(policy, today):
    """One exact HIGH finding, at most 30 days. Git review is the identity boundary."""
    fields = {'target', 'id', 'package', 'version', 'owner', 'approver', 'reason', 'issue', 'approved', 'expires'}
    require(set(policy) == {'exceptions'} and isinstance(policy['exceptions'], list), 'invalid exception policy')
    approvals = {}
    for entry in policy['exceptions']:
        require(set(entry) == fields and all(isinstance(entry[k], str) and entry[k].strip()
                for k in fields - {'approved', 'expires'}), 'incomplete exception')
        start, end = entry['approved'], entry['expires']
        require(type(start) is dt.date and type(end) is dt.date and start <= today < end <= start + dt.timedelta(days=30), 'invalid or expired exception')
        require(entry['owner'].strip().casefold() != entry['approver'].strip().casefold(), 'independent review required')
        key = (entry['target'], entry['id'], entry['package'], entry['version'])
        require(key not in approvals and all('*' not in part for part in key), 'duplicate or wildcard exception')
        approvals[key] = entry['issue']
    return approvals


def decide(records, approvals, *, compiler=None, fixed=None):
    blocked = not records
    for record in records:
        if record.get('gaps'):
            blocked = True
        for finding in record['findings']:
            key = (record['target'], finding['id'], finding['package'], finding['version'])
            level = finding['severity']
            finding.pop('verified_fixed', None)
            if record is compiler and (receipt := independent_review.approved_hit(fixed, level, *key[1:])):
                finding['verified_fixed'] = receipt
            elif level == 'HIGH' and key in approvals:
                finding['exception'] = approvals[key]
            elif level not in ('MEDIUM', 'LOW'):
                blocked = True
    return 'blocked' if blocked else 'passed'


def reason(error):
    # No child output, network URLs containing credentials or exception bodies in CI artifacts.
    if isinstance(error, ValueError) and type(error) is ValueError:
        return str(error)
    return type(error).__name__


# Static output independently reproduced with the locked GHC builder.
LIBFFI_SHA256 = 'ab68bbb4713fb2e075abb9e1eadc01fd59c8fd85849357ba5dbc01c4a743ad55'


def native_inventory(files, packages):
    """Require a source for every non-Haskell static archive selected by the linker."""
    versions = dict(packages.keys())
    origins = {
        'libpgcommon.a': 'postgresql', 'libpgport.a': 'postgresql', 'libpq.a': 'postgresql',
        'libCffi.a': 'libffi', 'libc.a': 'libc6-dev', 'libm-2.36.a': 'libc6-dev',
        'libgcc.a': 'libgcc-12-dev', 'libgcc_eh.a': 'libgcc-12-dev', 'libstdc++.a': 'libstdc++-12-dev',
        'libz.a': 'zlib1g-dev', 'libcrypto.a': 'libssl-dev', 'libssl.a': 'libssl-dev', 'libgmp.a': 'libgmp-dev'}
    versions.update(postgresql='15.20', libffi='3.8.3')
    linked = {p for p in files['linked.txt'].decode().splitlines() if '/libHS' not in p}
    measured = {}
    for line in files['native.sha256'].decode().splitlines():
        digest, _, path = line.partition('  ')
        name = Path(path).name
        require(path in linked and name in origins and name not in measured
                and re.fullmatch('[a-f0-9]{64}', digest), 'unknown or duplicate native archive')
        origin = origins[name]
        measured[name] = dict(package=origin, version=versions[origin], sha256=digest)
        linked.remove(path)
    require(not linked and measured.keys() == origins.keys(), 'missing native archive')
    require(measured['libCffi.a']['sha256'] == LIBFFI_SHA256, 'unexpected libffi archive')
    return measured


def native_advisories(archives, findings):
    """Cross-reference linked Debian packages without implying reachability or waiving builder findings."""
    matches = {}
    for name, info in archives.items():
        if info['package'] in ('postgresql', 'libffi'):
            continue  # Independently built from source, outside the dpkg inventory.
        matches.setdefault((info['package'], info['version']), []).append(name)
    result = []
    for finding in findings:
        key = finding['package'], finding['version']
        if key in matches:
            result.append(dict(finding, archives=sorted(matches[key])))
    return result


def source_fixes(postgres, ffi):
    """Only accept vendor rows with a unique fixed 15.x or libffi release."""
    pg, lib = {}, {}
    rows = re.findall(r'<tr[^>]*>(.*?)</tr>', postgres, re.S)
    for row in rows:
        ids = set(re.findall(r'CVE-[0-9]{4}-[0-9]+', row))
        if not ids:
            continue
        cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)
        fixes = re.findall(r'\b15\.([0-9]+)\b', cells[2]) if len(cells) >= 3 else []
        require(len(ids) == len(fixes) == 1 and not ids.intersection(pg), 'ambiguous PostgreSQL advisory')
        pg[ids.pop()] = '15.' + fixes[0]
    require(pg and set(pg) == set(re.findall(r'CVE-[0-9]{4}-[0-9]+', postgres)), 'missing PostgreSQL rows')
    for entry in ffi:
        ident = entry['ghsa_id']
        require(re.fullmatch('GHSA-([a-z0-9]{4}-){2}[a-z0-9]{4}', ident) and ident not in lib
                and entry['withdrawn_at'] is None and len(entry['vulnerabilities']) == 1, 'invalid libffi advisory')
        issue = entry['vulnerabilities'][0]
        fixed = issue['patched_versions']
        require(issue['package']['name'] == 'libffi' and re.fullmatch(r'3\.\d+\.\d+', fixed)
                and issue['vulnerable_version_range'].split(', ')[-1] == '< ' + fixed, 'unknown libffi range')
        lib[ident] = fixed
    require(lib, 'empty libffi advisory set')
    return {'postgresql': pg, 'libffi': lib}


def next_advisories(link):
    matches = re.findall(r'<([^>]+)>; rel="next"', link)
    require(len(matches) == 1 and re.fullmatch(
        r'https://api[.]github[.]com/repositories/321154/security-advisories[?]per_page=100&after=[a-zA-Z0-9%_-]+',
        matches[0]), 'unexpected libffi pagination')
    return matches[0]


def vendor_fixes():
    with urllib.request.urlopen('https://www.postgresql.org/support/security/15/', timeout=45) as response:
        pg = transport.read_bounded(response, 2 * 1024 * 1024).decode()
    ffi = []
    url = 'https://api.github.com/repos/libffi/libffi/security-advisories?per_page=100'
    seen = set()
    gh_headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'MultiAgentZeta-supply-chain'}
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if token:
        gh_headers['Authorization'] = f'Bearer {token}'
    for _ in range(10):
        require(url not in seen, 'repeated libffi cursor')
        seen.add(url)
        req = urllib.request.Request(url, headers=gh_headers)
        with urllib.request.urlopen(req, timeout=45) as response:
            rows = transport.loads_bounded(transport.read_bounded(response, 8 * 1024 * 1024))
            link = response.headers.get('Link', '')
        require(isinstance(rows, list), 'invalid advisory page')
        ffi.extend(rows)
        if 'rel="next"' not in link:
            break
        url = next_advisories(link)
    else:
        raise ValueError('incomplete libffi pagination')
    fixes = source_fixes(pg, ffi)
    baseline = transport.read_json(rebuild.LOCK / 'native-fixes.json')
    for name in fixes:
        require(baseline[name] and baseline[name].items() <= fixes[name].items(), 'vendor advisory history changed')
    return fixes


def assess_archives(record, packages, fixes):
    """Bind each comparison to the measured archive. Preserve every compiler finding."""
    inventory = {}
    for name, info in record['native_archives'].items():
        package, version = info['package'], info['version']
        if package in ('postgresql', 'libffi'):
            advisories = fixes[package]
            require(advisories, 'missing native advisories')
            hits = []
            for ident, fixed in advisories.items():
                if tuple(map(int, version.split('.'))) < tuple(map(int, fixed.split('.'))):
                    hits.append(ident)
            source = 'vendor'
        else:
            require((package, version) in packages, 'unmatched archive package')
            hits = [f['id'] for f in record['linked_debian_findings'] if name in f['archives']]
            source = 'debian'
        inventory[name] = dict(info, source=source, matches=sorted(hits))
    return inventory


def bind_reviews(record, reviews, packages):
    """Bind dated applicability observations to this exact build without changing release policy."""
    require(reviews['compiler'] == rebuild.COMPILER and reviews['evidence'] == record['evidence'],
            'stale compiler applicability evidence')
    require(set(reviews['packages']) == {'linux-libc-dev', 'zlib1g', 'zlib1g-dev'},
            'missing Critical package pins')
    for name, pin in reviews['packages'].items():
        require((name, pin['version']) in packages and rebuild.REST[pin['file']][1] == pin['sha256'],
                'unverified distribution package')
    comparisons = reviews['source_comparisons']
    for name, archive in [('libacl1', 'acl.tar.xz'), ('liblzma5', 'xz.tar.xz')]:
        comparison = comparisons[name]
        require(comparison['source_file'] == archive and comparison['upstream_sha256'] == rebuild.REST[archive][1],
                'stale upstream source comparison')
    indexed = {}
    for row in reviews['reviews']:
        key = row['package'], row['version'], row['id']
        require(key not in indexed and key[:2] in packages, 'stale or repeated applicability row')
        if pin := reviews['packages'].get(row['package']):
            require((row['version'], row['distribution'], row['source']) ==
                    (pin['version'], pin['release'], pin['source']), 'distribution mismatch')
        indexed[key] = row
    require({(name, pin['version'], 'CVE-2026-143060' if pin['source'] == 'linux' else 'CVE-2023-45853')
             for name, pin in reviews['packages'].items()} <= indexed.keys(), 'missing Critical review')
    for finding in record['findings']:
        key = finding['package'], finding['version'], finding['id']
        if key in indexed:
            finding['applicability'] = indexed[key]
    record['applicability_snapshot'] = dict(date=reviews['checked'], tracker_sha256=reviews['tracker_sha256'],
                                            packages=reviews['packages'], source_comparisons=comparisons)


def assess_compiler(record):
    """Each row remains independently blocking, even when several packages share an advisory."""
    for finding in record['findings']:
        if finding['severity'] not in ('CRITICAL', 'HIGH', 'UNKNOWN'):
            continue
        linked = sorted(n for n, a in record['native_archives'].items()
                        if (a['package'], a['version']) == (finding['package'], finding['version']))
        finding['assessment'] = {
            'archives': linked,
            'scope': 'static_archive' if linked else 'compiler_package',
            'action': 'upgrade_and_rebuild' if finding['fixed'] else 'review_upstream_and_rebuild',
            'severity_review_required': finding['severity'] == 'UNKNOWN',
            'reachability': 'unverified',
        }


def compiler_scan(binary, cache):
    """Check the actual disposable compiler stage, separately from the runtime filesystem."""
    lock = transport.read_json(rebuild.LOCK / 'builder.json')
    files = {}
    for name in rebuild.EVIDENCE:
        with (rebuild.OUT / name).open('rb') as stream:
            files[name] = stream.read(2 ** 20 + 1)
    with (rebuild.OUT / 'rest').open('rb') as stream:
        rest = stream.read(128 * 1024 * 1024 + 1)
    rebuild.validate_evidence(files, rest, lock)
    require(lock['rest'] == security_layer.binary_pin('rest')['sha256'], 'compiler output mismatch')
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / 'etc').mkdir()
        (root / 'var/lib/dpkg').mkdir(parents=True)
        for name in ('os-release', 'debian_version'):
            (root / 'etc' / name).write_bytes(files[name])

        def stage(name):
            (root / 'var/lib/dpkg/status').write_bytes(files[name])
            raw = run(binary, 'rootfs', '--cache-dir', cache / 'db', '--skip-db-update', '--skip-version-check',
                      '--no-progress', '--offline-scan', '--scanners', 'vuln', '--list-all-pkgs', '--format', 'json', '.',
                      cwd=root)
            report, packages = parse_scan(transport.loads_bounded(raw), rebuild.COMPILER, builder=True)
            expected = {tuple(package) for package in lock['packages'][name]}
            require(expected and packages.keys() == expected, 'incomplete compiler inventory')
            return report, packages

        upstream, _ = stage('initial.status')
        record, packages = stage('builder.status')
    record['upstream'] = upstream
    record['evidence'] = lock['files']
    record['scope'] = 'Debian packages after pruning and before compilation. Excludes host kernel and compiler binaries outside dpkg.'
    record['output_sha256'] = lock['rest']
    record['linked_archives'] = files['linked.txt'].decode().splitlines()
    record['native_archives'] = native_inventory(files, packages)
    record['pre_optimization'] = dict(dumps=len(files['core.modules'].splitlines()), readFloat_matches=0,
                                      modules_sha256=lock['files']['core.modules'])
    record['numeric_link_map'] = files['numeric.map'].decode('ascii').splitlines()
    record['linked_debian_findings'] = native_advisories(record['native_archives'], record['findings'])
    assess_compiler(record)
    try:
        bind_reviews(record, transport.read_json(rebuild.LOCK / 'applicability.json'), packages)
    except ERRORS as error:
        record['gaps'].append('compiler applicability: ' + reason(error))
    try:
        fixes = vendor_fixes()
        record['native_comparisons'] = assess_archives(record, packages, fixes)
        record['vendor_fixes'] = fixes
        for package, advisories in fixes.items():
            matching = [a for a in record['native_comparisons'].values() if a['package'] == package]
            require(matching, 'missing source archive')
            for ident in matching[0]['matches']:
                record['findings'].append(dict(id=ident, package=package, version=matching[0]['version'],
                                               severity='UNKNOWN', fixed=advisories[ident]))
    except ERRORS as error:
        record['gaps'].append('native vendor coverage: ' + reason(error))
    record['observations'] = [
        'Linked Debian findings match binary package names and versions. Reachability is unconfirmed.',
        'libCffi.a rebuilt from upstream libffi 3.8.3. Neither libffi nor PostgreSQL source builds are dpkg packages.',
        'The linker discarded the named Numeric.readFloat sections and retained readHex. No readFloat symbol in the unstripped ELF. Inlining not excluded.',
        'linux-libc-dev file list contains only UAPI headers and documentation paths. Check the actual host kernel separately.',
        'No zipOpenNewFileInZip symbol in the static or dynamic zlib libraries.',
        'No dpkg-source, systemd-homed, infocmp or Perl Archive::Tar in the build stage.',
        'ACL and XZ match Debian upstream archives. Packaging patches target examples, tools or tests.',
        'wcrtomb and wcsrtombs linked. C.UTF-8 required. No glibc exemption.',
        'X509v3_addr_validate_path linked. Reviewed libpq callback propagates errors. Other callers unassessed.']
    # Observations are for independent review. Never mutate severities or exempt findings.
    ref = 'builder:' + lock['files']['builder.status']
    item = component('application', 'PostgREST compiler environment', 'GHC 9.12.4', ref,
                     source=rebuild.COMPILER, inventory=lock['files']['builder.status'])
    item['components'] = []
    for i, ((name, version), purl) in enumerate(sorted(packages.items())):
        lib = component('library', name, version, f'{ref}/{i}')
        if purl:
            lib['purl'] = purl
        item['components'].append(lib)
    for key, (url, digest) in rebuild.REST.items():
        item['components'].append(component('file', key, 'sha256-' + digest, ref + '/' + key, digest, source=url))
    return record, item


def linked_sbom(binary, cache, out, builder, runtime_id):
    """Emit a companion CycloneDX for the origins of static archives, never a fictitious runtime OS."""
    raw = (rebuild.OUT / 'builder.status').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == builder['evidence']['builder.status'], 'changed linker inputs')
    origins = {(a['package'], a['version']) for a in builder['native_comparisons'].values()
               if a['source'] == 'debian'}
    sources = {name.encode() for name, _ in origins}
    blocks = [b for b in raw.split(b'\n\n') if b.startswith(b'Package: ') and b.splitlines()[0][9:] in sources]
    require(sources and len(blocks) == len(origins), 'missing archive package stanza')
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / 'etc').mkdir()
        (root / 'var/lib/dpkg').mkdir(parents=True)
        for name in ('os-release', 'debian_version'):
            data = (rebuild.OUT / name).read_bytes()
            require(hashlib.sha256(data).hexdigest() == builder['evidence'][name], 'changed origin OS')
            (root / 'etc' / name).write_bytes(data)
        (root / 'var/lib/dpkg/status').write_bytes(b'\n\n'.join(blocks) + b'\n\n')
        options = ('--cache-dir', cache / 'db', '--skip-db-update', '--skip-version-check', '--offline-scan',
                   '--no-progress')
        bom = transport.loads_bounded(run(binary, 'rootfs', *options, '--format', 'cyclonedx', '.', cwd=root))
        libs = {(c['name'], c['version']) for c in bom['components'] if c['type'] == 'library'}
        require(libs == origins, 'incomplete linked SBOM')
        bom['metadata']['properties'] = [
            {'name': 'maz:runtime-id', 'value': runtime_id},
            {'name': 'maz:executable-sha256', 'value': builder['output_sha256']}]
        path = out / 'rest-linked.cdx.json'
        write(path, bom)
        result = transport.loads_bounded(run(binary, 'sbom', *options, '--list-all-pkgs', '--format', 'json', path))
        write(out / 'rest-linked-advisories.json', result)
        return {'bom': sha(path), 'report': sha(out / 'rest-linked-advisories.json')}


def reconcile_static(out, runtime, rest, service, builder):
    from toolkit.tools import supply_chain_evidence
    supply_chain_evidence.verify_linked(out, runtime, rest, builder)
    syft = transport.read_json(out / 'rest.cdx.json')
    nix, = syft['components']
    locations = {p['name']: p['value'] for p in nix['properties']}
    # Only these four configuration files accompany the replaced ELF on this pinned base layer.
    base_layer = 'sha256:cba66a0224fa6f2e385c9b18de1df5bd1cdcde72f7f5fa32737e7af022a1d4fd'
    path = '/nix/store/rfhfwh3ck7lfxw5k72aykapssi62dlld-openssl-static-x86_64-unknown-linux-musl-3.6.3-etc'
    require(rest['diff_ids'] == [base_layer, e1.load_matrix()['services']['rest']['compatibility']['update']]
            and syft['metadata']['component']['version'] == runtime
            and locations['syft:location:0:layerID'] == base_layer and locations['syft:location:0:path'] == path,
            'unexpected PostgREST base inventory')
    units = transport.read_json(rebuild.LOCK / 'units.json')
    require(rest['build_plan_units'] == len(units) and len(rest['native_comparisons']) == 13
            and rest['hsec_commit'] and builder['vendor_fixes'], 'missing source advisory evidence')
    rest['static_inventory'] = dict(cabal_units=len(units), archives=len(rest['native_comparisons']),
                                    config_only=path, source='rebuild plan and measured link map')
    gap = 'no identifiable package inventory'
    rest['image_scanner_gaps'] = list(rest['gaps'])
    if gap in rest['gaps']:
        rest['gaps'].remove(gap)
        service['properties'] = [p for p in service['properties'] if p != {'name': 'maz:inventory-gap', 'value': gap}]


def attach_native(records, service, builder):
    gap = 'static native library advisory coverage incomplete'
    matched = [r for r in records if r.get('rebuilt_binary', {}).get('sha256') == builder['output_sha256']]
    require(len(matched) == 1 and gap in matched[0]['gaps'] and builder['native_comparisons'].keys()
            == builder['native_archives'].keys(), 'unbound native inventory')
    record = matched[0]
    record['native_comparisons'] = builder['native_comparisons']
    record['gaps'].remove(gap)
    service['properties'] = [p for p in service['properties'] if p != {'name': 'maz:inventory-gap', 'value': gap}]


def audit(cache, found, crates, bom, syft=None):
    records = []
    result = {'checked_at': now().isoformat(), 'checks': records, 'gaps': []}
    try:
        approvals = exceptions(tomllib.loads((ROOT / '.github/supply-exceptions.toml').read_text()), now().date())
    except ERRORS as error:
        result['gaps'].append('exception policy: ' + reason(error))
        approvals = {}
    try:
        pin = e1.load_matrix()['tools']['trivy']
        binary = scanner(cache, pin)
        result['database'] = {'repository': DB, 'scanner': pin['version'], **database(cache, binary)}
    except ERRORS as error:
        result['gaps'].append('Trivy unavailable: ' + reason(error))
        binary = None
    require(any(c['kind'] == 'python_package' for c in found), 'missing Python inventory')
    require(any(c['kind'] == 'service_image' for c in found) and any(c['kind'] == 'build_image' for c in found),
            'missing container inventory')
    for c, item in zip(found, bom['components']):
        if c['kind'] not in ('python_package', 'service_image', 'build_image'):
            continue
        target = item.get('purl') or c['source'].rsplit(':', 1)[0] + '@' + c['digest']
        try:
            if c['kind'] == 'python_package':
                record = pypi(c)
            else:
                require(binary, 'scanner unavailable')
                record = image_scan(binary, cache, c, item, syft)
                if 'upstream' in record:
                    target = target.split('@')[0] + '@' + record['image_id']
        except ERRORS as error:
            record = {'gaps': [reason(error)], 'findings': []}
        if record.get('gaps'):
            item['properties'].extend({'name': 'maz:inventory-gap', 'value': gap} for gap in record['gaps'])
        records.append({'target': target, **record})
        print(target, len(record['findings']), 'incomplete' if record.get('gaps') else 'checked', flush=True)
    builder = None
    try:
        require(binary, 'scanner unavailable')
        builder, item = compiler_scan(binary, cache)
        bom['components'].append(item)
        for service in bom['components']:
            if (service['bom-ref'].startswith('service_image:rest@')
                    and any(child.get('bom-ref') == service['bom-ref'] + '/rebuilt'
                            and child.get('hashes') == [{'alg': 'SHA-256', 'content': builder['output_sha256']}]
                            for child in service.get('components', []))):
                if builder.get('native_comparisons') and not builder['gaps']:
                    attach_native(records, service, builder)
                    if syft:
                        runtime = e1.load_matrix()['services']['rest']['compatibility']['runtime_id']
                        rest, = [r for r in records if r.get('image_id') == runtime]
                        rest['linked_sbom'] = linked_sbom(binary, cache, syft[1], builder, runtime)
                        reconcile_static(syft[1], runtime, rest, service, builder)
                for name, info in builder['native_archives'].items():
                    service.setdefault('components', []).append(component(
                        'file', name, info['version'], service['bom-ref'] + '/native/' + name,
                        info['sha256'], package=info['package'], evidence='PostgREST static link map'))
    except ERRORS as error:
        if builder is not None:
            builder['gaps'].append(reason(error))
        else:
            builder = {'gaps': [reason(error)], 'findings': []}
    compiler = {'target': 'postgrest-compiler@' + rebuild.COMPILER.split('@')[1], **builder}
    records.append(compiler)
    external = {(p['name'], p['version']) for p in crates if 'source' in p}
    if external:
        try:
            require(binary, 'scanner unavailable')
            rust, _ = scan(binary, cache, 'rust/Cargo.lock', external)
        except ERRORS as error:
            rust = {'gaps': [reason(error)], 'findings': []}
    else:
        rust = {'status': 'not_applicable', 'package_count': 0, 'findings': []}
    records.append({'target': 'Cargo.lock@sha256:' + sha(ROOT / 'rust/Cargo.lock'), **rust})
    if rust.get('gaps'):
        bom['metadata']['properties'] = [{'name': 'maz:cargo-gap', 'value': gap} for gap in rust['gaps']]
    fixed = {}
    try:
        fixed = independent_review.fixed_packages(compiler, now().date())
    except ERRORS as error:
        result['gaps'].append('distribution review: ' + reason(error))
    result['status'] = decide(records, approvals, compiler=compiler, fixed=fixed)
    if result['gaps']:
        result['status'] = 'blocked'
    return result


def blocking_summary(report):
    # Keep third-party text out of Actions commands and make failure causes visible without a log download.
    lines = []
    for record in report['checks']:
        counts = {k: 0 for k in ('CRITICAL', 'HIGH', 'UNKNOWN')}
        for v in record['findings']:
            if v['severity'] in counts and 'exception' not in v and 'verified_fixed' not in v:
                counts[v['severity']] += 1
        gaps = len(record.get('gaps', []))
        if gaps or any(counts.values()):
            target = re.sub(r'[^a-zA-Z0-9._/@:+-]', '_', record['target'].split('@')[0])[:120]
            totals = ' '.join(f'{name}={value}' for name, value in counts.items())
            lines.append(f'{target} {totals} gaps={gaps}')
    if report['gaps']:
        lines.append(f"Global policy, database or schema gaps={len(report['gaps'])}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True, help='new evidence directory under scratch/ or outside checkout')
    parser.add_argument('--cache', type=Path, default=ROOT / 'scratch/supply-cache')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--inventory-only', action='store_true', help='offline build only, no advisory or release decision')
    modes.add_argument('--verify', action='store_true', help='check local evidence against this checkout')
    parser.add_argument('--prebuilt', type=Path, help='take this maz-secrets instead of building one (CI build job)')
    parser.add_argument('--prebuilt-sha256', help='sha256:<hex> the --prebuilt file must have')
    args = parser.parse_args(argv)
    if (args.prebuilt is None) != (args.prebuilt_sha256 is None) or (args.prebuilt and args.verify):
        print('Supply-chain check failed: --prebuilt and --prebuilt-sha256 go together, and not with --verify',
              file=sys.stderr)
        return 2
    out, cache = args.out.resolve(), args.cache.resolve()
    try:
        if args.verify:
            verify(out)
            print('Local subject and build input digests match. This does not verify a signature.')
            return 0
        for path in (out, cache):
            require(not path.is_relative_to(ROOT) or path.is_relative_to(ROOT / 'scratch'), 'use scratch/ for outputs')
        out.mkdir(parents=True, exist_ok=False)
        found, changes, kinds = acceptance.repository_components()
        require(acceptance._supply_chain(found, changes, kinds)['result'] == 'passed', 'AG-17 pin or change record missing')
        crates = tomllib.loads((ROOT / 'rust/Cargo.lock').read_text())['package']
        external = [c for c in crates if 'source' in c]
        require(all(c['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
                    and c.get('checksum') for c in external), 'unsupported Cargo source')
        revision = build(out, fetch=bool(external) and not args.inventory_only,
                         prebuilt=(args.prebuilt, args.prebuilt_sha256) if args.prebuilt else None)
        found.extend(bedrock_packages())
        bom = inventory(found, crates, out / 'maz-secrets')
        if args.inventory_only:
            report = {'status': 'not_evaluated', 'checks': [], 'gaps': ['offline inventory only']}
        else:
            import jsonschema
            cache.mkdir(parents=True, exist_ok=True)
            syft = os.environ.get('MAZ_VERIFIED_SYFT')
            report = audit(cache, found, crates, bom, (syft, out.parent) if syft else None)
            schema = cache / 'bom-1.6.schema.json'
            try:
                download(SCHEMA_URL, schema, SCHEMA_HASH)
                jsonschema.Draft7Validator(transport.read_json(schema)).validate(bom)
            except (*ERRORS, jsonschema.ValidationError) as error:
                report['gaps'].append('CycloneDX schema: ' + reason(error))
                report['status'] = 'blocked'
        require(source() == revision, 'checkout changed during audit')
        write(out / 'bom.cdx.json', bom)
        write(out / 'audit.json', report)
        write(out / 'provenance.json', statement(out, revision, args.prebuilt_sha256 if args.prebuilt else None))
        verify(out)
        if report['status'] == 'blocked':
            prefix = '::error title=Supply chain::' if os.environ.get('GITHUB_ACTIONS') == 'true' else 'Blocked: '
            for line in blocking_summary(report):
                print(prefix + line)
        print('Supply chain:', report['status'], report['gaps'])
        return int(report['status'] == 'blocked')
    except ERRORS as error:
        print('Supply-chain check failed:', reason(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
