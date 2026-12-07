"""Compare the Docker Engine in use with the one the support matrix pins (TK-SUP-002, TK-SCP-001, #147).

    python3 -I toolkit/tools/check_docker_engine.py

Prints the engine found. Exit status 0 when its version, the revision of the package it came from and the digest
of the dockerd program are the pinned ones; 1 when anything differs or cannot be read. Run by CI after it installs
the engine, so that what the environment tests ran on is what the matrix says. The package archive keeps only the
latest revision of the package: when a new one is published this check fails until the matrix is verified against
it and updated. The run-time check of an environment (toolkit/e1.py) compares the version only.

containerd and runc, which the engine runs containers with, come from the same archive as packages of their own
(#153): the revision of each and the digest of its program are compared in the same way. Their version is not
asked of the programs; the revision of the package and the digest say what was installed.
"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MATRIX = REPO / 'toolkit' / 'support-matrix.json'
PACKAGE = 'docker.io'
PINNED_FIELDS = ('version', 'source', 'package', 'binary_sha256')
# The same revision of the package is built more than once (amd64v3, amd64); the matrix may pin the dockerd of
# another build under this name, and a machine that got either build is on the pinned engine.
OTHER_BUILDS = 'binary_sha256_other_builds'
# The engine's runtime: the name of the tool in the matrix, which is also its package and its program.
RUNTIME = ('containerd', 'runc')


def _run(argv):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return None
    return done.stdout if done.returncode == 0 else None


def found_engine(run=_run, which=shutil.which):
    """The engine in use here: {'version', 'package', 'binary', 'binary_sha256'}; a value is None when it could
    not be learned. The version is the one the running daemon reports, the digest that of the dockerd on the path."""
    version = (run(['docker', 'version', '--format', '{{.Server.Version}}']) or '').strip()
    revision = (run(['dpkg-query', '-W', '-f=${Version}', PACKAGE]) or '').strip()
    located = which('dockerd')
    digest = None
    if located:
        try:
            digest = hashlib.sha256(Path(located).read_bytes()).hexdigest()
        except OSError:
            digest = None
    return {'version': version or None, 'package': f'{PACKAGE} {revision}' if revision else None,
            'binary': located or None, 'binary_sha256': digest}


def found_package(name, run=_run, which=shutil.which):
    """A runtime component in use here: {'package', 'binary', 'binary_sha256'}; None for what was not learned."""
    revision = (run(['dpkg-query', '-W', '-f=${Version}', name]) or '').strip()
    located = which(name)
    digest = None
    if located:
        try:
            digest = hashlib.sha256(Path(located).read_bytes()).hexdigest()
        except OSError:
            digest = None
    return {'package': f'{name} {revision}' if revision else None, 'binary': located or None, 'binary_sha256': digest}


def pinned_digests(pinned):
    """The digests of dockerd the matrix accepts: the pinned one, then those of the package's other builds."""
    others = pinned.get(OTHER_BUILDS)
    others = [d for d in others.values() if isinstance(d, str) and d] if isinstance(others, dict) else []
    return [pinned['binary_sha256'], *others]


def problems(pinned, found, tool='docker-engine', compared=('version', 'package')):
    """Why the component in use is not the pinned one; an empty list when it is. pinned is the support matrix's
    tools[tool]; every pinned field must be there, and what could not be learned is not a match. compared names
    the fields that are compared besides the digest."""
    if not isinstance(pinned, dict):
        return [f'the support matrix has no tools.{tool}']
    out = [f'the support matrix pins no {name} of {tool}' for name in PINNED_FIELDS
           if not (isinstance(pinned.get(name), str) and pinned[name])]
    if out:
        return out
    for name in compared:
        if found.get(name) != pinned[name]:
            out.append(f'{tool} {name} is {found.get(name) or "not known"}, the support matrix pins {pinned[name]}')
    accepted = pinned_digests(pinned)
    if found.get('binary_sha256') not in accepted:
        out.append(f'{tool} binary_sha256 is {found.get("binary_sha256") or "not known"}, '
                   f'the support matrix pins {" or ".join(accepted)}')
    return out


def runtime_problems(tools, found_by_name):
    """problems() of each runtime component: its package revision and the digest of its program."""
    return [problem for name in RUNTIME
            for problem in problems(tools.get(name), found_by_name[name], tool=name, compared=('package',))]


def main(out=sys.stdout, err=sys.stderr):
    try:
        tools = json.loads(MATRIX.read_text(encoding='utf-8')).get('tools', {})
        pinned = tools.get('docker-engine')
    except (OSError, ValueError, AttributeError) as e:
        print(f'cannot read the pins: {e}', file=err)
        return 1
    found = found_engine()
    for name in ('version', 'package', 'binary', 'binary_sha256'):
        print(f'docker-engine {name}: {found[name]}', file=out)
    runtime = {name: found_package(name) for name in RUNTIME}
    for tool, got in runtime.items():
        for name in ('package', 'binary', 'binary_sha256'):
            print(f'{tool} {name}: {got[name]}', file=out)
    wrong = problems(pinned, found) + runtime_problems(tools, runtime)
    for problem in wrong:
        print(f'not the pinned engine: {problem}', file=err)
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
