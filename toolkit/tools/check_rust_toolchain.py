"""Compare the Rust toolchain in use with the one the support matrix pins (TK-SUP-002, TK-SCP-001).

    python3 -I toolkit/tools/check_rust_toolchain.py

Prints the toolchain found. Exit status 0 when its version, commit and compiler digest are the pinned ones and
rust-toolchain.toml names the same version; 1 when anything differs or cannot be read. Run by CI before the Rust
components are built, so that what was built is what the matrix says.
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MATRIX = REPO / 'toolkit' / 'support-matrix.json'
TOOLCHAIN_FILE = REPO / 'rust-toolchain.toml'
PINNED_FIELDS = ('version', 'commit', 'binary_sha256')


def _run(argv):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=120, cwd=REPO)
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return None
    return done.stdout if done.returncode == 0 else None


def found_toolchain(run=_run, which=shutil.which):
    """The toolchain cargo would use here: {'version', 'commit', 'binary', 'binary_sha256'}; a value is None
    when it could not be learned. rustup's `rustc` is a shim, so the compiler itself is asked of rustup first."""
    said = run(['rustc', '--version', '--verbose']) or ''
    fields = dict(re.findall(r'^([a-z-]+):\s*(\S+)\s*$', said, re.M))
    located = (run(['rustup', 'which', 'rustc']) or '').strip() or which('rustc')
    digest = None
    if located:
        try:
            digest = hashlib.sha256(Path(located).read_bytes()).hexdigest()
        except OSError:
            digest = None
    return {'version': fields.get('release'), 'commit': fields.get('commit-hash'), 'binary': located or None,
            'binary_sha256': digest}


def channel(toolchain_text):
    """The version rust-toolchain.toml names, or None."""
    try:
        value = tomllib.loads(toolchain_text).get('toolchain', {}).get('channel')
    except (tomllib.TOMLDecodeError, AttributeError):
        return None
    return value if isinstance(value, str) else None


def problems(pinned, found, toolchain_text):
    """Why the toolchain in use is not the pinned one; an empty list when it is. pinned is the support matrix's
    tools.rustc; every pinned field must be there, and what could not be learned does not count as a match."""
    if not isinstance(pinned, dict):
        return ['the support matrix has no tools.rustc']
    out = [f'the support matrix pins no {name} of rustc' for name in PINNED_FIELDS
           if not (isinstance(pinned.get(name), str) and pinned[name])]
    if out:
        return out
    for name in PINNED_FIELDS:
        if found.get(name) != pinned[name]:
            out.append(f'rustc {name} is {found.get(name) or "not known"}, the support matrix pins {pinned[name]}')
    named = channel(toolchain_text)
    if named != pinned['version']:
        out.append(f'rust-toolchain.toml names {named or "no version"}, the support matrix pins {pinned["version"]}')
    return out


def main(out=sys.stdout, err=sys.stderr):
    try:
        pinned = json.loads(MATRIX.read_text(encoding='utf-8')).get('tools', {}).get('rustc')
        toolchain_text = TOOLCHAIN_FILE.read_text(encoding='utf-8')
    except (OSError, ValueError, AttributeError) as e:
        print(f'cannot read the pins: {e}', file=err)
        return 1
    found = found_toolchain()
    for name in ('version', 'commit', 'binary', 'binary_sha256'):
        print(f'rustc {name}: {found[name]}', file=out)
    wrong = problems(pinned, found, toolchain_text)
    for problem in wrong:
        print(f'not the pinned toolchain: {problem}', file=err)
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
