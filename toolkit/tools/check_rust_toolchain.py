"""Compare the Rust toolchain in use with the one the support matrix pins (TK-SUP-002, TK-SCP-001).

    python3 -I toolkit/tools/check_rust_toolchain.py

Prints the toolchain found. Exit status 0 when its version, commit, compiler digest and toolchain digest are the
pinned ones and rust-toolchain.toml names the same version; 1 when anything differs or cannot be read. Run by CI
before the Rust components are built, so that what was built is what the matrix says.

The compiler digest is of bin/rustc alone, a small launcher: the compiler is the librustc_driver library it loads,
and cargo and the standard library are other files again. The toolchain digest covers every file the components
of the minimal profile installed (COMPONENTS), as their manifests in lib/rustlib list them: the digest of the lines
"<sha256>  <path>", sorted by path. The same files are in the dist archives of the release, so the pin can be made
from those archives, verified against the release's channel manifest, without installing anything.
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
PINNED_FIELDS = ('version', 'commit', 'binary_sha256', 'toolchain_sha256')
TARGET = 'x86_64-unknown-linux-gnu'
COMPONENTS = ('rustc', 'cargo', 'rust-std')  # the minimal profile on this target
# rustup names a component's manifest with its target (manifest-rustc-x86_64-unknown-linux-gnu); the dist archive
# names it without one (rustc), except the standard library, which is of one target in both
# What rustup writes of its own about what it installed: not in any dist archive, so not in the pin
BOOKKEEPING = re.compile(r'lib/rustlib/(manifest-.*|components|rust-installer-version|multirust-.*)')


def _run(argv):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=120, cwd=REPO)
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return None
    return done.stdout if done.returncode == 0 else None


def found_toolchain(run=_run, which=shutil.which):
    """The toolchain cargo would use here: {'version', 'commit', 'binary', 'binary_sha256', 'toolchain_sha256'}; a
    value is None when it could not be learned. rustup's `rustc` is a shim, so the compiler itself is asked of rustup first."""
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
            'binary_sha256': digest, 'toolchain_sha256': toolchain_digest(Path(located).parent.parent) if located else None}


class Unreadable(Exception):
    """What of the toolchain's components could not be read."""


def _manifest(root, component):
    for name in (f'manifest-{component}-{TARGET}', f'manifest-{component}'):
        path = root / 'lib' / 'rustlib' / name
        if path.is_file():
            return path
    raise Unreadable(f'no manifest of {component} in {root / "lib" / "rustlib"}')


def toolchain_entries(root):
    """{path: sha256} of the files COMPONENTS installed under the toolchain directory root, without rustup's
    bookkeeping. A manifest lists `file:<path>` and `dir:<path>`; a directory stands for every file under it.
    Raises Unreadable, saying what, when a manifest, a line of it or a file cannot be read, and when the
    directory holds a file or a symbolic link that no manifest lists."""
    entries = {}
    for component in COMPONENTS:
        manifest = _manifest(root, component)
        try:
            lines = manifest.read_text(encoding='utf-8').splitlines()
        except (OSError, ValueError) as e:
            raise Unreadable(f'{manifest} cannot be read: {e}') from None
        for line in filter(str.strip, lines):
            kind, _, rel = line.partition(':')
            if kind == 'file':
                paths = [root / rel]
            elif kind == 'dir':
                paths = sorted(p for p in (root / rel).rglob('*') if p.is_file())
            else:
                raise Unreadable(f'{manifest} has a line that is neither file: nor dir: ({line[:80]!r})')
            for path in paths:
                rel_path = path.relative_to(root).as_posix()
                if BOOKKEEPING.fullmatch(rel_path):
                    continue
                try:
                    entries[rel_path] = hashlib.sha256(path.read_bytes()).hexdigest()
                except OSError as e:
                    raise Unreadable(f'{path}, listed in {manifest.name}, cannot be read: {e.strerror or e}') from None
    if not entries:
        raise Unreadable(f'the manifests in {root / "lib" / "rustlib"} list no file')
    # #175: a file no component installed is in no manifest and so in no digest, yet the compiler may load it
    extra = sorted(rel for rel in (p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_symlink() or p.is_file())
                   if rel not in entries and not BOOKKEEPING.fullmatch(rel))
    if extra:
        more = f' and {len(extra) - 5} more' if len(extra) > 5 else ''
        raise Unreadable(f'{root} holds files that no component installed: {", ".join(extra[:5])}{more}')
    return entries


def toolchain_digest(root):
    """The digest of the sorted lines "<sha256>  <path>" of toolchain_entries(root), or None when they cannot be
    read; toolchain_problem() says why."""
    try:
        entries = toolchain_entries(root)
    except Unreadable:
        return None
    return hashlib.sha256(''.join(f'{d}  {r}\n' for r, d in sorted(entries.items())).encode('utf-8')).hexdigest()


def toolchain_problem(root):
    """Why toolchain_digest(root) is None, or None when it is not."""
    try:
        toolchain_entries(root)
    except Unreadable as e:
        return str(e)
    return None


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
    for name in ('version', 'commit', 'binary', 'binary_sha256', 'toolchain_sha256'):
        print(f'rustc {name}: {found[name]}', file=out)
    if found['binary'] and found['toolchain_sha256'] is None:  # what could not be read, in the log of the run
        print(f'rustc toolchain not read: {toolchain_problem(Path(found["binary"]).parent.parent)}', file=err)
    wrong = problems(pinned, found, toolchain_text)
    for problem in wrong:
        print(f'not the pinned toolchain: {problem}', file=err)
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
