"""Signing control-zone records in tests (#215): an SSH key made for this test process, and the allowed signers
file that trusts it, put in place of the toolkit's trusted-signers by setting signature.TRUSTED_SIGNERS here, in
the process. A real run trusts only the file in the repository; nothing a run is given (the ScanManifest, an
argument, the environment) can point elsewhere.
"""
import atexit
import shutil
import subprocess
import tempfile
from pathlib import Path

from toolkit import signature

OWNER = 'app-owner'  # roles.app_owner of the test authorization (test_scan.AUTHORIZATION)
_KEYS = Path(tempfile.mkdtemp(prefix='maz-signing-'))
atexit.register(shutil.rmtree, _KEYS, ignore_errors=True)


def new_key(name):
    """(private key path, public key line) of a fresh ed25519 key."""
    path = _KEYS / name
    subprocess.run([signature.SSH_KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', str(path)],
                   check=True, capture_output=True, timeout=30)
    return path, path.with_suffix('.pub').read_text(encoding='ascii').strip()


def signers_file(entries, name='allowed_signers'):
    """An allowed signers file of (principal, public key line, namespaces) entries."""
    path = _KEYS / name
    path.write_text(''.join(f'{p} namespaces="{",".join(ns)}" {key}\n' for p, key, ns in entries), encoding='ascii')
    return path


def sign(path, namespace, key=None):
    """Sign the file at path for namespace with key (the test owner's by default): path.sig beside it."""
    Path(str(path) + '.sig').unlink(missing_ok=True)
    subprocess.run([signature.SSH_KEYGEN, '-Y', 'sign', '-q', '-f', str(key or OWNER_KEY), '-n', namespace, str(path)],
                   check=True, capture_output=True, timeout=30)
    return Path(str(path) + '.sig')


OWNER_KEY, OWNER_PUBLIC = new_key('owner')
TRUSTED = signers_file([(OWNER, OWNER_PUBLIC, signature.NAMESPACES)])
signature.TRUSTED_SIGNERS = TRUSTED  # this process only: the test owner's key is the one trusted
