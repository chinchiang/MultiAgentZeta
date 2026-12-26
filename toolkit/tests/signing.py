"""Signing control-zone records in tests (#215): an SSH key made for this test process, and the allowed signers
file that trusts it, put in place of the toolkit's trusted-signers by setting signature.TRUSTED_SIGNERS here, in
the process. A real run trusts only the file in the repository; nothing a run is given (the ScanManifest, an
argument, the environment) can point elsewhere.
"""
import atexit
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from toolkit import control, signature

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
    """Sign the file at path for namespace with key (the test owner's by default): path.sig beside it. An
    authorization or a list the test owner signs becomes one of their current versions (#220): the pointer of
    this process (POINTER) is written and signed again to list it."""
    _sign(path, namespace, key)
    if key is None and namespace in _SIGNED:
        _SIGNED[namespace].append(control.file_digest(path))
        current_versions(POINTER)
    return Path(str(path) + '.sig')


def _sign(path, namespace, key=None):
    Path(str(path) + '.sig').unlink(missing_ok=True)
    subprocess.run([signature.SSH_KEYGEN, '-Y', 'sign', '-q', '-f', str(key or OWNER_KEY), '-n', namespace, str(path)],
                   check=True, capture_output=True, timeout=30)


def current_versions(path=None, issued_at=None, days=7, authorizations=None, confirmation_lists=None, key=None,
                     signed=True):
    """A pointer to the current versions (〈定義：測試授權紀錄〉 目前版本, #220) at path (a new file by default),
    issued at issued_at (now by default) for days, listing what the test owner has signed so far unless told
    otherwise, and signed by key (the owner's) unless signed is False. Returns the ScanManifest reference {path}."""
    issued = issued_at or datetime.now(timezone.utc).replace(microsecond=0)
    path = Path(path) if path else Path(tempfile.mkdtemp(dir=_KEYS)) / 'current-versions.json'
    doc = {'schema_version': '1', 'issued_at': control.utc_text(issued),
           'valid_until': control.utc_text(issued + timedelta(days=days)),
           'authorizations': list(_SIGNED[signature.AUTHORIZATION] if authorizations is None else authorizations),
           'confirmation_lists': list(_SIGNED[signature.CONFIRMATION_LIST] if confirmation_lists is None
                                      else confirmation_lists)}
    path.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    Path(str(path) + '.sig').unlink(missing_ok=True)
    if signed:
        _sign(path, signature.CURRENT_VERSIONS, key)
    return {'path': str(path)}


_SIGNED = {signature.AUTHORIZATION: [], signature.CONFIRMATION_LIST: []}  # digests the test owner signed
POINTER = _KEYS / 'current-versions.json'  # the pointer every ScanManifest of the tests references (#220)
OWNER_KEY, OWNER_PUBLIC = new_key('owner')
TRUSTED = signers_file([(OWNER, OWNER_PUBLIC, signature.NAMESPACES)])
signature.TRUSTED_SIGNERS = TRUSTED  # this process only: the test owner's key is the one trusted
current_versions(POINTER)  # none signed yet: the tests sign records, and with them this pointer
