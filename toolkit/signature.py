"""Signatures of control-zone records (〈定義：測試授權紀錄〉 簽章, 〈定義：確認清單〉 簽章, #215, TK-ENV-002).

A digest only says the bytes did not change; who issued them it cannot say. The application owner signs the test
authorization and the confirmation list with an SSH key (`ssh-keygen -Y sign`, one namespace for each kind of
record), and the signature sits beside the record as `<record>.sig`. It is verified against the allowed signers
file of this repository (`toolkit/trusted-signers`), which changes only through a reviewed pull request: nothing a
run is given, neither the ScanManifest nor an argument nor the environment, can point at another one, so the one
who writes the ScanManifest cannot trust a key of their own.
"""
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from toolkit import control, transport

SSH_KEYGEN = '/usr/bin/ssh-keygen'
REPOSITORY_SIGNERS = Path(__file__).resolve().with_name('trusted-signers')
TRUSTED_SIGNERS = REPOSITORY_SIGNERS  # the tests put a file of their own here, in their own process only
AUTHORIZATION = 'MultiAgentZeta-authorization'
CONFIRMATION_LIST = 'MultiAgentZeta-confirmation-list'
CURRENT_VERSIONS = 'MultiAgentZeta-current-versions'  # 〈定義：測試授權紀錄〉 目前版本: the owner's pointer (#220)
NAMESPACES = (AUTHORIZATION, CONFIRMATION_LIST, CURRENT_VERSIONS)
LIMIT = 64 * 1024  # an ed25519 SSH signature is about 300 bytes; 64 KiB leaves room for any key type ssh-keygen signs with
TIMEOUT = 10  # seconds; a verification takes milliseconds, as for the review signatures (tools/independent_review.py)
_FINGERPRINT = re.compile(r'key (SHA256:[A-Za-z0-9+/]{43})\b')


class SignatureUnusable(Exception):
    """The record has no signature, or none the trusted signers file allows for that principal and purpose."""


def _read_signature(path):
    """The bytes of the signature at path, at most LIMIT + 1 of them; a FIFO, a device or a directory is no
    signature and is refused without waiting on it."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SignatureUnusable(f'{path} is not a regular file')
        with os.fdopen(fd, 'rb') as f:
            fd = None
            return f.read(LIMIT + 1)  # never more than one byte past the limit, whatever the file holds
    finally:
        if fd is not None:
            os.close(fd)


def verify(path, digest, namespace, principal):
    """{'principal', 'key_fingerprint', 'digest'} of the signature of the record at path (〈定義：測試授權紀錄〉 簽章,
    〈定義：確認清單〉 簽章): by a key the trusted signers file lists for principal and namespace, over the bytes whose
    digest is digest (the one the ScanManifest gives), which the result names. SignatureUnusable otherwise: no
    signature, bytes that changed, another key, principal or namespace, or ssh-keygen that cannot tell; never an
    exception of another kind (CODING_STANDARDS rule 7)."""
    path = Path(path)
    if not isinstance(principal, str) or not principal.strip() or any(ord(c) < 32 or c == '\x7f' for c in principal):
        raise SignatureUnusable(f'the application owner {principal!r} is no name a key can be listed for')
    try:
        data = path.read_bytes()
        sig = _read_signature(f'{path}.sig')
    except transport.MISSING as e:  # missing, which is not unreadable
        raise SignatureUnusable(f'{path} has no signature ({path}.sig): the application owner signs it with '
                                f'ssh-keygen -Y sign -n {namespace}') from e
    except (OSError, ValueError) as e:  # ValueError: a path no file can have (a NUL)
        raise SignatureUnusable(f'{path} or its signature cannot be read: {transport.unreadable_reason(e)}') from e
    if control.bytes_digest(data) != digest:
        raise SignatureUnusable(f'{path} does not match its digest {digest}: it changed after it was referenced')
    if len(sig) > LIMIT:
        raise SignatureUnusable(f'{path}.sig is larger than {LIMIT} bytes: no SSH signature is')
    if not TRUSTED_SIGNERS.is_file():
        raise SignatureUnusable(f'the trusted signers file {TRUSTED_SIGNERS} is missing: no key is trusted')
    try:
        with tempfile.TemporaryDirectory() as directory:
            detached = Path(directory) / 'record.sig'  # the bytes read, so the file cannot change under the check
            detached.write_bytes(sig)
            done = subprocess.run([SSH_KEYGEN, '-Y', 'verify', '-f', str(TRUSTED_SIGNERS), '-I', principal,
                                   '-n', namespace, '-s', str(detached)], input=data, capture_output=True,
                                  timeout=TIMEOUT, check=False, env=transport.child_env())  # TK-IDN-005
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SignatureUnusable(f'{SSH_KEYGEN} could not verify the signature of {path}: {e}') from e
    found = _FINGERPRINT.search(done.stdout.decode('ascii', 'replace'))
    if done.returncode != 0 or not found:
        raise SignatureUnusable(f'{path}.sig is not a signature of {principal} for {namespace} by a key '
                                f'{TRUSTED_SIGNERS.name} lists')
    return {'principal': principal, 'key_fingerprint': found.group(1), 'digest': digest}
