"""Secret scanning and masking (〈定義：機密掃描與遮罩〉; TK-SEC-001 to TK-SEC-006, TK-SEC-010, TK-SEC-011).

Interface:
  Scanner(salt)                      the built-in scanner of this version
  Scanner.scan(text) -> [hit]        where the secrets of a text are; a hit never holds the value
  Scanner.mask(text) -> (text, hits) the text with each secret replaced by a typed placeholder
  mask_tree(scanner, value) -> (value, hits)   the same over every text of a JSON value, verified
  scan_project(scanner, project) -> record     what the files of a project hold, by kind of file
  ScanFailed                         the scan did not complete or its result could not be verified

Nothing here keeps or returns the value of a secret: a hit has the type, the place, the rule version and a
keyed hash of the value (TK-SEC-005). Nothing here tries a secret against any service: whether it is still
valid is not checked, so it is treated as valid (TK-SEC-006).

A scanner misses what its rules do not describe. Masked content is therefore not thereby fit to send anywhere
(TK-SEC-004); what may leave is decided by the data routing, which this module knows nothing of.
"""
import base64
import hashlib
import hmac
import json
import re
import threading
import time
from pathlib import Path

from toolkit import control

MIN_SALT_BYTES = 16  # minimum length of a project-level secret salt in the control zone
RULE_VERSION = 'secret-rules-v2'  # v2: ASCII-only boundaries, case-insensitive URL scheme (#109)
VALIDITY = 'assumed_valid'  # TK-SEC-006: never verified, so never taken as expired
TIME_LIMIT = 10.0  # seconds one scan may take before its result is not used (TK-SEC-002)
FILE_LIMIT = 2 * 1024 * 1024  # bytes of one file that are scanned; a larger file is listed as not scanned

# A boundary is an ASCII letter, digit or underscore and nothing else (#109). `\b` would be wrong here: a str pattern
# counts CJK characters as word characters, so a key written straight after Chinese text (`金鑰AKIA…`) had no
# boundary before it and went unmasked.
_B = r'(?<![A-Za-z0-9_])'
_E = r'(?![A-Za-z0-9_])'
_JWT = r'eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}'
# (type, pattern, the group that is the secret). Order matters only where two rules could match one place.
RULES = (
    ('private_key', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----', re.S), 0),
    ('supabase_secret', re.compile(r'sb_secret_[A-Za-z0-9_-]{16,}'), 0),
    ('openai_key', re.compile(_B + r'sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}'), 0),
    ('google_api_key', re.compile(_B + r'AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])'), 0),
    ('github_token', re.compile(_B + r'gh[pousr]_[A-Za-z0-9]{20,}'), 0),
    ('aws_access_key', re.compile(_B + r'AKIA[0-9A-Z]{16}' + _E), 0),
    ('jwt', re.compile(_JWT), 0),  # typed further by its payload, see _jwt_type
    ('connection_password', re.compile(_B + r'(?i:[a-z][a-z0-9+.-]*)://[^\s:/@\'"]+:([^\s@/\'"]{4,})@'), 1),
    ('assigned_secret', re.compile(
        r'(?i)' + _B + r'[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_TOKEN|API_KEY|SERVICE_ROLE_KEY)[A-Z0-9_]*'
        r'''\s*[:=]\s*["']([^"'\s<>]{12,})["']'''), 1),
)
# TK-SEC-010: what the rules leave alone on purpose, with why. Nothing else is ignored.
IGNORED = (
    {'pattern': 'sb_publishable_*', 'reason': 'a Supabase publishable key is made to be public; it is bound by RLS (TK-SEC-011)'},
    {'pattern': 'JWT whose role is anon', 'reason': 'the legacy anon key is made to be public; it is bound by RLS'},
    {'pattern': 'JWT whose payload cannot be read or names no service role',
     'reason': 'a token of a user session is handled by the identity rules (TK-IDN-005), not found in source files'},
    {'pattern': '<SECRET:type:fp=…>', 'reason': 'a placeholder this scanner wrote: it holds no value'},
)
PLACEHOLDER = re.compile(r'<SECRET:[a-z_]+:fp=[0-9a-f]{16}>')
# 〈定義：機密掃描與遮罩〉 掃描範圍: the kind of a file, by where it is and what it is called.
BUILD_DIRS = ('.next', 'dist', 'build', 'out', 'public', '.vercel', '.output')
CONFIG_NAMES = re.compile(r'(^\.env(\..+)?$)|(\.(toml|ya?ml|json|ini|conf|cfg|properties)$)')
SKIPPED_DIRS = ('.git', 'node_modules')
KINDS = ('source', 'config', 'build_artifact')


class ScanFailed(Exception):
    """The scan did not complete, took too long, or what it produced still holds a secret (TK-SEC-002)."""


def read_salt(path, digest, source_root):
    """The project-level secret salt from a control-zone file (〈定義：機密掃描與遮罩〉 佔位符, TK-SEC-003,
    TK-SEC-005). Returns the salt bytes (>= MIN_SALT_BYTES); raises control.RecordUnusable when the file is
    inside the sample source, missing, tampered with, malformed, or shorter than MIN_SALT_BYTES."""
    doc = control.read(path, digest, source_root, 'secret salt')
    if not isinstance(doc, dict) or set(doc) != {'salt'} or not isinstance(doc['salt'], str):
        raise control.RecordUnusable('secret salt must be an object {"salt": "<secret string>"}')
    salt = doc['salt'].encode('utf-8')
    if len(salt) < MIN_SALT_BYTES:
        raise control.RecordUnusable(f'secret salt must be at least {MIN_SALT_BYTES} bytes')
    return salt


def _jwt_type(token):
    """'supabase_service_role_jwt' for a JWT whose payload names the service role, else None (IGNORED)."""
    try:
        body = token.split('.')[1]
        payload = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
    except (ValueError, IndexError, UnicodeDecodeError):
        return None
    return 'supabase_service_role_jwt' if isinstance(payload, dict) and payload.get('role') == 'service_role' else None


class Scanner:
    """The built-in scanner. salt is the project's: the same secret gives the same fingerprint in every run of
    the project, and the fingerprint cannot be computed without the salt."""
    rule_version = RULE_VERSION

    def __init__(self, salt):
        self._salt = salt if isinstance(salt, bytes) else str(salt).encode('utf-8')

    def _fingerprint(self, value):
        return hmac.new(self._salt, value.encode('utf-8'), hashlib.sha256).hexdigest()[:16]

    def _spans(self, text):
        found = []
        for kind, pattern, group in RULES:
            for m in pattern.finditer(text):
                start, end = m.span(group)
                if kind == 'jwt':
                    kind_here = _jwt_type(m.group(0))
                    if kind_here is None:
                        continue
                else:
                    kind_here = kind
                if PLACEHOLDER.fullmatch(text[start:end]) or any(s < end and start < e for s, e, _ in found):
                    continue
                found.append((start, end, kind_here))
        return sorted(found)

    def scan(self, text):
        """The secrets of a text, in order: [{'type', 'line', 'fingerprint', 'rule_version', 'validity'}]."""
        return [{'type': kind, 'line': text.count('\n', 0, start) + 1, 'fingerprint': self._fingerprint(text[start:end]),
                 'rule_version': RULE_VERSION, 'validity': VALIDITY} for start, end, kind in self._spans(text)]

    def mask(self, text):
        """(the text with every secret replaced by <SECRET:type:fp=…>, the hits) (TK-SEC-003)."""
        hits, out, at = self.scan(text), [], 0
        for (start, end, kind), hit in zip(self._spans(text), hits):
            out += [text[at:start], f'<SECRET:{kind}:fp={hit["fingerprint"]}>']
            at = end
        return ''.join(out) + text[at:], hits


def _checked(scanner, call, *args):
    """A call of the scanner that either completed in time or failed as ScanFailed. The scanner is a seam: one
    that raises, or takes longer than TIME_LIMIT, has not scanned (TK-SEC-002)."""
    if TIME_LIMIT <= 0:
        raise ScanFailed(f'the secret scan took longer than {TIME_LIMIT:g} seconds')
    box = {}

    def _run():
        try:
            box['result'] = call(*args)
        except BaseException as exc:  # whatever a scanner raises, the content is not sent
            box['error'] = exc

    started = time.monotonic()
    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(timeout=TIME_LIMIT)
    if worker.is_alive() or time.monotonic() - started > TIME_LIMIT:
        raise ScanFailed(f'the secret scan took longer than {TIME_LIMIT:g} seconds')
    if 'error' in box:
        exc = box['error']
        if isinstance(exc, ScanFailed):
            raise exc
        raise ScanFailed(f'the secret scan did not complete: {type(exc).__name__}') from None
    return box['result']


def mask_text(scanner, text):
    """(masked text, hits), verified: a second scan of the masked text finds nothing. Raises ScanFailed."""
    masked, hits = _checked(scanner, scanner.mask, text)
    if not isinstance(masked, str) or _checked(scanner, scanner.scan, masked):
        raise ScanFailed('the masked content could not be verified: a scan of it still finds a secret')
    return masked, hits


def mask_tree(scanner, value):
    """(value with every text in it masked, all hits): the keys of objects as well as the values. The value is
    not changed; a masked copy is returned. Raises ScanFailed, and then nothing of the value may be sent."""
    if hasattr(scanner, 'mask_batch'):
        strings = []

        def collect(node):
            if isinstance(node, str):
                strings.append(node)
            elif isinstance(node, list):
                for n in node:
                    collect(n)
            elif isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(k, str):
                        strings.append(k)
                    collect(v)

        collect(value)
        first = _checked(scanner, scanner.mask_batch, strings)
        masked_strings = [m for m, _ in first]
        hits = [h for _, found in first for h in found]
        verify = _checked(scanner, scanner.mask_batch, masked_strings)
        if any(found for _, found in verify):
            raise ScanFailed('the masked content could not be verified: a scan of it still finds a secret')
        it = iter(masked_strings)

        def rebuild(node):
            if isinstance(node, str):
                return next(it)
            if isinstance(node, list):
                return [rebuild(n) for n in node]
            if isinstance(node, dict):
                return {next(it) if isinstance(k, str) else k: rebuild(v) for k, v in node.items()}
            return node

        return rebuild(value), hits

    hits = []

    def walk(node):
        if isinstance(node, str):
            masked, found = mask_text(scanner, node)
            hits.extend(found)
            return masked
        if isinstance(node, list):
            return [walk(n) for n in node]
        if isinstance(node, dict):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in node.items()}
        return node
    return walk(value), hits


def kind_of(relative):
    """The kind of a project file by its path: a build artifact (what a browser can download, with source maps),
    a configuration file (with public environment files), or source."""
    parts = Path(relative).parts
    if any(p in BUILD_DIRS for p in parts[:-1]) or parts[-1].endswith('.map'):
        return 'build_artifact'
    return 'config' if CONFIG_NAMES.search(parts[-1]) else 'source'


def scan_project(scanner, project):
    """What the files of a project hold (TK-SEC-010, TK-SEC-011). Returns

      {'rule_version', 'ignored', 'files': {kind: files scanned}, 'not_scanned': [{'file', 'reason'}],
       'findings': [{'type', 'file', 'kind', 'line', 'fingerprint', 'rule_version', 'validity', 'frontend'}]}

    Every regular file under the project is read, whatever it is called: build output and source maps are
    scanned, not skipped. A file that cannot be read as text, or is too large, is listed and is not thereby
    clean. A secret in a build artifact is in what a browser downloads: `frontend` says so. Raises ScanFailed."""
    root = Path(project)
    files, not_scanned, findings = dict.fromkeys(KINDS, 0), [], []
    for path in sorted(p for p in root.rglob('*') if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(root).as_posix()
        if any(part in SKIPPED_DIRS for part in path.relative_to(root).parts):
            continue
        try:
            if path.stat().st_size > FILE_LIMIT:
                not_scanned.append({'file': relative, 'reason': f'larger than {FILE_LIMIT} bytes'})
                continue
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as e:
            not_scanned.append({'file': relative, 'reason': f'cannot be read as text: {type(e).__name__}'})
            continue
        kind = kind_of(relative)
        files[kind] += 1
        findings += [{**hit, 'file': relative, 'kind': kind, 'frontend': kind == 'build_artifact'}
                     for hit in _checked(scanner, scanner.scan, text)]
    return {'rule_version': scanner.rule_version, 'ignored': [dict(i) for i in IGNORED],
            'skipped_directories': list(SKIPPED_DIRS), 'files': files, 'not_scanned': not_scanned, 'findings': findings}
