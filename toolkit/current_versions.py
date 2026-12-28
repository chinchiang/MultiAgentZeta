"""The owner's pointer to the versions in force (〈定義：測試授權紀錄〉 目前版本, 〈定義：確認清單〉 目前版本, #220).

A signature says the owner signed a record once; it does not say the record is the one they stand by now. One who
keeps an older version and its signature could reference it after the owner replaced it. So the owner also signs a
short-lived pointer that lists the digests of the authorizations and confirmation lists in force, valid for at most
MAX_DAYS: the ScanManifest names where it is (by path only, since a digest would let an old pointer be named too),
and a record the pointer does not list is not current. An old pointer can still be named until it expires; that
is the window a rollback has left.
"""
import re
from datetime import timedelta

from toolkit import control, signature, transport

# 〈定義：測試授權紀錄〉 目前版本: valid for at most a week after it was issued (the owner's decision on #220)
MAX_DAYS = 7
FIELDS = {'schema_version', 'issued_at', 'valid_until', 'authorizations', 'confirmation_lists'}
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')  # as the report's schema writes a digest


class CurrentVersionsUnusable(Exception):
    """〈定義：測試授權紀錄〉 目前版本: the pointer is missing, malformed, not signed by the owner, or not valid at the
    time of the run."""


def _digests(doc, name):
    values = doc.get(name)
    if not isinstance(values, list) or not all(isinstance(v, str) and DIGEST.fullmatch(v) for v in values):
        raise CurrentVersionsUnusable(f'{name} must be a list of digests, sha256: and 64 lowercase hexadecimal digits')
    return values


def problem(current, now):
    """Why the pointer, as a report records it, was not valid at now, or None (〈定義：測試授權紀錄〉 目前版本): its
    times are ISO 8601 UTC, valid_until is after issued_at and at most MAX_DAYS after it, and now is in between.
    The run asks it at its start; report.validate asks it of the time the report says the run checked."""
    issued, until = control.utc_time(current.get('issued_at')), control.utc_time(current.get('valid_until'))
    if issued is None or until is None:
        return 'issued_at and valid_until must be ISO 8601 UTC times'
    if not issued < until <= issued + timedelta(days=MAX_DAYS):
        return f'it is valid until {current["valid_until"]}, more than {MAX_DAYS} days after it was issued or not after it'
    if now < issued:
        return f'it is issued at {current["issued_at"]}, after the run starts'
    if until <= now:
        return f'it expired at {current["valid_until"]}: the owner signs a new one'
    return None


def read(ref, source_root, owner, now):
    """The pointer the ScanManifest reference {path} names (〈定義：測試授權紀錄〉 目前版本), as the report shows it:
    path, digest, issued_at, valid_until, the two lists of digests and the owner's signature.
    CurrentVersionsUnusable when it is missing, inside the sample source, unreadable (〈定義：JSON 檔的巢狀上限〉),
    malformed, valid for more than MAX_DAYS, not valid at now, or not signed by owner for the purpose of a pointer."""
    path = ref.get('path') if isinstance(ref, dict) else None
    if not isinstance(path, str) or not path.strip() or set(ref) != {'path'}:
        raise CurrentVersionsUnusable('current_versions (目前版本) is missing: the ScanManifest names the owner\'s '
                                      'signed pointer to the versions in force by its path, {"path": ...}')
    try:
        control.outside_source(path, source_root, 'current versions')
        doc, data = transport.read_json_file(path)  # the digest is of the bytes parsed
    except control.RecordUnusable as e:
        raise CurrentVersionsUnusable(str(e)) from e
    except transport.MISSING as e:
        raise CurrentVersionsUnusable(f'the current versions {path} do not exist') from e
    except (OSError, ValueError) as e:
        raise CurrentVersionsUnusable(f'the current versions {path} cannot be read: '
                                      f'{transport.unreadable_reason(e)}') from e
    if not isinstance(doc, dict) or set(doc) != FIELDS or doc.get('schema_version') != '1':
        raise CurrentVersionsUnusable(f'{path} is no pointer to current versions: it has exactly '
                                      f'{", ".join(sorted(FIELDS))}')
    said = problem(doc, now)
    if said:
        raise CurrentVersionsUnusable(f'{path}: {said}')
    authorizations, lists = _digests(doc, 'authorizations'), _digests(doc, 'confirmation_lists')
    digest = control.bytes_digest(data)
    try:
        signed = signature.verify(path, digest, signature.CURRENT_VERSIONS, owner)
    except signature.SignatureUnusable as e:
        raise CurrentVersionsUnusable(str(e)) from e
    return {'path': path, 'digest': digest, 'issued_at': doc['issued_at'], 'valid_until': doc['valid_until'],
            'authorizations': authorizations, 'confirmation_lists': lists, 'signature': signed}
