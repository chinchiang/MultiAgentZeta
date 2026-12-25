"""Records in the control zone: the confirmation list (〈定義：確認清單〉) and the test authorization
record (〈定義：測試授權紀錄〉).

A record lives outside the sample source, where the code under test cannot write it, and a
ScanManifest references it by path and content digest. A record whose file is gone is not used, and
is never replaced by a new one: that would drop what people recorded in it (TK-REQ-004, TK-ENV-002).
"""
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from toolkit import transport


class RecordUnusable(Exception):
    """A control-zone record cannot be used: inside the sample source, missing, unreadable or with another digest."""


def outside_source(path, source_root, what):
    """path resolved, when it is outside source_root; a record inside the sample source could be written by
    the code under test. Check it before acting on the record's behalf, e.g. before opening an issue."""
    try:
        path, root = Path(path).resolve(), Path(source_root).resolve()
    except ValueError as e:  # a path no file can have, such as one with a NUL: no record there to use
        raise RecordUnusable(f'{path!r} is not a path a {what} can have: {e}') from e
    if path == root or root in path.parents:
        raise RecordUnusable(f'{path} is inside the sample source; the {what} belongs in the control zone')
    return path


def bytes_digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def text_digest(text):
    return bytes_digest(text.encode('utf-8'))


def json_digest(obj):
    return text_digest(json.dumps(obj, sort_keys=True, ensure_ascii=False))


def file_digest(path):
    return bytes_digest(Path(path).read_bytes())


def nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def present(path):
    """Whether there is a file at path. RecordUnusable when one may be there but cannot be reached, such as in a
    directory that cannot be searched: that is unreadable, not missing (〈定義：JSON 檔的巢狀上限〉)."""
    try:
        return transport.exists(path)
    except OSError as e:
        raise RecordUnusable(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e
    except ValueError as e:  # a path no file can have, such as one with a NUL, as in outside_source()
        raise RecordUnusable(f'{path!r} is not a path a record can have: {e}') from e


def write(path, doc, source_root, what='record'):
    """Write the record to the control zone and return its digest, for the ScanManifest to reference.
    what names the record in errors."""
    path = outside_source(path, source_root, what)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Unique temp file in the same directory, then atomic rename: never half a record and no concurrent clobber.
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.', suffix='.partial')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(doc, ensure_ascii=False, indent=2) + '\n')
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return file_digest(path)


def read(path, digest, source_root, what='record'):
    """The record at path, after checking where it is and its digest; what names it in errors. Its
    structure is the caller's to check."""
    path = outside_source(path, source_root, what)
    if not present(path):  # RecordUnusable when it is there but cannot be reached
        # Not "no record yet": a new one would drop what people recorded in it (TK-REQ-004).
        raise RecordUnusable(f'{path} is referenced with digest {digest} but does not exist; restore the file')
    try:
        # One read (#113): the bytes whose digest is checked are the bytes that are parsed. Reading the file a second
        # time would let it be replaced in between, and the run would use content the digest never covered.
        doc, data = transport.read_json_file(path)  # the fixed nesting limit (〈定義：JSON 檔的巢狀上限〉)
        actual = bytes_digest(data)
    except (OSError, ValueError) as e:
        raise RecordUnusable(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e
    if actual != digest:
        raise RecordUnusable(f'digest of {path} is {actual}, the ScanManifest says {digest}')
    return doc


def current(path, source_root, what='record'):
    """The record at path as it is now, for the tool that keeps it up to date; no digest to compare,
    since that tool writes the next one. A missing file is an error, never an empty record."""
    path = outside_source(path, source_root, what)
    if not present(path):  # RecordUnusable when it is there but cannot be reached
        raise RecordUnusable(f'{path} does not exist; restore the file, or create a new {what} explicitly')
    try:
        return transport.read_json(path)
    except (OSError, ValueError) as e:
        raise RecordUnusable(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e


# The times control-zone records carry: ISO 8601 UTC such as 2027-05-01T00:00:00Z (〈定義：確認清單〉 到期,
# 〈定義：測試授權紀錄〉 期間).
UTC_TIME = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$')


def utc_text(moment):
    """moment as the ISO 8601 UTC text records use (YYYY-MM-DDTHH:MM:SSZ): an aware datetime is converted to UTC
    first, so a time in another zone is not written with its own hour and a Z; a naive one is taken as UTC."""
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def utc_time(value):
    """value as an aware datetime, or None when it is not an ISO 8601 UTC time or no such time."""
    if not isinstance(value, str) or not UTC_TIME.match(value):
        return None
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:  # the right shape but no such time, e.g. February 30
        return None
