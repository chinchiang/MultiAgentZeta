"""The capability verification record of the control zone (TK-MOD-011, 〈定義：模型審查的最小路徑〉 執行前能力檢查).

Interface:
  Store(path, salt, source_root)
    .tag(adapter) -> str | None                the credential tag of the adapter, None when it has none
    .verified_at(entry, tag) -> str | None     when this model was last verified with this credential
    .record(entry, tag, now) -> str | None     write that it was verified at `now`; why it was not written
    .problem                                   why the record could not be read, after verified_at()

A probe that found the account usable, the model there and structured output supported is written here, so that
a run within the validity period need not probe again. A verification is of one model entry (id, model, endpoint,
adapter version) with one credential; the credential is held as a hash keyed with the project's salt, never as
itself. Nothing here decides freshness: the time is handed to model_registry.check_capabilities, which does.
A record that cannot be read is no verification, and one that cannot be written stops nothing.
"""
from datetime import datetime, timezone
import hashlib
import hmac

from toolkit import control, transport

SCHEMA = 'capability-verification-v1'
WHAT = 'capability verification record'
IDENTITY = ('id', 'model_id', 'endpoint', 'adapter_version')
TAG_CONTEXT = b'maz capability verification credential\0'


def credential_tag(salt, credential):
    """The tag a credential is known by in the record: HMAC-SHA256 keyed with the project's salt. None when
    there is no credential: nothing can have been verified with none."""
    if not credential:
        return None
    secret = credential.encode('utf-8') if isinstance(credential, str) else bytes(credential)
    return hmac.new(salt, TAG_CONTEXT + secret, hashlib.sha256).hexdigest()


def _key(entry, tag):
    return {**{name: entry.get(name) for name in IDENTITY}, 'credential': tag}


def _parse_iso(text):
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _whole(item):
    return (isinstance(item, dict) and all(isinstance(item.get(name), str) and item[name]
                                           for name in (*IDENTITY, 'credential', 'verified_at')))


class Store:
    def __init__(self, path, salt, source_root):
        self.path, self.salt, self.source_root = path, salt, source_root
        self.problem = None

    def tag(self, adapter):
        """The adapter's credential tag, or None: an adapter that keeps no credential, or has none set."""
        tagger = getattr(adapter, 'credential_tag', None)
        return tagger(self.salt) if callable(tagger) else None

    def _entries(self):
        """The whole verifications of the record; [] with self.problem set when it cannot be read as one."""
        return [item for item in self._items() if _whole(item)]

    def _items(self):
        """Every item of the record as it is, whole or not; [] with self.problem set when it cannot be read."""
        self.problem = None
        try:
            path = control.outside_source(self.path, self.source_root, WHAT)
            if not transport.exists(path):  # only a record that is not there is no record
                return []
            doc = control.current(path, self.source_root, WHAT)
        except control.RecordUnusable as e:
            self.problem = str(e)
            return []
        except OSError as e:  # there, but cannot be opened (〈定義：JSON 檔的巢狀上限〉)
            self.problem = f'{self.path} cannot be read: {transport.unreadable_reason(e)}'
            return []
        if not isinstance(doc, dict) or doc.get('schema') != SCHEMA or not isinstance(doc.get('verifications'), list):
            self.problem = f'{self.path} is not a {WHAT} ({SCHEMA})'
            return []
        return list(doc['verifications'])

    def verified_at(self, entry, tag):
        """The time this entry was verified with this credential, as recorded; None when the record has no such
        verification or cannot be read (self.problem then says why)."""
        entries = self._entries()
        if not tag:
            return None
        key = _key(entry, tag)
        times = [item['verified_at'] for item in entries if all(item[name] == key[name] for name in key)]
        if not times:
            return None
        parsed = [(_parse_iso(t), t) for t in times]
        valid = [(dt, t) for dt, t in parsed if dt is not None]
        return max(valid, key=lambda pair: pair[0])[1] if valid else max(times)

    def record(self, entry, tag, now):
        """Write that this entry was verified with this credential at `now` (ISO 8601 UTC), replacing what the
        record held of the same entry and credential. Every other item is kept as it is, one that is not whole too:
        it is not a verification this run may use, and not one it may take away. Returns why it was not written,
        or None."""
        if not tag:
            return 'no credential tag'
        key = _key(entry, tag)
        kept = [item for item in self._items() if not (_whole(item) and all(item[name] == key[name] for name in key))]
        if self.problem:  # never write over what could not be read: it may be someone's other record
            return self.problem
        try:
            control.write(self.path, {'schema': SCHEMA, 'verifications': [*kept, {**key, 'verified_at': now}]},
                          self.source_root, WHAT)
        except (control.RecordUnusable, OSError) as e:
            return f'{self.path} cannot be written: {e}'
        return None
