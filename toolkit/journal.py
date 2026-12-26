"""Run journal: what a run did, case by case, written as it happens (〈定義：續跑〉, TK-RUN-003).

Interface:
  key_from_salt(salt) -> key          the journal's key, from the control zone's secret salt
  Journal(directory, key=None)        a new journal in a directory that has none
  Journal.write(kind, **fields)       append one entry; it is on disk when this returns
  read(directory, key=None) -> (entries, problem)

A run that is forced to stop writes no report; its journal is what is left to say which cases have a result
and which were sent without one. Each entry carries the digest of the entry before it, so an entry that was
changed, dropped or put in another place is noticed when the journal is read. A last line that is not whole
(the process was killed while writing it) is left out: the case it was about then has no result here.

The chain of digests only shows that bytes changed: whoever can write the output directory can rewrite a result
and every digest after it. So with the control zone's key each entry also carries `mac`, a keyed code (HMAC) over
the rest of it; read with the key, an entry without the right code is not taken (#212, 〈定義：續跑〉).

The journal holds what a report holds, no more: no credential and no response body.
"""
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from toolkit import control

FILE = 'journal.jsonl'
START = 'sha256:' + '0' * 64  # what the first entry names as the entry before it


def _digest(text):
    return control.text_digest(text)


def key_from_salt(salt):
    """The journal's key: derived from the control zone's secret salt (〈定義：機密掃描與遮罩〉 佔位符), so that the
    salt itself, which also keys the secret fingerprints, is used for one thing only."""
    return hmac.new(salt, b'maz run journal v1', hashlib.sha256).digest()


def mac(key, fields):
    """The keyed code of an entry or a seal: HMAC-SHA256 over its fields, `mac` left out, as JSON with sorted keys."""
    text = json.dumps({k: v for k, v in fields.items() if k != 'mac'}, sort_keys=True, ensure_ascii=False)
    # surrogatepass: a forged entry may hold a lone surrogate (valid JSON, not UTF-8); its code is then one no key
    # gave, and the check fails instead of raising (CODING_STANDARDS rule 22)
    return 'hmac-sha256:' + hmac.new(key, text.encode('utf-8', 'surrogatepass'), hashlib.sha256).hexdigest()


def authentic(key, fields):
    """Whether fields carry the keyed code key gives them."""
    given = fields.get('mac')
    # compare_digest takes ASCII text only: a code with any other character is not one mac() makes
    return isinstance(given, str) and given.isascii() and hmac.compare_digest(given, mac(key, fields))


class Journal:
    def __init__(self, directory, key=None):
        """Create the journal file; FileExistsError when the directory already has one. Without a key (the
        ScanManifest names no secret salt) the entries carry no code, and the journal cannot be resumed from."""
        self.path = Path(directory) / FILE
        self._key = key
        self._file = open(self.path, 'x', encoding='utf-8', newline='\n')
        self._previous, self._n = START, 0

    def write(self, kind, **fields):
        self._n += 1
        at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        entry = {'n': self._n, 'previous': self._previous, 'kind': kind, 'at': at, **fields}
        if self._key is not None:
            entry['mac'] = mac(self._key, entry)
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False)
        self._file.write(line + '\n')
        self._file.flush()
        os.fsync(self._file.fileno())
        self._previous = _digest(line)

    def close(self):
        self._file.close()


def read_with_digest(directory, key=None):
    """Read the journal once and return (entries, digest, problem). Computing the digest from the exact bytes
    parsed avoids TOCTOU races between reading the journal and recording its digest. With a key, every entry must
    carry the code that key gives it."""
    path = Path(directory) / FILE
    try:
        raw = path.read_bytes()
        text = raw.decode('utf-8')
    except (OSError, UnicodeDecodeError) as e:
        return None, None, f'{path} cannot be read: {type(e).__name__}'
    digest = control.bytes_digest(raw)
    lines = text.split('\n')
    lines.pop()  # after the last newline: empty, or a line the process did not finish writing
    entries, previous = [], START
    for number, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            return None, None, f'{path} line {number} is not an entry'
        if not isinstance(entry, dict) or entry.get('n') != number or entry.get('previous') != previous \
                or not isinstance(entry.get('kind'), str):
            return None, None, f'{path} line {number} does not follow the entry before it'
        entries.append(entry)
        previous = _digest(line)
    # the codes last: a change the chain shows is named as such; the codes catch what the chain cannot
    problem = unauthenticated(entries, key, path) if key is not None else None
    return (None, None, problem) if problem else (entries, digest, None)


def unauthenticated(entries, key, path=FILE):
    """Why entries of a journal at path are not those key wrote, or None: the first entry without its code."""
    for number, entry in enumerate(entries, 1):
        if not authentic(key, entry):
            return (f'{path} line {number} is not authenticated by the key of this control zone (its secret salt): '
                    'written by another control zone, before journals had one, or changed')
    return None


def read(directory, key=None):
    """The entries of the journal in a directory, in order. Returns (entries, None), or (None, why the journal
    cannot be relied on): it is missing, a line is not an entry, the chain of digests is broken, or (with a key)
    an entry does not carry the code of that key."""
    entries, _, problem = read_with_digest(directory, key)
    return entries, problem
