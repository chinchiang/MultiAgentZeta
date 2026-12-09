"""Run journal: what a run did, case by case, written as it happens (〈定義：續跑〉, TK-RUN-003).

Interface:
  Journal(directory)                  a new journal in a directory that has none
  Journal.write(kind, **fields)       append one entry; it is on disk when this returns
  read(directory) -> (entries, problem)

A run that is forced to stop writes no report; its journal is what is left to say which cases have a result
and which were sent without one. Each entry carries the digest of the entry before it, so an entry that was
changed, dropped or put in another place is noticed when the journal is read. A last line that is not whole
(the process was killed while writing it) is left out: the case it was about then has no result here.

The journal holds what a report holds, no more: no credential and no response body.
"""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

FILE = 'journal.jsonl'
START = 'sha256:' + '0' * 64  # what the first entry names as the entry before it


def _digest(text):
    return 'sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest()


class Journal:
    def __init__(self, directory):
        """Create the journal file; FileExistsError when the directory already has one."""
        self.path = Path(directory) / FILE
        self._file = open(self.path, 'x', encoding='utf-8', newline='\n')
        self._previous, self._n = START, 0

    def write(self, kind, **fields):
        self._n += 1
        at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        line = json.dumps({'n': self._n, 'previous': self._previous, 'kind': kind, 'at': at, **fields},
                          sort_keys=True, ensure_ascii=False)
        self._file.write(line + '\n')
        self._file.flush()
        os.fsync(self._file.fileno())
        self._previous = _digest(line)

    def close(self):
        self._file.close()


def read_with_digest(directory):
    """Read the journal once and return (entries, digest, problem). Computing the digest from the exact bytes
    parsed avoids TOCTOU races between reading the journal and recording its digest."""
    path = Path(directory) / FILE
    try:
        raw = path.read_bytes()
        text = raw.decode('utf-8')
    except (OSError, UnicodeDecodeError) as e:
        return None, None, f'{path} cannot be read: {type(e).__name__}'
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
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
    return entries, digest, None


def read(directory):
    """The entries of the journal in a directory, in order. Returns (entries, None), or (None, why the journal
    cannot be relied on): it is missing, a line is not an entry, or the chain of digests is broken."""
    entries, _, problem = read_with_digest(directory)
    return entries, problem
