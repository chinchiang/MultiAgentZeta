"""The feedback state record of the control zone (〈定義：有界回饋流程〉 跨輪狀態, TK-RUN-011).

Interface:
  state_problems(state) -> [problem]         what makes the state a round left unusable to go on from
  StateRecord(path, source_root)             the record: .read() -> Earlier, .write(state) / .restore() -> why not,
                                             or None
  Earlier(read, state, why)                  what a round knows of the rounds before it; read is one of READ_STATES
  READ_STATES, WITHOUT_STATE                 the ways a run reads the record (the report's feedback.state_record.read)

Apart from toolkit.feedback, which evaluates a round, so that the report can name these without the rules that
list declarations.
"""
import math
import re
from dataclasses import dataclass

from toolkit import control, transport

PRIOR_KEYS = ('round', 'commit', 'target_digest', 'scope_digest', 'total_cost_usd', 'total_duration_seconds', 'seen_digests')
_SHA256 = re.compile(r'^sha256:[0-9a-f]{64}$')


def is_nonneg_number(v):
    """A finite number >= 0 that is not a bool."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def state_problems(st):
    """Why the state of a round cannot be carried on from (TK-RUN-011); [] when it can."""
    if not isinstance(st, dict):
        return ['the feedback state must be an object']
    problems = []
    extra = sorted(set(st) - set(PRIOR_KEYS))
    if extra:
        problems.append(f'the feedback state has unknown fields {extra}')
    missing = [k for k in PRIOR_KEYS if k not in st]
    if missing:
        problems.append(f'the feedback state is missing {missing}')
        return problems
    if not (isinstance(st['round'], int) and not isinstance(st['round'], bool) and st['round'] >= 0):
        problems.append('the feedback state round must be an integer >= 0')
    for name in ('commit', 'target_digest'):  # what the round was of: text, or null when the run named none
        if st[name] is not None and not isinstance(st[name], str):
            problems.append(f'the feedback state {name} must be a string or null')
    if not (isinstance(st['scope_digest'], str) and _SHA256.fullmatch(st['scope_digest'])):
        problems.append('the feedback state scope_digest must be a sha256 digest')
    if not is_nonneg_number(st['total_cost_usd']):
        problems.append('the feedback state total_cost_usd must be a number >= 0')
    if not is_nonneg_number(st['total_duration_seconds']):
        problems.append('the feedback state total_duration_seconds must be a number >= 0')
    if not isinstance(st['seen_digests'], list) or not all(isinstance(d, str) and _SHA256.fullmatch(d) for d in st['seen_digests']):
        problems.append('the feedback state seen_digests must be a list of sha256 digests')
    return problems


STATE_SCHEMA = 'feedback-state-v1'
STATE_WHAT = 'feedback state record'
# What a run did when it went to read the record (the report's feedback.state_record.read).
READ, ABSENT, UNREADABLE, NOT_GIVEN, NOT_READ = 'read', 'absent', 'unreadable', 'not_given', 'not_read'
READ_STATES = (READ, ABSENT, UNREADABLE, NOT_GIVEN, NOT_READ)
WITHOUT_STATE = (UNREADABLE, NOT_GIVEN)  # a round with no state to go on from: it proposes nothing


@dataclass(frozen=True)
class Earlier:
    """What a round knows of the rounds before it: read, how the record was read (one of READ_STATES, as the
    report's feedback.state_record.read); the state the last round left when it was READ; and why it could not be
    read when it is UNREADABLE. ABSENT is a first round; NOT_READ, a blocked run that ran no round."""
    read: str
    state: dict | None = None
    why: str | None = None

    @property
    def last_round(self):
        """The round the last run counted; 0 when there is no state (a first round)."""
        return self.state['round'] if self.state is not None else 0

    @property
    def cost_usd(self):
        """What the rounds so far cost in all; 0 when there is no state."""
        return float(self.state['total_cost_usd']) if self.state is not None else 0.0

    @property
    def duration_seconds(self):
        """How long the rounds so far took in all; 0 when there is no state."""
        return float(self.state['total_duration_seconds']) if self.state is not None else 0.0

    @property
    def seen_digests(self):
        """The observation digests the rounds so far recorded as seen."""
        return set(self.state['seen_digests']) if self.state is not None else set()

    @property
    def unavailable(self):
        """Why the round has no state to go on from, or None when it has one (or needs none)."""
        if self.read == NOT_GIVEN:
            return 'no feedback state record was named: the limits across rounds cannot hold'
        if self.read == UNREADABLE:
            return f'the feedback state record cannot be read: {self.why}'
        return None


class StateRecord:
    """The feedback state record of the control zone (〈定義：有界回饋流程〉 跨輪狀態, TK-RUN-011): the state the last
    round left, read before a round and written after it, so that rounds, cost, time and the observations seen add
    up across runs without anybody carrying them over. Like every record of the control zone it is never inside the
    source under test. A file that does not exist is no earlier round; one that cannot be read is no state to go on
    from, and is not written over: it may be someone's other record."""

    def __init__(self, path, source_root):
        self.path, self.source_root = path, source_root
        self._before = None  # what write() replaced: (True, the bytes) or (False, None) for no file; None before it

    def read(self):
        """What the record says of the rounds before this one, as an Earlier: READ with the state the last round
        left, ABSENT when the file does not exist (a first round), or UNREADABLE with why."""
        try:
            path = control.outside_source(self.path, self.source_root, STATE_WHAT)
            if not path.exists():
                return Earlier(ABSENT)
            # read with the fixed nesting limit: a record nested too deeply is unreadable on every Python and stack
            doc = transport.loads_bounded(path.read_text(encoding='utf-8'))
        except control.RecordUnusable as e:
            return Earlier(UNREADABLE, why=str(e))
        except (OSError, ValueError, RecursionError) as e:
            return Earlier(UNREADABLE, why=f'{self.path} cannot be read: {type(e).__name__}: {e}'[:300])
        if not isinstance(doc, dict) or doc.get('schema') != STATE_SCHEMA or set(doc) != {'schema', 'state'}:
            return Earlier(UNREADABLE, why=f'{self.path} is not a {STATE_WHAT} ({STATE_SCHEMA})')
        problems = state_problems(doc['state'])
        if problems:
            return Earlier(UNREADABLE, why=f'{self.path}: ' + '; '.join(problems))
        return Earlier(READ, state=doc['state'])

    def write(self, state):
        """Write the state of this round; why it was not written, or None. What it replaces is kept for restore()."""
        try:
            path = control.outside_source(self.path, self.source_root, STATE_WHAT)
            self._before = (True, path.read_bytes()) if path.exists() else (False, None)
            control.write(self.path, {'schema': STATE_SCHEMA, 'state': state}, self.source_root, STATE_WHAT)
        except (control.RecordUnusable, OSError) as e:
            self._before = None
            return f'{self.path} cannot be written: {e}'
        return None

    def restore(self):
        """Put the record back as it was before write(): the round it wrote did not end with its report written, so
        it is not counted (and what it saw is not seen). Returns why it could not be restored, or None."""
        if self._before is None:
            return None
        existed, data = self._before
        try:
            path = control.outside_source(self.path, self.source_root, STATE_WHAT)
            if existed:
                path.write_bytes(data)
            elif path.exists():
                path.unlink()
        except (control.RecordUnusable, OSError) as e:
            return f'{self.path} cannot be restored: {e}'
        self._before = None
        return None
