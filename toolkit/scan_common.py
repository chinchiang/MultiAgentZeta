"""Shared data types, timestamps, digests, and abort tracking for scan runs (〈定義：中止與清理〉, TK-RUN-004..006)."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import time

from toolkit import control, report

SOURCE_ID = 'toolkit.scan'
FINGERPRINT_VERSION = 'fp-authz-v1'
# 〈定義：問題狀態〉 本次未重現 (TK-HRV-002, #195): the fingerprint of a candidate whose confirmed tests all passed.
# It names the candidate group and the confirmation item, so a later run meets the same review item.
CANDIDATE_FINGERPRINT_VERSION = 'fp-candidate-v1'


@dataclass(frozen=True)
class Run:
    report: dict
    markdown: str
    candidate_declarations: dict | None = None  # 〈定義：候選測試宣告〉: the file beside the report, when there is one
    # 〈定義：有界回饋流程〉: puts the feedback state record back as it was before this run wrote it; for a caller whose
    # writing of the report's files fails, so that a round without its report is not counted. None: nothing written.
    feedback_restore: object = None


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _captured(evidence):
    """One piece of evidence as its reference (TK-DAT-009), captured now."""
    return report.evidence_reference(evidence, _now())


def _digest(obj):
    return control.json_digest(obj)


class _Records:
    """Creates records that carry the common fields and the tested commit (TK-DAT-001)."""

    def __init__(self, run_id, commit):
        self.run_id, self.commit, self.n = run_id, commit, 0

    def new(self, prefix, **fields):
        self.n += 1
        return {'schema_version': '1', 'run_id': self.run_id, 'id': f'{prefix}-{self.n:04d}', 'created_at': _now(),
                'source_id': SOURCE_ID, 'commit': self.commit, **fields}


@dataclass
class Resume:
    """〈定義：續跑〉: what an earlier run left in its output directory, as its journal tells it. completed has the
    last recorded result of each case that has one; dispatched names every case that was sent."""
    run_id: str
    inputs: dict
    jobs: dict  # test_id -> {'job_id', 'input_digest'}
    completed: dict  # test_id -> the journal entry of its result
    dispatched: set
    source: str  # 'report': the earlier run ended with a sealed report; 'journal': it left its journal only
    journal_digest: str
    report_digest: str | None = None
    previous_environment: str = 'not_checked'  # 'absent' or 'removed' once the command line has looked


@dataclass
class _Listed:
    """〈定義：確認清單〉 as read or handed over in this run: its items by id, and the reference the report
    gives (path, digest, versions, summary). Empty until the list is loaded."""
    items: dict = field(default_factory=dict)
    ref: dict | None = None

    def item(self, test):
        """The item a planned test rests on, or None."""
        return report.listed_item(self.items, test)


@dataclass
class _Granted:
    """〈定義：測試授權紀錄〉 as read in this run. Empty until the record is read."""
    doc: dict | None = None
    ref: dict | None = None
    checked_at: str | None = None  # when the run checked it: its start, the `now` of every approval check (#114)
    signature: dict | None = None  # the owner's key that signed it (〈定義：測試授權紀錄〉 簽章, #215)
    current: dict | None = None  # the owner's pointer that lists it as in force (〈定義：測試授權紀錄〉 目前版本, #220)

    def report(self):
        """The authorization as the report shows it. The names in it are declared, not verified (TK-HRV-004); the
        record itself is signed by a key the repository trusts for roles.app_owner (#215)."""
        shown = {k: v for k, v in self.doc.items() if k != 'schema_version'}
        return {**self.ref, **shown, 'extra_approvals': self.doc.get('extra_approvals', []), 'identity_verified': False,
                'checked_at': self.checked_at, 'signature': self.signature, 'current_versions': self.current}


@dataclass(frozen=True)
class _Reviewed:
    """〈定義：覆核紀錄〉 as read in this run: the record and the reference the report gives. Empty when the
    ScanManifest references none, so every finding is pending."""
    doc: dict | None = None
    ref: dict | None = None


@dataclass(frozen=True)
class _Precheck:
    """A test's checks before the environment starts: (result, reason) when it cannot run, and the extra
    approval of 〈定義：測試授權紀錄〉 it would run under; a record shows the approval only when its test ran."""
    result: str | None = None
    reason: str | None = None
    approval_id: str | None = None
    # 〈定義：威脅清單與受控轉換〉 (TK-DAT-010): what the conversion of the declaration came to, and the
    # precondition that did not hold
    conversion: str = 'converted'
    unmet: str | None = None
    # 候選來源的宣告 (#194): for a declaration that names a candidate group, the group and, once the seventh check
    # held, the run that listed it and who accepted it
    candidate: dict | None = None

    @property
    def runnable(self):
        return self.result is None

    def outcome(self, reason, default='blocked'):
        """(result, reason) of a test that does not run: its own when it cannot run, else default for reason."""
        return (default, reason) if self.runnable else (self.result, self.reason)


# TK-IDN-001 and 〈定義：必要輸入〉 測試身分: the identities the authorization matrix asks for beyond the four of
# v0.1 (anonymous, owner, same-tenant non-owner, other-tenant user). No v0.1 run has them, so each is an
# unsupported cell of every run's matrix and stays in the coverage denominator (TK-EVD-008).
IDENTITY_KINDS_NOT_IN_V01 = ('tenant-admin', 'system-or-service-identity', 'disabled-account',
                             'revoked-authorization', 'expired-session')
IDENTITY_KIND_GAPS = tuple({'scope': f'identity-kind:{kind}',
                            'reason': 'no test identity of this kind in this version (TK-IDN-001, 測試身分)'}
                           for kind in IDENTITY_KINDS_NOT_IN_V01)


@dataclass
class _RunState:
    """What one run carries from its start to its report. listed, granted and gaps stay empty until they
    are read; prechecks has an entry per planned test, in plan order, once the tests are checked."""
    manifest: dict
    records: _Records
    listed: _Listed = field(default_factory=_Listed)
    granted: _Granted = field(default_factory=_Granted)
    prechecks: list = field(default_factory=list)  # one _Precheck per planned test, in plan order
    candidates: dict = field(default_factory=dict)  # test_id -> what a declaration listed for a candidate rests on
    expired_exceptions: set = field(default_factory=set)  # items whose 合法例外 expired during the run (#219)
    reviewed: _Reviewed = field(default_factory=_Reviewed)
    # 測試身分: the kinds of identity no v0.1 run has, then the identities the BuildRecipe cannot provide
    gaps: list = field(default_factory=lambda: [dict(g) for g in IDENTITY_KIND_GAPS])
    clock: object = time.monotonic  # seconds; the run's time limit is measured with it
    started: float = 0.0  # clock() when the run began
    requests: int = 0  # actor requests and observer reads the run's cases made (執行限制 max_requests)
    reset_seconds: list = field(default_factory=list)  # how long each reset after a case took (#120)
    self_validation: bool = False  # 〈定義：故障注入〉: only such a run takes tests with a fault
    # 〈定義：續跑〉 (TK-RUN-003): what the results of this run depend on, each case as a job, and the jobs sent
    relaxations: list = field(default_factory=list)  # 〈定義：第二人核准〉: each with its second approval
    registry_entry: dict | None = None
    model: object = None  # the model adapter of the run (toolkit.adapters), or None: no model review
    scanner: object = None  # the secret scanner the caller chose, or None: maz-secrets, found at preflight
    salt: bytes | None = None  # 〈定義：機密掃描與遮罩〉 鹽值: project-level salt from the control zone
    capability_record: object = None  # path of the control zone's capability verification record, or None
    feedback_state: object = None  # path of the control zone's feedback state record (〈定義：有界回饋流程〉), or None
    feedback_store: object = None  # the record this round's state is read from and written to once the report is made
    feedback_earlier: object = None  # feedback_state.Earlier: what the record said as the round began
    abort: object = None  # the run's Abort: once requested, nothing more is sent to the model either
    # 候選來源的宣告 (#194): the candidate declarations file and the confirmation record the ScanManifest references
    proposed: _Reviewed = field(default_factory=_Reviewed)
    decided: _Reviewed = field(default_factory=_Reviewed)
    declaration_map: dict | None = None  # 測試資料對照表 of the recipe the environment was built from, or None
    inputs: dict = field(default_factory=dict)
    jobs: dict = field(default_factory=dict)  # test_id -> {'job_id', 'input_digest'}
    dispatched: set = field(default_factory=set)
    resume: Resume | None = None
    resume_refused: list = field(default_factory=list)

    def elapsed(self):
        return max(0.0, self.clock() - self.started)

# 〈定義：中止與清理〉 中止時間: the policy's upper bounds, in seconds from the abort request. They follow from the
# toolkit's own timeouts (one request or observer read; stopping the stack) and are to be set from measurement.
ABORT_LIMITS = {'dispatch_stopped': 60, 'in_flight_ended': 60, 'environment_isolated': 360}
ABORT_STEPS = ('dispatch_stopped', 'credentials_revoked', 'in_flight_ended', 'evidence_kept', 'in_flight_checked',
               'environment_isolated')  # TK-RUN-005, in this order


class Abort:
    """The control area's stop signal for one run (TK-RUN-004, 〈定義：中止與清理〉). request() may be called from a
    signal handler or by the run itself; only the first request counts, with its reason, source and time.
    Nothing here waits for a test or a model: the run looks at it before each case and before each request."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.reason = self.source = self.requested_at = None
        self.undispatched = 'cancelled'  # result of the cases not dispatched after it
        self._t0 = None
        self.steps = {}  # step -> (wall time, seconds since the request)
        self.sessions = {}
        self.in_flight = None  # test_id of the case that was running when dispatch stopped

    @property
    def requested(self):
        return self._t0 is not None

    def request(self, reason, source='operator', undispatched='cancelled'):
        if self.requested:
            return False
        self.reason, self.source, self.undispatched = reason, source, undispatched
        self.requested_at, self._t0 = _now(), self.clock()
        return True

    def mark(self, step):
        """Record when a step of the abort was done; the first time only."""
        if step not in self.steps:
            self.steps[step] = (_now(), round(max(0.0, self.clock() - self._t0), 3))

    def record(self):
        """The report's abort record: what was asked, the steps in the order they were done, and the three
        measured times against the policy's limits (TK-RUN-006)."""
        steps = [{'step': s, 'at': self.steps[s][0], 'seconds': self.steps[s][1]} for s in ABORT_STEPS if s in self.steps]
        measured = {name: self.steps[name][1] if name in self.steps else None for name in ABORT_LIMITS}
        return {'source': self.source, 'reason': self.reason, 'requested_at': self.requested_at, 'steps': steps,
                'sessions': dict(self.sessions), 'in_flight': self.in_flight,
                'seconds': measured, 'limits_seconds': dict(ABORT_LIMITS),
                'over_limit': [n for n, v in measured.items() if v is not None and v > ABORT_LIMITS[n]],
                'not_covered': list(ABORT_NOT_COVERED)}


ABORT_NOT_COVERED = (
    'no separate test process exists in this version: the case in flight ends at its next request, it is not killed',
    'a lapsed policy, unexpected outbound connections and resource overuse other than time have no detector that '
    'could trigger an abort (an authorization or a 合法例外 that lapses during the run blocks each test that '
    'rests on it unsent, and does not abort the run; outbound connections '
    'are blocked for the whole stack; the kernel enforces the resource limits of the containers and the toolkit '
    'does not watch them, TK-SBX-003)',
    'access tokens stay valid until they expire wherever the same signing secret is used: logging out ends the '
    'session and its refresh token, and the tokens are dropped from memory',
)


def _stop_dispatch(ops, abort):
    """Steps 1 and 2 of TK-RUN-005, once: no further case or request goes out, and the test sessions are
    logged out."""
    if 'dispatch_stopped' in abort.steps:
        return
    abort.mark('dispatch_stopped')
    abort.sessions = ops.revoke_sessions()
    abort.mark('credentials_revoked')

def _is_positive_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0

def _nonempty_str(v):
    return control.nonempty_str(v)


def _planned_tests(manifest):
    """The dict entries of manifest['tests'], so a blocked report can still be built when tests is malformed."""
    tests = manifest.get('tests')
    return [t for t in tests if isinstance(t, dict)] if isinstance(tests, list) else []


def _item_version(listed, test):
    """The version of the confirmation item the test rests on, or None when there is none (TK-REQ-004)."""
    item = listed.item(test)
    return item['version'] if item else None

def _file_digest(path):
    try:
        return control.file_digest(path)
    except OSError:
        return None
