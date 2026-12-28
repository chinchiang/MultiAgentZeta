"""One scan run, the toolkit's main seam: run(manifest) -> Run(report, markdown).

Minimal controller (tracer bullet, #3): prepare the E1 stack from the project's
BuildRecipe, run the manifest's fixed tests, judge them with the observer,
and produce the versioned JSON report plus the Markdown generated from it.
"""
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import secrets
import socket
import time
from pathlib import Path

import toolkit
from toolkit import (authorization, budget, candidate_declarations, capability_record, confirmation, control,
                     coverage, e1, environment, extract, feedback, feedback_state, inventory, item_rule, model_review,
                     observer, report, review, secrets_scan, threats)
from toolkit.scan_common import (
    ABORT_LIMITS,
    ABORT_NOT_COVERED,
    ABORT_STEPS,
    Abort,
    CANDIDATE_FINGERPRINT_VERSION,
    FINGERPRINT_VERSION,
    IDENTITY_KIND_GAPS,
    IDENTITY_KINDS_NOT_IN_V01,
    Resume,
    Run,
    SOURCE_ID,
    _Granted,
    _Listed,
    _Precheck,
    _Records,
    _Reviewed,
    _RunState,
    _captured,
    _digest,
    _file_digest,
    _is_positive_int,
    _nonempty_str,
    _now,
    _stop_dispatch,
)
from toolkit.scan_preflight import (
    EXCLUSION_KEYS,
    FAULT_FIELDS,
    LIMIT_RULES,
    RELAXED_FIELDS,
    S1_FIELDS,
    SCOPE_PARTS,
    TEMPLATE_OVERRIDES,
    _PreparedList,
    _TestChecks,
    _authorization_ref_problems,
    _commit,
    _duplicates,
    _exclusion_problems,
    _exclusions,
    _handover_note,
    _identity_gaps,
    _input_problems,
    _is_ref,
    _item_problem,
    _item_version,
    _item_versions,
    _listed_from,
    _load_authorization,
    _load_confirmation_list,
    _load_review_record,
    _load_secret_salt,
    _needs_handover,
    _plan_problem,
    _planned_tests,
    _preflight,
    _recipe_identities,
    _relaxations,
    _reported_scope,
    _requirements,
    _resource_problems,
    _s1_problems,
    _template_override_problems,
    _test_identities,
)
from toolkit.scan_templates import (
    ALLOWED_TEMPLATES,
    API_KEY_FORMATS,
    BACKEND_UNAVAILABLE,
    CHECKS,
    CHECK_ORDER,
    COMMAND_OF_METHOD,
    CONTROL_ROWS,
    DECLARATION_FIELDS,
    DENIAL_RESOURCE,
    DENIAL_TEMPLATES,
    DOCUMENTS,
    IDENTIFIER,
    MODULE,
    OPERATION_OF_METHOD,
    PARAM_KINDS,
    RESOURCE_ROWS,
    RESOURCE_STATES,
    TEST_TEMPLATES,
    UUID,
    _allowed_case,
    _api_key_for,
    _authorization_matrix,
    _case_kind,
    _check_api_keys,
    _command,
    _contains_marker,
    _denial_case,
    _disclosed,
    _fields,
    _fill,
    _fingerprint,
    _plan,
    _proven,
    _record_finding,
    _response,
    _side_effect,
    _timeout,
    _typed_params,
    test_operation,
)

CASE_REQUESTS = {item_rule.DENIAL: 5, item_rule.ALLOWED: 1}
FAULT_REQUESTS = {'session-revoked': 1}  # the logout that revokes the session
CONCURRENCY = 1  # cases run one after another


CASE_OBSERVER_READS = {item_rule.DENIAL: 2, item_rule.ALLOWED: 0}  # of CASE_REQUESTS: the reads before and after


def _case_requests(test):
    return CASE_REQUESTS[_case_kind(test)] + FAULT_REQUESTS.get(test.get('fault'), 0)


def _case_seconds(test):
    """The most a case may take (〈定義：執行限制的執行〉 時間): each actor request up to the test's time limit, which
    bounds the whole exchange (transport.http), and each observer read up to the observer's query limit."""
    reads = CASE_OBSERVER_READS[_case_kind(test)]
    return (_case_requests(test) - reads) * _timeout(test) + reads * observer.QUERY_TIMEOUT_SECONDS


def _limit_reached(state, test):
    """Why the run's limits leave no room for this case, or None (TK-BUD-003, 〈定義：執行限制的執行〉). Checked
    before the case is dispatched: a case is run whole or not at all."""
    limits = state.manifest['limits']
    need, used = _case_requests(test), state.requests
    if used + need > limits['max_requests']:
        return (f'request limit: the case needs up to {need} requests and {used} of max_requests '
                f'{limits["max_requests"]} are used')
    elapsed, requests_seconds, reset = state.elapsed(), _case_seconds(test), _reset_allowance(state, test)
    seconds = requests_seconds + reset
    if elapsed >= limits['max_duration_seconds']:
        return _TimeUsedUp(f'time limit: max_duration_seconds {limits["max_duration_seconds"]} has passed')
    if elapsed + seconds > limits['max_duration_seconds']:
        what = (f'{requests_seconds:g} s for its requests and {reset:g} s for the reset after it' if reset
                else f'{seconds:g} s')
        return (f'time limit: the case may take {what} and {elapsed:.0f} s of max_duration_seconds '
                f'{limits["max_duration_seconds"]} have passed')
    return None


def _reset_allowance(state, test):
    """Seconds the stack's reset after this case may take (#120, 〈定義：執行限制的執行〉 時間): a case that
    writes is followed by one; the longest reset this run has seen, or the bound of the reset command before any."""
    if _case_kind(test) != item_rule.DENIAL or not DENIAL_TEMPLATES[test['template_id']]['writes']:
        return 0
    return max(state.reset_seconds, default=e1.RESET_SECONDS)


class _TimeUsedUp(str):
    """The run's time limit has passed altogether: no later case can fit either, so the system aborts the run
    (TK-RUN-004 資源超限) instead of looking at every remaining case."""


def _limits_report(state):
    """The run's limits as stated and what the run used of them (〈定義：執行限制的執行〉). A limit that is not a
    positive integer, which blocks the run in preflight, is reported as null."""
    stated = state.manifest.get('limits')
    stated = stated if isinstance(stated, dict) else {}

    def limit(name):
        return stated[name] if _is_positive_int(stated.get(name)) else None
    return {'max_requests': limit('max_requests'), 'requests': state.requests,
            'max_duration_seconds': limit('max_duration_seconds'), 'elapsed_seconds': round(state.elapsed(), 3),
            'max_concurrency': limit('max_concurrency'), 'concurrency': CONCURRENCY}

def _in_scope(location, endpoints):
    """〈定義：觀測紀錄〉 範圍判定: a location on the stack's own origin, under an endpoint the scope lists."""
    return location.startswith('/') and any(location.startswith(e.rstrip('/') + '/') for e in endpoints)


# 〈定義：觀測紀錄〉 處置: why an in-scope observation is unverified, with and without bounded feedback
IN_SCOPE_FEEDBACK = ('a response pointed to a route under an endpoint of the scope that no test of the plan requests; '
                     'nothing is run for it in this run: bounded feedback may list candidate declarations for it (the '
                     'feedback record says whether it did), which run in a later run once a person confirms them')
IN_SCOPE_NO_FEEDBACK = ('a response pointed to a route under an endpoint of the scope that no test of the plan '
                        'requests; nothing is run for it, and limits.feedback is not set, so no declaration is listed '
                        'for it')


def _observations(state, executions):
    """〈定義：觀測紀錄〉 (TK-RUN-010): one record for each place a response pointed to that is no endpoint of the
    scope. A record only records: it adds no test and no execution. In scope it is unverified; out of scope
    its evidence is kept and nothing is expanded towards it."""
    scope = state.manifest.get('scope') if isinstance(state.manifest.get('scope'), dict) else {}
    endpoints = [e for e in scope.get('endpoints') or [] if isinstance(e, str) and e.startswith('/')]
    limits = state.manifest.get('limits') if isinstance(state.manifest.get('limits'), dict) else {}
    feedback_on = limits.get('feedback') is not None  # 〈定義：有界回饋流程〉
    seen = {}
    for ex in executions:
        for ev in ex.get('evidence') or []:
            location = (ev.get('response') or {}).get('location')
            if not location or location.rstrip('/') in {e.rstrip('/') for e in endpoints}:
                continue  # it points nowhere, or to an endpoint the scope already has
            seen.setdefault(location, []).append({'execution_id': ex['id'], 'evidence_id': ev['id'], 'channel': ev['channel']})
    found = []
    for location, sources in seen.items():
        inside = _in_scope(location, endpoints)
        found.append(state.records.new(
            'observation', kind='route', subject=location, sources=sources,
            scope='in_scope' if inside else 'out_of_scope', disposition='unverified' if inside else 'held',
            reason=(IN_SCOPE_FEEDBACK if inside and feedback_on else IN_SCOPE_NO_FEEDBACK if inside else
                    'a response pointed outside the endpoints of the approved scope; the evidence is kept and '
                    'nothing is sent there')))
    return found


def _threat_templates():
    """(resource, operation) -> the denial templates that try it (〈定義：威脅清單與受控轉換〉 範本)."""
    found = {}
    for name, template in DENIAL_TEMPLATES.items():
        found.setdefault((DENIAL_RESOURCE, OPERATION_OF_METHOD[template['method']]), []).append(name)
    return found


# TK-DAT-011: only confirmed declarations enter conversion, with candidate provenance and fresh checks.
def _threat_planning(state, inv):
    """The threat list of the run and the conversion of each declaration (TK-THR-003, TK-THR-004, TK-DAT-010).
    Returns (threats, conversions); both empty when the confirmation list was not read."""
    tests = _planned_tests(state.manifest)
    if not state.listed.items or len(state.prechecks) != len(tests):
        return [], []
    found = threats.generate(list(state.listed.items.values()), inv)
    known = {t['threat_id'] for t in found}
    conversions = []
    for test, precheck in zip(tests, state.prechecks):
        kind = _case_kind(test)
        about = None
        if kind and isinstance(test.get('requirement_id'), str):
            resource, method = test_operation(test)
            candidate = threats.threat_id(test['requirement_id'], resource, OPERATION_OF_METHOD[method])
            about = candidate if candidate in known else None
        order = CHECK_ORDER
        held = {name: None for name in order}
        if precheck.conversion == 'converted':
            held = {name: True for name in order}
        elif precheck.unmet:  # the checks run in order: the ones before the unmet one held
            at = order.index(precheck.unmet)
            held = {name: (True if i < at else False if i == at else None) for i, name in enumerate(order)}
        if not precheck.candidate:  # the seventh check is of a declaration listed for a candidate; of no other
            held['candidate_confirmed'] = None
        test_ir = {**test, 'threat_id': about, 'rule': threats.RULE} if precheck.conversion == 'converted' else None
        conversions.append(threats.conversion(test, precheck.conversion,
                                              None if precheck.conversion == 'converted' else precheck.reason,
                                              about, test_ir, held, kind, candidate=precheck.candidate))
    settled = threats.settle(found, conversions, _threat_templates())
    return settled + threats.carried(state.proposed.doc, state.proposed.ref, conversions, state.listed.items, settled), conversions

def _run_inputs(state):
    """〈定義：續跑〉 沿用條件: everything a result of this run depends on besides the test itself."""
    manifest, ref = state.manifest, state.listed.ref
    return {'commit': state.records.commit,
            'source_digest': manifest['target']['source_digest'],
            'build_recipe': _file_digest(Path(manifest['target']['project']) / e1.RECIPE_FILE),
            'confirmation_list': {'list_version': ref.get('list_version'), 'digest': ref.get('digest')} if ref else None,
            'support_matrix': _file_digest(e1.SUPPORT_MATRIX),
            # 候選來源的宣告 (#194): a result that rests on a confirmation is not carried past another record
            **{key: ref.get('digest') for key, ref in (('candidate_declarations', state.proposed.ref),
                                                       ('declaration_decisions', state.decided.ref)) if ref},
            'toolkit_version': toolkit.__version__,
            'toolkit_build': toolkit.build_digest()}


def _job(test, inputs):
    """TK-RUN-003: a case as a job. The input digest covers the test as the ScanManifest states it and the
    inputs of the run; the identifier names the test with that digest."""
    input_digest = _digest({'test': test, 'inputs': inputs})
    return {'job_id': 'job-' + hashlib.sha256(f'{test["test_id"]}\n{input_digest}'.encode()).hexdigest()[:16],
            'input_digest': input_digest}


def _resume_differences(resume, state):
    """〈定義：續跑〉 沿用條件: what differs between the earlier run and this one. Anything here refuses the resume."""
    keys = sorted(set(state.inputs) | set(resume.inputs))
    different = [f'{name} differs (earlier {json.dumps(resume.inputs.get(name), ensure_ascii=False)}, '
                 f'now {json.dumps(state.inputs.get(name), ensure_ascii=False)})'
                 for name in keys if name not in resume.inputs or name not in state.inputs or resume.inputs.get(name) != state.inputs.get(name)]
    if different:
        return different
    return [f'test {test_id} is not the test the earlier run had under that name'
            for test_id, job in state.jobs.items()
            if test_id in resume.jobs and resume.jobs[test_id].get('input_digest') != job['input_digest']]


def _carry(state, resume, test, findings, approval_id=None):
    """〈定義：續跑〉 沿用: the record of a case the earlier run judged, or None when it has no definite result
    there. Nothing is sent. The record names where the result and its evidence are; it copies no evidence. It is
    called only for a case this run's checks let run, and names the extra approval this run's authorization lets
    it run under, approval_id: the earlier run's approval is in the record carried_from points to."""
    entry = resume.completed.get(test['test_id'])
    old = entry['execution'] if entry else {}
    if old.get('result') not in ('passed', 'failed'):
        return None
    ex = state.records.new('exec', **{k: old.get(k) for k in (
        'test_id', 'template_id', 'requirement_id', 'requirement_version', 'actor_ref', 'resource_ref', 'started_at',
        'ended_at', 'result')}, error=None, evidence=[],
        carried_from={'run_id': resume.run_id, 'execution_id': old['id'], 'execution_digest': _digest(old)})
    ex.update({k: old[k] for k in ('case_kind', 'checks') if k in old})
    if approval_id:
        ex['approval_id'] = approval_id
    candidate = state.candidates.get(test['test_id'])
    if candidate:  # 候選來源的宣告 (#194): keep candidate provenance on carried execution records and findings
        ex['candidate'] = dict(candidate)
    ex['job'] = dict(state.jobs[test['test_id']])
    if old['result'] == 'failed' and entry.get('finding'):
        _record_finding(state, findings, test, ex, entry['finding'].get('proven') is True)
    return ex


def _rerun_reason(resume, test_id, execution=None):
    """〈定義：續跑〉: why a case of a resumed run was not carried over."""
    if test_id not in resume.jobs:
        return 'not in the earlier run'
    earlier = (resume.completed.get(test_id) or {}).get('execution') or {}
    if earlier.get('result') in ('passed', 'failed') and execution is not None:
        return (f'not carried over: this run does not let it run ({execution["result"]}: {execution.get("error")}); '
                f'the earlier run had it {earlier["result"]}')
    if test_id in resume.completed:
        return f'no definite result in the earlier run ({resume.completed[test_id]["execution"].get("result")})'
    if test_id in resume.dispatched:
        return 'unfinished in the earlier run: dispatched without a recorded result'
    return 'not dispatched in the earlier run'


def _resume_report(state, executions):
    resume = state.resume
    carried = [e for e in executions if 'carried_from' in e]
    return {'previous_run_id': resume.run_id, 'source': resume.source, 'journal_digest': resume.journal_digest,
            'report_digest': resume.report_digest, 'previous_environment': resume.previous_environment,
            'refused': list(state.resume_refused),
            'carried': [{'test_id': e['test_id'], 'job_id': e['job']['job_id'], **e['carried_from']} for e in carried],
            'rerun': [] if state.resume_refused or not state.jobs else
                     [{'test_id': e['test_id'], 'reason': _rerun_reason(resume, e['test_id'], e)}
                      for e in executions if 'carried_from' not in e]}


def _environment_report(profile):
    """The report's environment summary from an EnvironmentProfile (〈定義：核心資料物件與相依紀錄〉, TK-SCP-001,
    TK-ENV-007, TK-EVD-005)."""
    return {
        'mode': profile['mode'],
        'profile_digest': _digest(profile),
        'unsupported': list(profile.get('unsupported') or []),
        'known_differences': list(profile.get('known_differences') or []),
        'isolation': profile.get('isolation') or {},  # 〈定義：E1 隔離〉; an empty record does not validate
        'build_sandbox': profile.get('build_sandbox'),  # 〈定義：建置沙盒〉; None: the recipe has no build command
        'test_data': profile.get('test_data') or {},  # TK-SBX-011, TK-SBX-012; likewise
        # TK-EVD-001: the version of the synthetic data and the content digest of each service image
        'seed_version': profile.get('seed_version') or '',
        'service_images': [{'service': name, 'image': s.get('image') or '', 'digest': s.get('image_digest') or ''}
                           for name, s in sorted((profile.get('services') or {}).items())],
    }


def run(manifest, prepare=environment.prepare, clock=time.monotonic, abort=None, self_validation=False,
        journal=None, resume=None, model=None, scanner=None, registry_entry=None, capability_record=None,
        feedback_state=None, wall=None):
    """Run the manifest's tests against its project and return the report and its Markdown.

    A run that cannot start (source digest mismatch, BuildRecipe step blocked) is
    reported with status blocked and the reason; every planned test is blocked.
    clock() gives seconds; the run's time limit is measured with it, from here on. abort is the control
    area's stop signal (Abort): once requested, no further case is dispatched and the run ends as
    〈定義：中止與清理〉 says, with a report. self_validation marks a run of the toolkit's own acceptance
    (TK-VAL-001): only then may a test carry a fault to inject (〈定義：故障注入〉). It is not a field of the
    ScanManifest, so the plan of a scan cannot turn it on. journal takes an entry before a case is sent and one
    with its result (〈定義：續跑〉); resume is what an earlier run left: its judged cases are carried over
    instead of being sent again, unless the two runs differ in what their results depend on. model is the
    model adapter of the run (toolkit.adapters): with one, the review tasks of the inventory are sent to it
    (〈定義：模型審查的最小路徑〉); without one the model-review stage does not run. scanner is the secret
    scanner everything sent to the model passes through (〈定義：機密掃描與遮罩〉); when None, maz-secrets
    (rust_bridge.RustScanner): a run with a model is then blocked at preflight without its executable.
    capability_record is the path of the control zone's capability verification record (TK-MOD-011): a probe
    that succeeds is kept there, and a later run within the validity period does not probe again.
    feedback_state is the path of the control zone's feedback state record (〈定義：有界回饋流程〉, TK-RUN-011): with
    limits.feedback, the round reads the state the last round left there and writes its own.
    wall() gives the UTC time the authorization is checked at (〈定義：測試授權紀錄〉): when the run starts and
    again before each test is sent (#216); the time now when None.
    """
    abort = abort or Abort(clock)
    wall = wall or (lambda: datetime.now(timezone.utc))
    run_start = wall()
    run_id = f'run-{run_start:%Y%m%d%H%M%S}-{secrets.token_hex(3)}'
    state = _RunState(manifest, _Records(run_id, _commit(manifest)), clock=clock, started=clock(),
                      self_validation=self_validation, resume=resume, model=model, scanner=scanner, registry_entry=registry_entry,
                      capability_record=capability_record, feedback_state=feedback_state)
    state.abort = abort  # the review stops at it too (TK-RUN-005 step 1)
    problem = _preflight(state, run_start)
    if problem:
        return _blocked(state, problem, stage='preflight')
    _read_feedback_state(state)  # 〈定義：有界回饋流程〉 跨輪狀態: before the round, not after its cases
    state.inputs = _run_inputs(state)
    state.jobs = {t['test_id']: _job(t, state.inputs) for t in manifest['tests']}
    if resume:
        state.resume_refused = _resume_differences(resume, state)
        if state.resume_refused:  # 〈定義：續跑〉 沿用條件: no result is carried and nothing is started
            return _blocked(state, f'resume refused, nothing was started and no result of run {resume.run_id} was '
                                   f'carried over: ' + '; '.join(state.resume_refused), stage='preflight')
    if journal:
        journal.write('run', run_id=run_id, inputs=state.inputs, jobs=state.jobs, pid=os.getpid(),
                      host=socket.gethostname(), resumed_from=resume.run_id if resume else None)
    project = manifest['target']['project']
    prepared = prepare(project)
    if isinstance(prepared, e1.Blocked):
        return _blocked(state, f'environment blocked at BuildRecipe step {prepared.step}: '
                               f'{prepared.reason}', stage='dynamic_execution',
                        measure=prepared.measure or e1.new_measure())  # an unusable recipe: nothing was attempted
    ops = prepared.env  # the operations on the stack (toolkit.environment), not its handles
    state.declaration_map = prepared.profile.get('declaration_map')
    ops.request_limit = manifest['limits']['max_requests']

    def stop_if_aborted():  # before every request and observer read of a case
        if abort.requested:
            _stop_dispatch(ops, abort)
            raise environment.Aborted(abort.reason)
    ops.before_request = stop_if_aborted
    cleanup = None
    executions, findings = [], []
    stopped = None  # reason the remaining tests cannot run
    undispatched = 0  # cases the run's limits left no room for
    try:
        env_report = _environment_report(prepared.profile)
        if not env_report['unsupported']:
            for test, precheck in zip(manifest['tests'], state.prechecks):
                started, evidence = _now(), []
                if not precheck.runnable:  # 〈定義：續跑〉: what this run does not let run is not carried over either
                    executions.append(_execution(state, test, started, *precheck.outcome(stopped)))
                    continue
                carried = _carry(state, resume, test, findings, precheck.approval_id) if resume else None
                if carried:  # 〈定義：續跑〉: judged by the earlier run on the same inputs; not sent again
                    executions.append(carried)
                    if journal:
                        journal.write('completed', test_id=test['test_id'], **carried['job'], execution=carried,
                                      finding=resume.completed[test['test_id']].get('finding'))
                    continue
                if stopped:
                    executions.append(_execution(state, test, started, *precheck.outcome(stopped)))
                    continue
                short = None if abort.requested else _limit_reached(state, test)
                if isinstance(short, _TimeUsedUp):
                    abort.request(str(short), source='system')  # TK-RUN-004 資源超限
                if abort.requested:  # TK-RUN-005 step 1: nothing is dispatched after the request
                    _stop_dispatch(ops, abort)
                    executions.append(_execution(state, test, started, 'cancelled',
                                                 f'not dispatched: the run was aborted ({abort.reason})'))
                    continue
                if short:  # TK-BUD-003: limited before dispatch; the case stays in the denominator, untested
                    executions.append(_execution(state, test, started, 'untested', f'not dispatched: {short}'))
                    undispatched += 1
                    continue
                not_logged_in = [ref for ref in _test_identities(test)
                                 if prepared.profile['identities'].get(ref, {}).get('login') == 'blocked']
                if not_logged_in:  # TK-ENV-005: blocked with its identity; no other identity or login stands in
                    reasons = '; '.join(f'{ref}: {prepared.profile["identities"][ref]["reason"]}' for ref in not_logged_in)
                    # Not sent, so it ran under no approval (〈定義：測試授權紀錄〉 報告, #114)
                    executions.append(_execution(state, test, started, 'blocked',
                                                 f'test identity not logged in ({reasons})'))
                    continue
                # 〈定義：測試授權紀錄〉 涵蓋每個測試: checked again just before the send (#216, TK-ENV-002)
                checked_at = wall()
                lapsed = authorization.send_problem(state.granted.doc, precheck.approval_id, checked_at)
                if lapsed:  # not sent, so it ran under no approval; the later tests are checked in their turn
                    executions.append(_execution(state, test, started, 'blocked',
                                                 f'test authorization does not cover the test any more: {lapsed}'))
                    continue
                checked = control.utc_text(checked_at)  # as the record gives it
                expired = _expired_exception(state, test, checked_at)
                if expired:  # noted for the report; the next run resets the item (〈定義：確認清單〉 到期, #219)
                    state.expired_exceptions.add(expired['item_id'])
                if expired and _allowed_by(expired, test):  # no longer allowed: not sent
                    executions.append(_execution(state, test, started, 'blocked', (
                        f'the 合法例外 of confirmation item {expired["item_id"]} expired at {expired["review"]["expiry"]}, '
                        f'before the test was sent at {checked}: the allowed case it lets run is not sent, and the next '
                        f'run resets the item to pending (〈定義：確認清單〉 到期)')))
                    continue
                denial = _case_kind(test) == item_rule.DENIAL
                job = state.jobs[test['test_id']]
                if job['job_id'] in state.dispatched:  # TK-RUN-003: the same job is never sent twice
                    executions.append(_execution(state, test, started, 'error', f'job {job["job_id"]} was already dispatched',
                                                 checked_at=checked))
                    continue
                state.dispatched.add(job['job_id'])
                if journal:  # on disk before the first request: a run killed from here on leaves the case as sent
                    journal.write('dispatched', test_id=test['test_id'], **job)
                undo = None
                try:
                    # Inside the case's handling: a failed injection is that case's error, not the run's (TK-RUN-001).
                    undo, injected = ops.inject(test.get('fault'), test['actor_ref'],
                                                test.get('fault_api_key') or test.get('api_key', 'anon-jwt'), _timeout(test))
                    if injected:
                        evidence.append(_captured(injected))
                    _check_api_keys(ops, test, denial)
                    if denial:
                        result, checks = _denial_case(ops, test, evidence)
                    else:
                        result, checks = _allowed_case(ops, test, evidence)
                    error = None
                except observer.ObservationFailed as e:
                    result, checks, error = 'blocked', None, f'observation failed: {e}'
                except environment.RequestTimeout as e:
                    result, checks, error = 'error', None, f'timeout: {e}'
                except environment.RequestFailed as e:
                    result, checks, error = 'error', None, f'request failed: {e}'
                except environment.ApiKeyUnavailable as e:
                    result, checks, error = 'blocked', None, f'API key unavailable: {e}'
                except environment.InjectionFailed as e:  # 〈定義：故障注入〉: never judged as if the fault were there
                    result, checks, error = 'blocked', None, f'fault injection failed: {e}'
                    if e.evidence:
                        evidence.append(_captured(e.evidence))
                except environment.LimitReached as e:  # the count before dispatch should have held the case back
                    result, checks, error = 'error', None, f'request limit reached inside the case: {e}'
                except environment.Aborted:  # TK-RUN-005 step 5: what it did before the abort is not known
                    result, checks, error = 'error', None, ('aborted in flight: the case did not finish and its '
                                                            'outcome is unknown')
                    abort.in_flight = test['test_id']
                finally:
                    if undo and not abort.requested:  # an aborted run is about to destroy the stack
                        undo()
                    state.requests = ops.requests
                if test.get('fault') and result in ('passed', 'failed'):
                    # 〈定義：故障注入〉: a fault makes its case undeterminable. A verdict means the fault was not
                    # in place, and what was judged is not what the test set out to try.
                    result, error = 'blocked', (f'the injected fault {test["fault"]} had no effect: the case was '
                                                f'judged {result} as if without it')
                # it ran under this approval, checked then, if any of its requests went out; a case blocked before
                # its first request (an API key that is not there) sent nothing under it (#238)
                sent = report.was_sent({'result': result, 'evidence': evidence})
                ex = _execution(state, test, started, result, error, approval_id=precheck.approval_id if sent else None,
                                checked_at=checked if sent else None)
                if test.get('fault'):
                    ex['fault'] = test['fault']
                ex['case_kind'] = _case_kind(test)
                if checks is not None:
                    ex['checks'] = checks
                ex['evidence'] = [report.bound_to(ex['id'], f'{ex["id"]}-ev{i + 1}', ev)  # each a reference
                                  for i, ev in enumerate(evidence)]
                executions.append(ex)
                proven = None
                if result == 'failed' and denial:  # a failed allowed case is a broken permitted access, not a leak
                    proven = _proven(ex)
                    # sent after the 合法例外 of its item expired: at most 證據待補, as on the reset item (#219, TK-REQ-003)
                    _record_finding(state, findings, test, ex, proven, capped=expired is not None)
                if journal:
                    journal.write('completed', test_id=test['test_id'], **job, execution=ex,
                                  finding=None if proven is None else {'proven': proven})
                if denial and DENIAL_TEMPLATES[test['template_id']]['writes'] and not abort.requested:
                    reset_began = state.clock()
                    reset = ops.reset()
                    state.reset_seconds.append(max(0.0, state.clock() - reset_began))
                    if reset:
                        stopped = f'environment reset failed after {test["test_id"]}: {reset.reason}'
                        # TK-RUN-004 清理失敗: an abort by the system; TK-SBX-010 has the later cases blocked
                        abort.request(stopped, source='system', undispatched='blocked')
                        _stop_dispatch(ops, abort)
    finally:
        if abort.requested:
            _stop_dispatch(ops, abort)
            for step in ('in_flight_ended', 'evidence_kept', 'in_flight_checked'):
                abort.mark(step)  # the case in flight has ended; the records made so far go into the report
        cleanup = _clean_up(ops)
        if abort.requested:
            abort.mark('environment_isolated')
    if env_report['unsupported']:
        reason = 'environment outside support matrix (TK-SCP-001): ' + '; '.join(env_report['unsupported'])
        state.gaps = state.gaps + [{'scope': f'environment:{u}', 'reason': 'version outside support matrix (TK-SCP-001)'}
                                   for u in dict.fromkeys(env_report['unsupported'])]
        now = _now()
        executions = [_execution(state, t, now, *p.outcome(reason, 'unsupported'))
                      for t, p in zip(manifest['tests'], state.prechecks)]
        return _finish(state, executions, [], status='blocked', reason=reason,
                       stages=_stages(preflight={'status': 'completed'},
                                      dynamic_execution={'status': 'blocked', 'reason': reason}),
                       environment=env_report, matrix=_authorization_matrix(prepared), cleanup=cleanup,
                       abort=abort.record() if abort.requested else None, measure=ops.build_measure())
    definite = all(e['result'] in ('passed', 'failed') for e in executions)
    cancelled = sum(e['result'] == 'cancelled' for e in executions)
    aborted = f'aborted by the {abort.source}: {abort.reason}' if abort.requested else ''
    if cancelled:  # TK-RUN-005 step 6: a run that left cases undispatched is cancelled, whatever the others say
        status, reason = 'cancelled', f'{aborted}; {cancelled} cases were not dispatched'
        dynamic = {'status': 'cancelled', 'reason': aborted}
    else:
        dynamic = ({'status': 'failed', 'reason': f'stopped, environment isolated: {stopped}'} if stopped
                   else {'status': 'completed'})
        reason = 'some tests have no definite result'
        if undispatched:
            reason += f'; {undispatched} not dispatched because an execution limit was reached (TK-BUD-003)'
        status, reason = ('completed', '') if definite else ('partial', reason)
    if cleanup['environment'] != 'destroyed':  # TK-ENV-003: a platform anomaly, never a completed run
        anomaly = 'platform anomaly: the environment was not destroyed (' + '; '.join(cleanup['leftovers']) + ')'
        status, reason = ('partial' if status == 'completed' else status), '; '.join(x for x in (reason, anomaly) if x)
    return _finish(state, executions, findings, status=status, reason=reason,
                   stages=_stages(preflight={'status': 'completed'}, dynamic_execution=dynamic),
                   environment=env_report,
                   matrix=_authorization_matrix(prepared), cleanup=cleanup,
                   abort=abort.record() if abort.requested else None, measure=ops.build_measure())


def _clean_up(ops):
    """Destroy the environment and say whether it is gone (TK-ENV-003, 〈定義：中止與清理〉). A destroy that
    cannot be carried out is a leftover too: the report is still made."""
    try:
        left = ops.destroy()
    except (RuntimeError, OSError) as e:
        left = [f'destroy did not complete: {type(e).__name__}: {e}']
    return {'environment': 'destroy_failed' if left else 'destroyed', 'leftovers': left}

def _expired_exception(state, test, at):
    """The confirmation item the test rests on when it is a 合法例外 that has expired by at, or None (〈定義：確認清單〉
    到期, #219). The run started before its expiry, so the list still holds it as reviewed."""
    item = state.listed.item(test)
    return item if item and confirmation.has_expired(item, at) else None


def _noted_expiries(requirements, expired):
    """The report's requirements with each item whose 合法例外 a test found expired before it was sent marked so
    (〈定義：確認清單〉 到期, #219)."""
    return [{**r, 'confirmation': {**r['confirmation'], 'expired_during_run': True}} if r['id'] in expired else r
            for r in requirements]


def _allowed_by(item, test):
    """Whether item, a 合法例外, is what lets test run: an allowed case it lists (TK-DYN-003)."""
    return _case_kind(test) == item_rule.ALLOWED and test.get('test_id') in (item['review'].get('allowed_tests') or [])


def _execution(state, test, started, result, error=None, approval_id=None, checked_at=None):
    ex = state.records.new('exec', test_id=test.get('test_id'), template_id=test.get('template_id'),
                           requirement_id=test.get('requirement_id'),
                           requirement_version=_item_version(state.listed, test),
                           actor_ref=test.get('actor_ref'),
                           resource_ref=test.get('resource_ref'), started_at=started, ended_at=_now(),
                           result=result, error=error, evidence=[])
    if approval_id:  # the extra approval a test that ran was let past 〈定義：測試授權紀錄〉 by (TK-ENV-001)
        ex['approval_id'] = approval_id
    if checked_at:  # when its authorization was checked, just before it was sent (#216)
        ex['authorization_checked_at'] = checked_at
    candidate = state.candidates.get(test.get('test_id')) if isinstance(test.get('test_id'), str) else None
    if candidate:  # 候選來源的宣告 (#194): the candidate group the test was listed for, and who confirmed it
        ex['candidate'] = dict(candidate)
    test_id = test.get('test_id')
    if isinstance(test_id, str) and test_id in state.jobs:  # TK-RUN-003; a run blocked before its inputs has no jobs
        ex['job'] = dict(state.jobs[test_id])
    return ex

def _blocked(state, reason, stage='preflight', measure=None):
    """Every planned test blocked at `stage`, or held by its own precheck; later stages do not run
    (〈定義：工作階段〉)."""
    now = _now()
    tests = _planned_tests(state.manifest)
    prechecks = state.prechecks if len(state.prechecks) == len(tests) else [_Precheck()] * len(tests)
    executions = [_execution(state, t, now, *p.outcome(reason)) for t, p in zip(tests, prechecks)]
    if stage == 'preflight':
        stages = _stages(preflight={'status': 'blocked', 'reason': reason},
                         dynamic_execution={'status': 'not_run', 'reason': 'preflight blocked; no dependent work'})
    else:
        stages = _stages(preflight={'status': 'completed'}, dynamic_execution={'status': 'blocked', 'reason': reason})
    return _finish(state, executions, [], status='blocked', reason=reason, stages=stages,
                   environment=None, matrix=[], measure=measure)


NOT_IMPLEMENTED = {'status': 'not_run', 'reason': 'stage not implemented in this toolkit version'}
NO_MODEL = 'no model adapter was given to this run; nothing was sent to a model'
# #186: a run that is blocked has no dynamic result a review could be read against, and a review costs money
REVIEW_NOT_SENT_BLOCKED = 'the run is blocked ({reason}); nothing was sent to a model'
REVIEW_NOT_SENT_UNREAD = 'the confirmation list or the project files were not read; nothing was sent to a model'


def _model_review(state, inv):
    """〈定義：模型審查的最小路徑〉: the model-review record of the run, or None when no model was given or the
    source was not read. Each task's record becomes a record of the run, with the common fields and the review
    bundle version (TK-REV-014)."""
    if state.model is None or not state.listed.items or any(u['file'] == '(project)' for u in inv['unresolved']):
        return None
    files = {path: text for path, text in extract.read_migrations(state.manifest['target']['project']).items()
             if text is not None}
    in_scope = {i['item_id'] for i in state.listed.items.values() if not i['out_of_scope']}
    project = state.manifest['target']['project']
    if state.scanner is None:  # unreachable once preflight ran: it found maz-secrets or blocked the run
        return None
    scanner = state.scanner  # maz-secrets (preflight), or the scanner the caller chose
    limits = state.manifest.get('limits') or {}
    max_cost = limits.get('max_cost_usd')
    ledger = budget.CostLedger(max_cost, strict=True) if isinstance(max_cost, (int, float)) and not isinstance(max_cost, bool) else None
    allowlist = {'providers': limits['model_providers'], 'hosts': limits['network_allowlist']}
    # 〈定義：執行限制的執行〉 時間: the review's requests count against the run's time like the cases' do
    limit = limits.get('max_duration_seconds')
    time_left = (lambda: limit - state.elapsed()) if _is_positive_int(limit) else None
    found = model_review.review(
        inv, files, in_scope, state.model, scanner=scanner, project=project,
        registry_entry=state.registry_entry, data_context=state.manifest.get('data_context', 'unknown'),
        legal_isolation=bool(state.manifest.get('legal_isolation', False)),
        allowlist=allowlist, ledger=ledger, time_left=time_left,
        # TK-RUN-005 step 1: an abort stops what goes to the model as it stops the cases, before every request
        stopped=lambda: (f'aborted: not sent, the run was aborted by the {state.abort.source}: {state.abort.reason}'
                         if state.abort is not None and state.abort.requested else None),
        # the record's credential tags are keyed with the project's salt: without the salt there is no record
        verifications=(capability_record.Store(state.capability_record, state.salt, project)
                       if state.capability_record is not None and state.salt is not None else None),
    )
    found['tasks'] = [state.records.new('review', **task) for task in found['tasks']]
    return found


# TK-DAT-011: preserve model provenance separately from the deterministic test template.
def _model_threats(state, reviewed, settled):
    """The candidates that passed the gate, as threats (TK-REV-020). They say they come from the model and carry
    nothing of the extraction; the claim is kept for people and decides nothing (TK-PIJ-002, TK-DAT-007).
    settled is the threats from the requirements with their states: each threat from the model names those of
    its item and table and the tests that ran for them, and stays untested (#190)."""
    out = []
    by_id = {c['candidate_id']: c for c in (reviewed or {}).get('candidates', [])}
    for group in (reviewed or {}).get('groups', []):  # one threat for each deduplicated group (TK-DAT-005)
        if group['status'] != 'accepted':
            continue
        c = next(by_id[m['candidate_id']] for m in group['members'] if m['decision'] == 'accepted')
        item = state.listed.items[c['requirement_id']]
        out.append({'threat_id': f'THR-M:{c["candidate_id"]}', 'source': threats.MODEL, 'rule': c['bundle_version'],
                    'requirement_id': c['requirement_id'], 'requirement_version': item['version'],
                    'requirement_status': item['status'], 'resource': c['object_ref'], 'operation': None,
                    'weakness': c['root_cause'], 'stride': [], 'entries': [], 'state': 'untested',
                    'reason': None, 'templates': [], 'declarations': [],
                    'candidate_id': c['candidate_id'], 'checklist_item': c['checklist_item'],
                    'group_id': group['group_id'], 'candidate_ids': [m['candidate_id'] for m in group['members']]})
    for threat in out:
        threat['related_threats'], threat['related_tests'] = threats.related(threat, settled)
        threat['reason'] = (threats.RELATED_TESTED.format(n=len(threat['related_tests'])) if threat['related_tests']
                            else threats.RELATED_NONE)
    return out


def _stages(preflight, dynamic_execution):
    """The six stages of 〈定義：工作階段〉 with their outcome in this run."""
    return [{'stage': 'preflight', **preflight},
            {'stage': 'static_analysis', **NOT_IMPLEMENTED},
            {'stage': 'model_review', 'status': 'not_run', 'reason': NO_MODEL},
            {'stage': 'threat_planning', **NOT_IMPLEMENTED},
            {'stage': 'dynamic_execution', **dynamic_execution},
            {'stage': 'judgement_report', 'status': 'completed'}]

NOT_READ = 'preflight blocked; the project files were not read'
NO_MIGRATIONS = 'the project has no supabase/migrations/*.sql files'


def _inventory(state, stages):
    """The inventory of the project under test (〈定義：擷取結果〉): read only once preflight verified the source,
    and not called complete when there is nothing to read (TK-ARC-004). Identity gaps join the unsupported scopes."""
    if stages[0]['status'] != 'completed':
        return inventory.not_read(NOT_READ, extra_unsupported=state.gaps)
    files = extract.read_migrations(state.manifest['target']['project'])
    if not files:
        return inventory.not_read(NO_MIGRATIONS, extra_unsupported=state.gaps)
    return inventory.inventory(files, extra_unsupported=state.gaps)

def _cases(state, executions, inv):
    """The scheduled tests as coverage() takes them: each with its result and the inventory items it exercises.
    A test rests on a confirmation item, which names its resource (S2) or resources (S1)."""
    cases = []
    for test, ex in zip(_planned_tests(state.manifest), executions):
        item = state.listed.item(test)
        resources = [item['resource']] if item and item.get('resource') else list((item or {}).get('resources', []))
        command = _command(test)
        # passed and failed are only given when the precondition and the control held (everything else is blocked)
        cases.append({'id': ex['test_id'], 'record': ex['id'], 'result': ex['result'], 'valid': True, 'module': MODULE,
                      'covers': inventory.covers(inv, resources, command) if command else []})
    return cases

def _proposals_file(groups, records, created_at):
    """〈定義：候選測試宣告〉 the candidate declarations file of the run, from its groups."""
    return candidate_declarations.document(groups, {
        'id': f'candidate-declarations-{records.run_id}', 'run_id': records.run_id, 'source_id': SOURCE_ID,
        'commit': records.commit, 'created_at': created_at})


def _review_cost_usd(doc):
    """What the model review of the report cost, settled and uncertain together (TK-BUD-001); 0 without one."""
    ledger = ((doc.get('model_review') or {}).get('governance') or {}).get('cost_ledger') or {}
    return float(ledger.get('spent_usd') or 0.0) + float(ledger.get('uncertain_usd') or 0.0)


def _read_feedback_state(state):
    """〈定義：觀測紀錄〉 跨輪狀態: read the control zone's feedback state record as the round begins, once preflight
    passed, into state.feedback_store and state.feedback_earlier: what is written to the record while the cases run
    is not what this round goes on from. Nothing is read without limits.feedback or without a record named."""
    manifest = state.manifest
    limits = manifest.get('limits') if isinstance(manifest.get('limits'), dict) else {}
    if limits.get('feedback') is None or state.feedback_state is None:
        return
    target_cfg = manifest.get('target') if isinstance(manifest.get('target'), dict) else {}
    state.feedback_store = feedback_state.StateRecord(state.feedback_state, target_cfg.get('project'))
    state.feedback_earlier = state.feedback_store.read()


def _keep_feedback_state(state, doc):
    """〈定義：觀測紀錄〉 跨輪狀態: write the state of the round to the control zone's record, once the report is valid
    and its Markdown made, so that a run that ends without them does not count its round. When the write fails the
    report says so (written false, and why). Returns (what puts the record back as it was, StateRecord.restore, for
    the caller whose writing of the report's files then fails, or None when nothing was written; whether the report
    changed, so that its Markdown is made again)."""
    store = getattr(state, 'feedback_store', None)
    if store is None:
        return None, False
    problem = store.write(doc['feedback']['state'])
    if problem is None:
        return store.restore, False
    doc['feedback']['state_record'].update(written=False, reason=problem)
    problems = report.validate(doc)
    if problems:  # not to be reached: a record not written is a report the schema takes
        raise RuntimeError('the toolkit produced an invalid report: ' + '; '.join(problems))
    return None, True


def _bounded_feedback(state, doc, cleanup, proposed):
    """〈定義：有界回饋流程〉 (TK-RUN-011, #196): the feedback record of the run, in doc['feedback'], when limits.feedback
    is set and usable (an unusable one blocked the run at preflight: there is no round to evaluate). The state the
    last round left is read from the control zone's feedback state record and this round's is written back; without
    a record, or with one that cannot be read, the round proposes nothing. The groups it lists for in-scope
    observations join the candidate declarations file; returns that file, the given one when the round lists none."""
    manifest, records = state.manifest, state.records
    limits = manifest.get('limits') if isinstance(manifest.get('limits'), dict) else {}
    policy = limits.get('feedback')
    if policy is None or feedback.validate_policy(limits) or feedback.manifest_problems(manifest):
        return proposed
    blocked = doc['status'] == 'blocked'  # it ran no round: the record is not written
    store, earlier = state.feedback_store, state.feedback_earlier  # read as the round began (_read_feedback_state)
    if earlier is None:  # not read: no record named (whether or not the run was blocked), or blocked at preflight
        earlier = feedback_state.Earlier(feedback_state.NOT_GIVEN if state.feedback_state is None
                                         else feedback_state.NOT_READ)
    target = feedback.Target(commit=records.commit, target_digest=doc['manifest'].get('source_digest'),
                             scope=manifest.get('scope') if isinstance(manifest.get('scope'), dict) else {})
    outcome = feedback.RunOutcome(
        env_failed=doc['status'] in ('blocked', 'failed') or bool(cleanup and cleanup.get('environment') != 'destroyed'),
        cost_usd=_review_cost_usd(doc), duration_seconds=doc['limits']['elapsed_seconds'])
    listing = feedback.Listing(
        items=getattr(state.listed, 'items', None) or {}, declaration_map=state.declaration_map,
        declared=_planned_tests(manifest),
        room=candidate_declarations.PER_RUN - sum(len(g['declarations']) for g in (proposed or {}).get('groups', [])))
    record, groups = feedback.evaluate(doc['observations'], policy, target=target, outcome=outcome, earlier=earlier,
                                       listing=listing)
    # what this run does with the record: a state that could not be read is never written over, and a blocked run
    # ran no round to count. The write itself waits for the report to be made (_keep_feedback_state).
    not_written = ('the run was blocked: it ran no round' if blocked else
                   'no feedback state record was named' if store is None else
                   'it could not be read, and is not written over' if earlier.read == feedback_state.UNREADABLE else
                   None)
    record['state_record'] = {'read': earlier.read, 'written': not_written is None, 'reason': not_written}
    doc['feedback'] = record
    state.feedback_store = store if not_written is None else None  # what _keep_feedback_state writes to
    if not groups:
        return proposed
    proposed = _proposals_file((list(proposed['groups']) if proposed else []) + groups, records, doc['created_at'])
    # the report names the file once: in the model review when there is one, else in the feedback record
    (doc['model_review'] if doc.get('model_review') else record)['candidate_declarations'] = \
        candidate_declarations.summary(proposed)
    return proposed


def _finish(state, executions, findings, status, reason, stages, environment, matrix, cleanup=None, abort=None,
            measure=None):
    manifest, records, listed = state.manifest, state.records, state.listed
    inv = _inventory(state, stages)
    env_supported = not (environment and environment['unsupported'])
    numbers = coverage.coverage(inv, _cases(state, executions, inv), _exclusions(manifest),
                                environment_supported=env_supported)
    read = not any(u['file'] == '(project)' for u in inv['unresolved'])
    cov_record = records.new(
        'coverage', inventory_source=(f"{inv['rule']} extraction of supabase/migrations/*.sql" if read
                                      else inv['unresolved'][0]['reason']),
        inventory={'rule': inv['rule'], 'supported_version': extract.SUPPORTED_VERSION, 'loaded': inv['loaded'],
                   'completeness': inv['completeness'], 'unresolved': inv['unresolved']},
        unsupported_items=[dict(u) for u in inv['unsupported_items']], **numbers)
    target = manifest.get('target') if isinstance(manifest.get('target'), dict) else {}
    target_digest = target.get('source_digest')
    manifest_ref = {'id': manifest.get('id'), 'digest': _digest(manifest),
                    **({'source_digest': target_digest} if isinstance(target_digest, str) and target_digest.strip() else {})}
    doc = {'schema_version': '1', 'run_id': records.run_id, **({'self_validation': True} if state.self_validation else {}), 'id': f'report-{records.run_id}', 'created_at': _now(),
           'source_id': SOURCE_ID, 'commit': records.commit, 'status': status,
           'manifest': manifest_ref,
           'stages': stages, 'requirements': _noted_expiries(_requirements(manifest, listed), state.expired_exceptions),
           'authorization_matrix': matrix,
           'execution_records': executions, 'findings': findings, 'coverage': cov_record,
           'limits': _limits_report(state),
           'source_changes': []}  # TK-ENV-006: the source under test is the pinned one (source_digest); v0.1 changes none
    if reason:  # status_reason says why the run is not completed, and what the owner has to do about it
        doc['status_reason'] = reason + _handover_note(listed)
    if environment:
        doc['environment'] = environment
    if cleanup:
        doc['cleanup'] = cleanup
    if measure is not None:  # 〈定義：環境建置的量測〉: a record of its own, apart from the coverage (TK-ENV-006)
        doc['environment_build'] = measure
    if abort:
        doc['abort'] = abort
    if state.resume:
        doc['resume'] = _resume_report(state, executions)
    doc['observations'] = _observations(state, executions)
    doc['threats'], doc['conversions'] = _threat_planning(state, inv)
    # 〈定義：問題狀態〉 本次未重現 (TK-HRV-002, #195): a candidate whose confirmed tests all passed is a finding that
    # waits for a disposition; that nothing was reproduced does not rule the candidate out
    for group, exec_records in threats.not_reproduced(state.proposed.doc, doc['conversions'], executions):
        item = listed.items.get(group['requirement_id'])
        if item is not None:
            findings.append(state.records.new(
                'finding', fingerprint=_digest({'group_id': group['group_id'], 'requirement_id': group['requirement_id'],
                                                'algorithm': CANDIDATE_FINGERPRINT_VERSION}),
                fingerprint_version=CANDIDATE_FINGERPRINT_VERSION, requirement_id=group['requirement_id'],
                requirement_version=item['version'], root_cause=group['weakness'], status='not_reproduced',
                evidence_type='dynamic', execution_record_ids=[r['id'] for r in exec_records],
                candidate_groups=[group['group_id']]))
    for key, held in (('candidate_declarations', state.proposed), ('declaration_decisions', state.decided)):
        if held.ref:  # 候選來源的宣告 (#194): the records the run's candidate declarations were checked against
            doc[key] = {**held.ref, **({'run_id': held.doc['run_id']} if key == 'candidate_declarations' else {})}
    proposed = None
    # 〈定義：模型審查的最小路徑〉 有沒有模型 (#186): a blocked run sends no review task and no capability probe
    doc['model_review'] = None if status == 'blocked' else _model_review(state, inv)
    # TK-SEC-010. Local file scanning is independent of sending review tasks.
    if state.model is None and status in ('completed', 'partial') and read:
        scanner = state.scanner or secrets_scan.Scanner(state.salt or secrets.token_bytes(32))
        project_scan = model_review.project_secrets(scanner, target['project'])
        doc['project_secrets'] = project_scan
        if not project_scan['scanned'] and status == 'completed':
            doc['status'] = 'partial'
            doc['status_reason'] = 'project secret scan did not complete'
    if not doc['model_review'] and state.model is not None:  # a model was given and nothing went to it: say why
        for stage in doc['stages']:
            if stage['stage'] == 'model_review':
                stage['reason'] = (REVIEW_NOT_SENT_BLOCKED.format(reason=reason) if status == 'blocked'
                                   else REVIEW_NOT_SENT_UNREAD)
    doc['limits'] = _limits_report(state)  # the time the review took is part of what the run used
    if doc['model_review']:
        from_model = _model_threats(state, doc['model_review'], [t for t in doc['threats'] if t['source'] == threats.SOURCE])
        # a candidate group an earlier run raised and this review raises again is one threat, with its tests (#194)
        again = {t['group_id']: t for t in doc['threats'] if t.get('carried_from')}
        for threat in from_model:
            earlier = again.get(threat['group_id'])
            if earlier:
                threat.update({k: earlier[k] for k in ('state', 'reason', 'declarations', 'carried_from')})
                doc['threats'].remove(earlier)
        used_ids = {t['threat_id'] for t in doc['threats']}
        for threat in from_model:
            if threat['threat_id'] in used_ids:
                threat['threat_id'] = f'{threat["threat_id"]}@{threat["group_id"][-8:]}'
            used_ids.add(threat['threat_id'])
        doc['threats'] = doc['threats'] + from_model
        # 〈定義：候選測試宣告〉 (#192): proposals for the candidates no test covers; none is converted or run here
        groups = candidate_declarations.propose(from_model, listed.items, state.declaration_map, _planned_tests(manifest))
        if groups:
            proposed = _proposals_file(groups, records, doc['created_at'])
            doc['model_review']['candidate_declarations'] = candidate_declarations.summary(proposed)
        blocked = [t['task_id'] for t in doc['model_review']['tasks'] if t['coverage'] != model_review.FULL]
        aborted_tasks = [t['task_id'] for t in doc['model_review']['tasks']
                         if str(t.get('detail') or '').startswith('aborted:')]
        for stage in doc['stages']:
            if stage['stage'] == 'model_review':
                stage.clear()
                stage.update({'stage': 'model_review', 'status': 'completed'})
        if abort is None and state.abort is not None and state.abort.requested:
            state.abort.mark('dispatch_stopped')
            doc['abort'] = state.abort.record()
            if aborted_tasks and doc['status'] in ('completed', 'partial'):
                doc['status'] = 'cancelled'
                doc['status_reason'] = (f'aborted by the {state.abort.source}: {state.abort.reason}'
                                        + _handover_note(listed))
        # Not an elif (#164): once an abort was requested, a task that got no answer for another reason still
        # makes the run partial; left as completed, the report was refused and the run ended without one.
        if blocked and doc['status'] == 'completed':  # TK-MOD-006: a task without an answer is not a clean run
            doc['status'] = 'partial'
            doc['status_reason'] = (f'{len(blocked)} of {len(doc["model_review"]["tasks"])} review tasks got no usable '
                                    f'answer from the model ({", ".join(blocked)}); that is not "nothing found"')
    proposed = _bounded_feedback(state, doc, cleanup, proposed)
    doc['threat_summary'] = threats.summary(doc['threats'])
    for stage in doc['stages']:  # 威脅與測試規劃: done whenever the list and the declarations could be read
        if stage['stage'] == 'threat_planning':
            stage.clear()
            stage.update({'stage': 'threat_planning', 'status': 'completed'} if doc['threats'] or doc['conversions'] else
                         {'stage': 'threat_planning', 'status': 'not_run',
                          'reason': 'the confirmation list or the test declarations were not read; no threat list was made'})
    doc['relaxations'] = [dict(r) for r in state.relaxations]
    if listed.ref:
        doc['confirmation_list'] = dict(listed.ref)
        # 單人核准: the relaxations of the list no second person has decided on (TK-REQ-014)
        doc['confirmation_list']['single_approval'] = [
            r['subject'] for r in state.relaxations
            if r['kind'] == 'confirmation_item' and r['approval']['state'] == 'single_approval']
    if state.granted.ref:
        doc['authorization'] = state.granted.report()
    doc['toolkit_version'] = toolkit.__version__
    scope = _reported_scope(manifest)
    if scope:
        doc['scope'] = scope
    # Each finding's review state, as of when the report is made (TK-HRV-010).
    doc = review.apply(doc, state.reviewed.doc, state.reviewed.ref, doc['created_at'],
                       source_root=(manifest.get('target') or {}).get('project') if isinstance(manifest.get('target'), dict) else None)
    doc['evidence_package'] = report.evidence_package(doc)  # TK-EVD-001: last, from everything above
    problems = report.validate(doc)
    if problems:
        raise RuntimeError('the toolkit produced an invalid report: ' + '; '.join(problems))
    markdown = report.render_markdown(doc)
    # last: a run that ends before here (a forced stop while the Markdown is made) does not count its round
    restore, changed = _keep_feedback_state(state, doc)
    if changed:
        markdown = report.render_markdown(doc)
    return Run(doc, markdown, proposed, feedback_restore=restore)
