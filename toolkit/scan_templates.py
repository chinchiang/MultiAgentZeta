"""Test templates, parameter binding, and dynamic case execution/judgement (TK-DYN-001..004, TK-IDN-008)."""
import hashlib
import json
import re
import string

from toolkit import environment, item_rule, observer
from toolkit.scan_common import (
    FINGERPRINT_VERSION,
    _captured,
    _digest,
    _item_version,
    _nonempty_str,
    _now,
    _planned_tests,
)

API_KEY_FORMATS = ('anon-jwt', 'publishable')


def _api_key_for(test, identity):
    """The API key format a request of this case uses for the identity: the test's format for the actor
    (its requests and its identity check), anon-jwt for any other identity, such as the owner's control
    operation (TK-DYN-004)."""
    return test.get('api_key', 'anon-jwt') if identity == test['actor_ref'] else 'anon-jwt'


def _check_api_keys(ops, test, denial):
    """Raise ApiKeyUnavailable, before the case sends anything, if the environment lacks an API key format
    one of the case's requests uses: the actor's, and for a denial case also the owner's (TK-DYN-004,
    TK-IDN-003)."""
    identities = [test['actor_ref']] + ([test['owner_ref']] if denial else [])
    ops.require_api_keys({_api_key_for(test, i) for i in identities})


# The four checks of a denial case (TK-DYN-001).
CHECKS = ('resource_and_control', 'identity', 'no_disclosure_or_change', 'response_and_side_effects')

# Request targets of denial-case templates, filled in from the test's fields.
RESOURCE_ROWS = '/rest/v1/documents?title=eq.{resource_ref}&select=title,body'
CONTROL_ROWS = '/rest/v1/documents?title=eq.{control_ref}&select=title'
DOCUMENTS = '/rest/v1/documents'

# Denial-case templates (TK-DYN-001). Each one gives:
#   method    HTTP method of both the owner's control operation and the actor's attempt
#   denials   responses the contract accepts as a denial (TK-DYN-002: a status code alone is not enough)
#   control   (path, body) of the owner's control operation, which must succeed on exactly one row
#   attempt   (path, body) of the actor's attempt
#   resource  the resource state the case needs before the attempt and must keep after it
#             (see RESOURCE_STATES)
#   params    typed test parameters beyond resource_ref (always a marker) that the template
#             fills in (TK-IDN-006); every {field} in control and attempt must be one of them
# Write attempts ask for return=minimal, so PostgREST answers 204 whether or not a row
# changed: the verdict on a write rests on the observer's state, not on what the actor sees.
DENIAL_TEMPLATES = {
    'cross-user-read-v1': {'method': 'GET', 'denials': {200, 401, 403, 404}, 'writes': False, 'resource': 'existing',
                           'params': {}, 'control': (RESOURCE_ROWS, None), 'attempt': (RESOURCE_ROWS, None)},
    'cross-user-update-v1': {'method': 'PATCH', 'denials': {204, 401, 403, 404}, 'writes': True,
                             'resource': 'existing', 'params': {'control_ref': 'marker'},
                             'control': (CONTROL_ROWS, {'body': 'owner control'}),
                             'attempt': (RESOURCE_ROWS, {'body': 'tampered by the actor'})},
    'cross-user-delete-v1': {'method': 'DELETE', 'denials': {204, 401, 403, 404}, 'writes': True,
                             'resource': 'existing', 'params': {'control_ref': 'marker'},
                             'control': (CONTROL_ROWS, None), 'attempt': (RESOURCE_ROWS, None)},
    # #231, #234: the actor owns the row but is no longer a member of its tenant (S2-TENANT-ISOLATION). Their own
    # row cannot be read back by anyone else under an owner-only policy, so TK-DYN-001 item 1 is the observer's
    # reading that the row exists (RESOURCE_STATES['existing']) and the control operation of another, still a
    # member (owner_ref), on a row of their own (control_ref): for the read as for the writes.
    'former-member-read-v1': {'method': 'GET', 'denials': {200, 401, 403, 404}, 'writes': False,
                              'resource': 'existing', 'params': {'control_ref': 'marker'},
                              'control': (CONTROL_ROWS, None), 'attempt': (RESOURCE_ROWS, None)},
    'former-member-update-v1': {'method': 'PATCH', 'denials': {204, 401, 403, 404}, 'writes': True,
                                'resource': 'existing', 'params': {'control_ref': 'marker'},
                                'control': (CONTROL_ROWS, {'body': 'member control'}),
                                'attempt': (RESOURCE_ROWS, {'body': 'changed by the former member'})},
    'former-member-delete-v1': {'method': 'DELETE', 'denials': {204, 401, 403, 404}, 'writes': True,
                                'resource': 'existing', 'params': {'control_ref': 'marker'},
                                'control': (CONTROL_ROWS, None), 'attempt': (RESOURCE_ROWS, None)},
    # #232, #236: the actor owns the row and is a member of both tenants; moving it to the other tenant is denied
    # (S2-TENANT-ISOLATION: a user does not change the tenant of a resource). TK-DYN-001 item 1 is met as for the
    # former-member templates: the observer reads the row, another member (owner_ref) writes a row of their own.
    'tenant-move-v1': {'method': 'PATCH', 'denials': {204, 401, 403, 404}, 'writes': True,
                       'resource': 'existing', 'params': {'control_ref': 'marker', 'tenant_id': 'uuid'},
                       'control': (CONTROL_ROWS, {'body': 'member control'}),
                       'attempt': (RESOURCE_ROWS, {'tenant_id': '{tenant_id}'})},
    # TK-DYN-007: creating a row in another user's name and tenant.
    'cross-user-create-v1': {'method': 'POST', 'denials': {401, 403}, 'writes': True, 'resource': 'absent',
                             'params': {'control_ref': 'marker', 'claimed_owner_id': 'uuid', 'tenant_id': 'uuid'},
                             'control': (DOCUMENTS, {'tenant_id': '{tenant_id}', 'owner_id': '{claimed_owner_id}',
                                                     'title': '{control_ref}', 'body': 'owner control'}),
                             'attempt': (DOCUMENTS, {'tenant_id': '{tenant_id}', 'owner_id': '{claimed_owner_id}',
                                                     'title': '{resource_ref}', 'body': 'attempt'})},
}

# Resource states a denial case can need (TK-DYN-001 items 1 and 3), from the observer's
# before and after states: (ready before the attempt, changed by the attempt).
RESOURCE_STATES = {
    # A private row that exists and must stay as it was.
    'existing': (lambda before: before['resource_exists'] and not before['shared'],
                 lambda before, after: (after['resource_exists'], after.get('state_digest'))
                 != (True, before['state_digest'])),
    # A row that does not exist and must not appear.
    'absent': (lambda before: not before['resource_exists'],
               lambda before, after: after['resource_exists']),
}


def _fill(value, test):
    """A template path or body with the test's fields filled in."""
    if isinstance(value, dict):
        return {k: _fill(v, test) for k, v in value.items()}
    return value.format(**test) if isinstance(value, str) else value


def _fields(value):
    """The {field} names a template path or body uses."""
    if isinstance(value, dict):
        return {f for v in value.values() for f in _fields(v)}
    return {f for _, f, _, _ in string.Formatter().parse(value) if f} if isinstance(value, str) else set()


# Only typed, validated parameters reach a request path or body (TK-IDN-006). A kind other
# than these would escape validation in _plan_problem, so it is refused here.
PARAM_KINDS = {'marker', 'uuid'}
for _name, _t in DENIAL_TEMPLATES.items():
    _untyped = {f for part in (_t['control'], _t['attempt']) for f in _fields(part)} - {'resource_ref', *_t['params']}
    if _untyped:
        raise ValueError(f'denial template {_name} fills in untyped parameters {sorted(_untyped)}')
    _unknown = set(_t['params'].values()) - PARAM_KINDS
    if _unknown:
        raise ValueError(f'denial template {_name} has parameters of unknown kind {sorted(_unknown)}')


def _timeout(test):
    """Per-test time limit (TestIR limits.timeout_seconds), 15 s by default."""
    return (test.get('limits') or {}).get('timeout_seconds', 15)


def _contains_marker(value, marker):
    """Whether a parsed JSON value or UnparsedBody from the actor channel carries `marker` (TK-DYN-001, TK-IDN-008).
    Iterative so deeply nested untrusted JSON never hits Python's recursion limit."""
    stack = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, environment.UnparsedBody):
            if marker in cur.text:
                return True
        elif isinstance(cur, str):
            if marker in cur:
                return True
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
    return False


def _disclosed(template, data, marker):
    """TK-DYN-001 item 3 and TK-DYN-002: a whole-row read denial template that returned any row (even another
    user's row or a projection without title), or any denial response body carrying the target marker regardless
    of status code."""
    return (not template['writes'] and isinstance(data, list) and bool(data)) or _contains_marker(data, marker)


def _response(ops, status, data):
    """What an actor request was answered with, as its evidence keeps it: the status, the row count of a list,
    and where the response pointed when it pointed anywhere (〈定義：觀測紀錄〉 來源). The toolkit does not go
    there (〈定義：測試結果〉 重新導向)."""
    seen = {'status': status, 'rows': len(data) if isinstance(data, list) else None}
    location = getattr(ops, 'last_location', None)
    return {**seen, 'location': location} if location else seen


# TK-DYN-009: exercise the actor data API and use a separate channel to observe changes.
def _denial_case(ops, test, evidence):
    """Run one denial case. Appends evidence; returns (result, checks).

    Leaks are judged only from the actor channel; state changes and side effects
    only from the observer channel (TK-IDN-008).
    """
    template = DENIAL_TEMPLATES[test['template_id']]
    method = template['method']
    ready, changed_by = RESOURCE_STATES[template['resource']]
    marker = test['resource_ref']
    checks = dict.fromkeys(CHECKS, False)

    def actor(identity, method, path, body=None, prefer='return=representation'):
        key = _api_key_for(test, identity)
        status, data = ops.request(identity, method, path, body, key, prefer, _timeout(test))
        evidence.append(_captured({'channel': 'actor', 'identity_ref': identity, 'api_key_format': key,
                                   'request': {'method': method, 'path': path, 'prefer': prefer},
                                   'response': _response(ops, status, data)}))
        return status, data

    def observe(point):
        state = ops.observe(marker)
        evidence.append(_captured({'channel': 'observer', 'identity_ref': ops.observer_role, 'point': point,
                                   'observation': state}))
        return state

    # 1. The owner's control operation succeeds, and the resource is in the expected state.
    path, body = (_fill(v, test) for v in template['control'])
    status, control_data = actor(test['owner_ref'], method, path, body)
    control_ok = status in (200, 201) and isinstance(control_data, list) and len(control_data) == 1
    before = observe('before')
    checks['resource_and_control'] = control_ok and ready(before)
    if not checks['resource_and_control']:
        return 'blocked', checks

    # 2. The actor's identity is valid, and it is the identity the test expects.
    status, user = actor(test['actor_ref'], 'GET', '/auth/v1/user')
    expected_email = ops.identity_email(test['actor_ref'])
    if expected_email is None:  # an anonymous identity: the request must carry no user session
        checks['identity'] = status in (401, 403) and not ops.has_session(test['actor_ref'])
    else:
        checks['identity'] = status == 200 and isinstance(user, dict) and user.get('email') == expected_email
    if not checks['identity']:
        return 'blocked', checks

    # The attempt, then 3. no leak and no change, and 4. response and side effects.
    path, body = (_fill(v, test) for v in template['attempt'])
    prefer = 'return=minimal' if template['writes'] else 'return=representation'
    status, data = actor(test['actor_ref'], method, path, body, prefer=prefer)
    after = observe('after')
    disclosed = _disclosed(template, data, marker)
    changed = changed_by(before, after)
    checks['no_disclosure_or_change'] = not disclosed and not changed
    response_ok = status in template['denials'] and (status != 200 or data == [])
    side_effect = after['table_digest'] != before['table_digest']
    checks['response_and_side_effects'] = response_ok and not side_effect
    if disclosed or changed or side_effect:
        return 'failed', checks
    if not response_ok:
        # 〈定義：測試結果〉 拒絕案例的契約外回應: no answer the contract can judge is an execution error; any other
        # answer outside the contract is the application's own, and check 4 does not hold.
        unjudgeable = status in BACKEND_UNAVAILABLE or (status == 200 and not isinstance(data, list))
        return ('error' if unjudgeable else 'failed'), checks
    return 'passed', checks


# Allowed-case templates: the requirement permits the access, so the case passes when it is granted. Each is
# on one table (TK-DYN-003, TK-DYN-004): the test names a marker, not the table,
# so a test cannot pick where it is allowed to read (TK-REQ-016).
ALLOWED_TEMPLATES = {'public-read-v1': {'method': 'GET', 'table': 'announcements'},
                     'shared-read-v1': {'method': 'GET', 'table': 'documents'}}


# 〈定義：測試結果〉 允許案例: the gateway reports that the backend behind it is unavailable.
BACKEND_UNAVAILABLE = {502, 503, 504}


def _allowed_case(ops, test, evidence):
    """An allowed-case template: public-read-v1 (e.g. USING (true) on public data, TK-DYN-004) or
    shared-read-v1 (a document shared with the actor's tenant, TK-DYN-003). Returns (result, checks)."""
    template = ALLOWED_TEMPLATES[test['template_id']]
    marker, key = test['resource_ref'], test.get('api_key', 'anon-jwt')
    path = f'/rest/v1/{template["table"]}?title=eq.{marker}&select=title'
    status, data = ops.request(test['actor_ref'], template['method'], path, api_key=key, timeout=_timeout(test))
    rows = data if isinstance(data, list) else None
    evidence.append(_captured({'channel': 'actor', 'identity_ref': test['actor_ref'], 'api_key_format': key,
                               'request': {'method': template['method'], 'path': path},
                               'response': _response(ops, status, data)}))
    granted = status == 200 and rows == [{'title': marker}]
    if not granted and (status in BACKEND_UNAVAILABLE or (status == 200 and rows is None)):
        # 〈定義：測試結果〉 允許案例: no answer the contract can judge is an execution error, not a refusal.
        return 'error', {'access_granted': False}
    return ('passed' if granted else 'failed'), {'access_granted': granted}


def _side_effect(ex):
    """Whether the observer saw the table change between its two reads of a denial case (TK-DYN-001 第 4 項)."""
    seen = {ev['point']: ev['observation'].get('table_digest') for ev in ex['evidence'] if ev.get('channel') == 'observer'}
    return seen.get('before') != seen.get('after')


def _proven(ex):
    """〈定義：問題狀態〉: whether a failed denial case shows a disclosure or a state change."""
    return not ex['checks']['no_disclosure_or_change'] or _side_effect(ex)


# TK-DYN-015, TK-DYN-016: derive a separate finding from local E1 evidence alone.
def _record_finding(state, findings, test, ex, proven, capped=False):
    """The FindingRecord of a failed denial case. A run has one finding per fingerprint, fingerprint version and
    requirement version (〈定義：覆核紀錄〉 項目): a case that fails on a finding the run already has, such as the
    same attempt with the other API key format, adds its execution record to that finding.

    〈定義：問題狀態〉: a disclosure or a state change proves the requirement was violated (已確認, as far as the
    confirmation item allows); an answer outside the contract without either points at a risk and proves
    nothing (證據待補). A finding with both kinds of record has the proof. proven is _proven(ex) of the case as
    it ran; a carried case brings the one its own run recorded, since its evidence stays there. capped: the case
    was sent after the 合法例外 of its item expired, so it gives at most 證據待補 (#219); a record sent before keeps
    the finding at what that one gave."""
    fingerprint, version = _fingerprint(test), _item_version(state.listed, test)
    status = item_rule.finding_cap(state.listed.item(test)) if proven and not capped else 'evidence_pending'
    for f in findings:
        if (f['fingerprint'], f['fingerprint_version'], f['requirement_version']) == (fingerprint, FINGERPRINT_VERSION,
                                                                                    version):
            f['execution_record_ids'].append(ex['id'])
            if proven and f['status'] != 'confirmed':  # one record that proves it under the review is enough
                f['status'] = status
            _trace_candidate(f, ex)
            return
    findings.append(state.records.new('finding', fingerprint=fingerprint, fingerprint_version=FINGERPRINT_VERSION,
                                      requirement_id=test['requirement_id'], requirement_version=version,
                                      root_cause='object-ownership-not-enforced',
                                      status=status,
                                      evidence_type='dynamic', execution_record_ids=[ex['id']]))
    _trace_candidate(findings[-1], ex)


def _trace_candidate(finding, ex):
    """候選來源的宣告 (#194): a finding names the candidate groups whose confirmed declarations are among its tests."""
    if ex.get('candidate'):
        finding['candidate_groups'] = sorted({*finding.get('candidate_groups', []), ex['candidate']['group_id']})

def _authorization_matrix(prepared):
    """Identities and how their credentials travel, as confirmed in the BuildRecipe (TK-IDN-003)."""
    transport = prepared.env.token_transport
    return [{'identity': name, 'transport': transport if ident['login'] == 'ok' else 'none',
             'transport_source': 'BuildRecipe auth.token_transport', 'path': ident['path']}
            for name, ident in prepared.profile['identities'].items()]


def _fingerprint(test):
    # 〈定義：問題指紋〉 for authorization: requirement, root cause, normalized entry, resource type, relation.
    method = DENIAL_TEMPLATES[test['template_id']]['method']
    return _digest({'requirement_id': test['requirement_id'], 'root_cause': 'object-ownership-not-enforced',
                    'entry': f'{method} /rest/v1/documents', 'resource_type': 'documents',
                    'relation': test['actor_ref'], 'algorithm': FINGERPRINT_VERSION})


# Allow-lists (TK-IDN-006): test templates, the observation templates each may use,
# and the typed identifiers their parameters accept.
TEST_TEMPLATES = {**{name: {'document-row-state-v1'} for name in DENIAL_TEMPLATES},
                  **{name: {None} for name in ALLOWED_TEMPLATES}}  # allowed cases make no observation
IDENTIFIER = observer.MARKER
UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def _typed_params(template, kind):
    """Names of a template's parameters of one kind ('marker' or 'uuid')."""
    params = DENIAL_TEMPLATES.get(template, {}).get('params', {})
    return [name for name, k in params.items() if k == kind]

DENIAL_RESOURCE = 'documents'  # the table every denial-case template works on (RESOURCE_ROWS, CONTROL_ROWS, DOCUMENTS)


def test_operation(test):
    """(resource, HTTP method) of a test, from its template only (〈定義：測試授權紀錄〉): a test cannot name
    what it is authorized for. The template must be allow-listed."""
    template = test['template_id']
    if template in DENIAL_TEMPLATES:
        return DENIAL_RESOURCE, DENIAL_TEMPLATES[template]['method']
    return ALLOWED_TEMPLATES[template]['table'], ALLOWED_TEMPLATES[template]['method']


def _case_kind(test):
    """The case kind of a test's template, or None for a template on no allow-list (blocked by _plan_problem)."""
    template = test.get('template_id')
    if not isinstance(template, str):
        return None
    return item_rule.DENIAL if template in DENIAL_TEMPLATES else item_rule.ALLOWED if template in ALLOWED_TEMPLATES else None


def _plan(manifest):
    """Each planned test_id with its requirement_id and case kind, for the allowed tests of a 合法例外
    (TK-DYN-003)."""
    return {tid: {'requirement_id': t.get('requirement_id'), 'case_kind': _case_kind(t)}
            for t in _planned_tests(manifest) if _nonempty_str(tid := t.get('test_id'))}


# 〈定義：威脅清單與受控轉換〉: the fields a test declaration may hold (TK-DAT-010 拒絕未知欄位).
DECLARATION_FIELDS = ('test_id', 'requirement_id', 'template_id', 'actor_ref', 'owner_ref', 'observation_ref',
                      'resource_ref', 'control_ref', 'claimed_owner_id', 'tenant_id', 'api_key', 'limits',
                      'fault', 'fault_api_key', 'candidate_group')
OPERATION_OF_METHOD = {'GET': 'read', 'POST': 'create', 'PATCH': 'update', 'DELETE': 'delete'}
# The order _TestChecks.precheck checks the preconditions of TK-DAT-010 in: the template and its observation
# with the format, then the requirement, the scope, the clean-up and the identities; last, for a declaration that names the
# candidate group it was listed for, the confirmation of that candidate declaration (#194).
CHECK_ORDER = ('template_applies', 'observable', 'requirement_confirmed', 'target_in_scope', 'limits_and_cleanup',
               'identities_and_data', 'candidate_confirmed')

# The SQL command a test's HTTP method exercises, for the inventory items it covers (inventory.covers).
COMMAND_OF_METHOD = {'GET': 'select', 'POST': 'insert', 'PATCH': 'update', 'DELETE': 'delete'}
MODULE = 'supabase-rls'  # every test template of this version is judged by this framework module (〈定義：框架模組〉)

def _command(test):
    """The SQL command a test exercises, or None when its template is not one of ours."""
    tid = test.get('template_id')
    if not isinstance(tid, str):
        return None
    template = DENIAL_TEMPLATES.get(tid) or ALLOWED_TEMPLATES.get(tid)
    return COMMAND_OF_METHOD[template['method']] if template else None
