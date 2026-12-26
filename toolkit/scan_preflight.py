"""Preflight validation, confirmation/authorization/review loading, and plan checks (TK-SCP-002, TK-REQ-001..016)."""
import copy
import dataclasses
from dataclasses import dataclass
from datetime import datetime
import json
import math
import os
import re
from pathlib import Path

from toolkit import (authorization, confirmation, control, coverage, current_versions, declaration_decisions, e1,
                     environment, feedback, item_rule, policy, report, review, rust_bridge, secrets_scan, signature)
from toolkit.scan_common import (
    IDENTITY_KIND_GAPS,
    _Granted,
    _Listed,
    _Precheck,
    _Reviewed,
    _digest,
    _is_positive_int,
    _item_version,
    _nonempty_str,
    _planned_tests,
)
from toolkit.scan_templates import (
    ALLOWED_TEMPLATES,
    API_KEY_FORMATS,
    CHECK_ORDER,
    DECLARATION_FIELDS,
    DENIAL_TEMPLATES,
    IDENTIFIER,
    TEST_TEMPLATES,
    UUID,
    _case_kind,
    _check_api_keys,
    _plan,
    _typed_params,
    test_operation,
)

@dataclass(frozen=True)
class _TestChecks:
    """The checks of each test before the environment starts, and what they rest on, taken once from the run:
    the confirmation items and the plan, the operations the run and its 〈定義：測試授權紀錄〉 allow, and what
    the BuildRecipe provides: the test identities and whether it can restore what a write case changes. With
    no readable recipe, identities is None and nothing is judged by it: the BuildRecipe step blocks the run."""
    tests: list
    items: dict
    plan: dict
    identities: set | None
    restorable: bool
    allowed_operations: list
    granted: dict
    now: datetime
    rejected: frozenset = frozenset()  # confirmation items whose relaxation the second approver rejected
    commit: str | None = None  # the commit under test
    proposals: dict | None = None  # the candidate declarations file the ScanManifest references, or None
    decisions: dict | None = None  # the confirmation record of candidate declarations it references, or None

    @classmethod
    def of(cls, state, recipe, now, items):
        manifest = state.manifest
        return cls(tests=manifest['tests'], items=items, plan=_plan(manifest),
                   identities=_recipe_identities(recipe) if recipe else None,
                   restorable=not (recipe and recipe['snapshot_reset'].get('reset_scope') == 'none'),
                   allowed_operations=manifest['scope']['allowed_operations'], granted=state.granted.doc, now=now,
                   rejected=frozenset(r['subject'] for r in state.relaxations
                                      if r['kind'] == 'confirmation_item' and r['approval']['state'] == 'rejected'),
                   commit=_commit(manifest), proposals=state.proposed.doc, decisions=state.decided.doc)

    def precheck(self, test):
        """The _Precheck of a test."""
        reason = _plan_problem(test)
        if reason:  # a template outside the allow-list is no verified method; anything else is malformed
            unlisted = reason.startswith('template_id ')
            return _Precheck('blocked', reason, conversion='unsupported' if unlisted else 'format_error',
                             unmet='template_applies' if unlisted else None)
        insufficient = {'conversion': 'precondition_insufficient'}
        reason = _item_problem(test, self.items, self.plan)
        if reason:
            return _Precheck('blocked', reason, unmet='requirement_confirmed', **insufficient)
        item = report.listed_item(self.items, test)
        if item['item_id'] in self.rejected:  # 〈定義：第二人核准〉 退回: the relaxation is not applied
            return _Precheck('blocked', f'the relaxation of confirmation item {item["item_id"]} was rejected by the '
                                        f'second approver (TK-REQ-014): it is not applied, and the item is not '
                                        f'judged by the rule it replaced either', unmet='requirement_confirmed', **insufficient)
        approval, reason = self._authorize(test)
        if reason:
            return _Precheck('blocked', reason, unmet='target_in_scope', **insufficient)
        if not self.restorable and DENIAL_TEMPLATES.get(test['template_id'], {}).get('writes'):
            # An extra approval never lets a test that cannot be restored run (〈定義：測試授權紀錄〉).
            return _Precheck('blocked', 'the BuildRecipe declares no reset (snapshot_reset.reset_scope "none"): '
                                        'a write case cannot be restored safely and is not run (復原方式)', approval,
                             unmet='limits_and_cleanup', **insufficient)
        reason = self._identity_problem(test)
        if reason:
            return _Precheck('unsupported', reason, approval, unmet='identities_and_data', **insufficient)
        if 'candidate_group' in test:  # 候選來源的宣告 (#194): the seventh check, after the six every declaration has
            reason, candidate = self._candidate(test)
            if reason:
                return _Precheck('blocked', reason, approval, unmet='candidate_confirmed', candidate=candidate, **insufficient)
            return _Precheck(approval_id=approval, candidate=candidate)
        return _Precheck(approval_id=approval)

    def _candidate(self, test):
        """(reason, candidate) of a declaration that names the candidate group it was listed for
        (〈定義：威脅清單與受控轉換〉 候選來源的宣告, TK-THR-004). It becomes a test only when the candidate declarations file of an
        earlier run holds it for that group at the commit under test, and the last decision on it is an
        acceptance. candidate is what the records say of it: the group, and with no reason the run that listed
        it and who accepted it. Nothing the model said is read: the file and the record decide."""
        group = test['candidate_group']
        candidate = {'group_id': group, 'run_id': None, 'confirmer': None, 'decided_at': None, 'reason': None}
        missing = [name for name, doc in (('candidate_declarations', self.proposals), ('declaration_decisions', self.decisions))
                   if doc is None]
        if missing:
            return (f'the declaration names the candidate group {group}, and the ScanManifest references no '
                    f'{" and no ".join(missing)}: nothing shows that the declaration was listed and accepted'), candidate
        if self.proposals['commit'] != self.commit:
            return (f'the candidate declarations file is of commit {self.proposals["commit"]}; this run tests '
                    f'{self.commit}, and a confirmation holds for the commit it was made on'), candidate
        content = {k: v for k, v in test.items() if k != 'candidate_group'}
        digest = control.json_digest(content)
        listed = [g for g in self.proposals['groups'] if g['group_id'] == group]
        if not listed:
            return f'the candidate group {group} is not in the candidate declarations file', candidate
        if not any(g['result'] == 'listed' and entry['digest'] == digest for g in listed for entry in g['declarations']):
            return (f'the declaration is not one the rule listed for the candidate group {group}: its content was '
                    f'changed, or it was never listed'), candidate
        held = declaration_decisions.last(self.decisions, self.commit, group, digest)
        if held is None:
            return f'nobody decided on this declaration of the candidate group {group}: it is not confirmed', candidate
        if held['decision'] != 'accept':
            return (f'the last decision on this declaration of the candidate group {group} is a rejection, by '
                    f'{held["confirmer"]} at {held["decided_at"]}'), candidate
        return None, {'group_id': group, 'run_id': self.proposals.get('run_id'), 'confirmer': held['confirmer'],
                      'decided_at': held['decided_at'], 'reason': held['reason']}

    def _authorize(self, test):
        """(approval_id, reason) of 〈定義：測試授權紀錄〉: the test's method must be in the scope of the run,
        which no approval widens; then its resource × method must be in the authorization or covered by an
        extra approval (TK-ENV-001)."""
        resource, method = test_operation(test)
        if method not in self.allowed_operations:
            return None, (f'{method} is not in scope.allowed_operations (受測範圍): the test is outside the scope of '
                          f'this run, which no approval widens; the test is not run')
        return authorization.operation_problem(self.granted, resource, method, self.now)

    def _identity_problem(self, test):
        """測試身分: an identity the BuildRecipe does not provide is an unsupported matrix cell."""
        if self.identities is None:  # no readable recipe: the BuildRecipe step will block the run
            return None
        for ref in _test_identities(test):
            if ref not in self.identities:
                return f'identity {ref!r} is not in the BuildRecipe: unsupported cell of the authorization matrix'
        return None

    def identity_gaps(self):
        """Coverage gaps for identities the recipe cannot provide."""
        if self.identities is None:
            return []
        return _identity_gaps(self.tests, self.identities)


def _identity_gaps(tests, identities):
    """〈定義：必要輸入〉 測試身分: one unsupported cell for each identity the tests name and the BuildRecipe lacks.
    A test that is no object names nothing."""
    names = sorted({ref for t in tests if isinstance(t, dict) for ref in _test_identities(t) if ref not in identities})
    return [{'scope': f'identity:{n}', 'reason': 'no such identity in the BuildRecipe (測試身分)'} for n in names]


def _recipe_identities(recipe):
    """The names of the test identities a readable BuildRecipe provides."""
    return {i['name'] for i in recipe['auth']['identities']}


def _test_identities(test):
    """The valid identity names a test uses: actor_ref, plus owner_ref for a denial case (〈定義：必要輸入〉)."""
    template = test.get('template_id')
    refs = [test.get('actor_ref')] + ([test.get('owner_ref')]
                                      if isinstance(template, str) and template in DENIAL_TEMPLATES else [])
    return [r for r in refs if _nonempty_str(r)]

def _item_problem(test, items, plan):
    """需求不明: the confirmation item the test rests on must be in the list; the toolkit never infers a
    requirement from the implementation (TK-REQ-005). Whether the item lets the test run is
    confirmation.test_problem (〈定義：確認清單〉, TK-REQ-003, TK-REQ-016)."""
    item = report.listed_item(items, test)
    if item is None:
        return f'requirement {test.get("requirement_id")!r} is not in the confirmation list; requirement unknown, not inferred from the code'
    return confirmation.test_problem(item, test['test_id'], _case_kind(test), items, plan)


S1_FIELDS = ('id', 'statement', 'resources', 'rule')


def _duplicates(pairs):
    """(where, value) for each pair whose value was already seen earlier in pairs."""
    seen, dup = set(), []
    for where, value in pairs:
        if value in seen:
            dup.append((where, value))
        seen.add(value)
    return dup


def _s1_problems(manifest):
    """S1 entries are the owner's spec as input (〈定義：確認清單〉): id, statement, resources and an
    allow/deny rule, optionally the high-impact categories it involves, and no confirmation, which
    belongs in the confirmation list. An id has no "@", so it never equals an S2 item id."""
    if 'requirements' not in manifest:
        return []
    entries = manifest['requirements']
    if not isinstance(entries, list):
        return ['requirements (S1 entries) must be a list']
    problems, ids = [], []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            problems.append(f'requirements/{i} must be an object')
            continue
        problems += [f'requirements/{i}.{name} (S1 entry) is missing' for name in S1_FIELDS if not entry.get(name)]
        eid = entry.get('id')
        if eid and not _nonempty_str(eid):
            problems.append(f'requirements/{i}.id must be a non-empty string')
        elif _nonempty_str(eid):
            if '@' in eid:
                problems.append(f"requirements/{i}.id {eid!r} must not contain '@': it is kept for S2 item "
                                f"ids (clause@resource), which an S1 entry id could otherwise take")
            ids.append((i, eid))
        if entry.get('statement') and not _nonempty_str(entry['statement']):
            problems.append(f'requirements/{i}.statement must be a non-empty string')
        res = entry.get('resources')
        if res:
            if not isinstance(res, list) or not all(_nonempty_str(r) for r in res):
                problems.append(f'requirements/{i}.resources must be a non-empty list of resource names')
            else:
                problems += [f'requirements/{i}.resources lists {r!r} twice' for _, r in _duplicates((i, r) for r in res)]
        if entry.get('rule') and entry['rule'] not in policy.RULES:
            problems.append(f'requirements/{i}.rule must be one of {policy.RULES}')
        if 'impact' in entry:  # optional (TK-REQ-012); given, it is a list of high-impact categories
            problems += policy.impact_problems(entry['impact'], f'requirements/{i}', required=False)
        if 'confirmation' in entry:
            problems.append(f'requirements/{i}.confirmation: S1 entries carry no confirmation; it is given '
                            f'in the confirmation list')
    problems += [f'requirements/{i}.id {eid!r} is listed twice' for i, eid in _duplicates(ids)]
    return problems


@dataclass(frozen=True)
class _PreparedList:
    """A confirmation list read or prepared in memory during preflight, before deciding whether to write it."""
    on_disk: _Listed
    items: dict
    updated: bool
    write: object  # () -> (_Listed, problem)


def _listed_from(path, digest, doc, updated, signed):
    """The list as this run goes by it (doc) at path and digest, and the signature it was read with: the owner's
    key, or why its decisions do not count (〈定義：確認清單〉 簽章, #215)."""
    ref = {'path': str(path), 'digest': digest, 'list_version': doc['list_version'], 'updated': updated,
           's2_template': doc['s2_template'], **confirmation.summary(doc), 'signature': signed}
    return _Listed({i['item_id']: i for i in doc['items']}, ref)


def _list_signature(path, digest, owner, current):
    """The owner's signature of the list at path, or {'problem'}: then none of its decisions count (〈定義：確認清單〉
    簽章, #215). current: the digests of the lists the owner's pointer lists as in force; a list it does not list
    was replaced, and its decisions do not count either (〈定義：確認清單〉 目前版本, #220)."""
    pending = '; its decisions do not count in this run, every item is taken as pending'
    try:
        signed = signature.verify(path, digest, signature.CONFIRMATION_LIST, owner)
    except signature.SignatureUnusable as e:
        return {'problem': f'{e}{pending}'}
    if digest not in current:
        return {'problem': f'{path} ({digest}) is not one of the current versions the owner signed{pending}'}
    return signed


# 〈定義：確認清單〉 簽章: a list the run generates is signed by nobody yet, and holds no decision to count
NEW_LIST = {'problem': 'the run generated the list: nothing in it is decided yet, and the owner signs it once '
                       'they have reviewed it'}


def _load_confirmation_list(manifest, now, owner, current):
    """Read the referenced list, or prepare a new one when there is none yet (no digest and no
    file; a list referenced with its digest is read even when its file is gone, TK-REQ-004);
    bring it up to date in memory with the S2 template, the scope and `now` (〈定義：確認清單〉 到期).
    Its decisions count only when owner, roles.app_owner of the authorization, signed it (〈定義：確認清單〉 簽章,
    #215); otherwise the run goes by it with every item pending, and the file, when written, keeps what the
    owner wrote; so too when current, the digests of the owner's pointer to the lists in force (#220), does not
    list it. Returns (_PreparedList, None), or (None, problem): writing happens only once preflight passes
    or a test is blocked by an added or changed item of the confirmation list."""
    ref = manifest.get('confirmation_list')
    path = ref.get('path') if isinstance(ref, dict) else None
    if not _nonempty_str(path):
        return None, ('confirmation_list.path (獨立安全需求) is missing: there is no control-zone location '
                      'to read the confirmation list from or hand it over to')
    source, resources, s1 = manifest['target']['project'], manifest['scope']['resources'], manifest.get('requirements') or []
    try:
        template = policy.load_template()
    except (OSError, ValueError, policy.PolicyTemplateInvalid) as e:
        return None, f'the S2 template cannot be used: {e}'
    try:
        control.outside_source(path, source, 'confirmation list')
        if ref.get('digest'):  # the list existed: read it, even when its file is gone (TK-REQ-004)
            existing = confirmation.read(path, ref['digest'], source)
            signed = _list_signature(path, ref['digest'], owner, current)
            doc = confirmation.update(existing, template, resources, s1, now=now)
            updated = doc != existing
            counted = (lambda d: d) if 'key_fingerprint' in signed else confirmation.without_decisions
            on_disk = _listed_from(path, ref['digest'], counted(existing), False, signed)
        elif control.present(path):  # RecordUnusable when it may be there but cannot be reached
            return None, f'confirmation_list.digest is missing: the list at {path} is read only with its digest'
        else:
            doc, updated, on_disk = confirmation.generate(template, resources, s1), True, _Listed()
            signed, counted = NEW_LIST, (lambda d: d)
    except (confirmation.ConfirmationListUnusable, OSError) as e:
        return None, f'confirmation list unusable: {e}'
    items = {i['item_id']: i for i in counted(doc)['items']}

    def write():
        if not updated:
            return on_disk, None
        try:
            digest = confirmation.write(path, doc, source)
        except (confirmation.ConfirmationListUnusable, OSError) as e:
            return None, f'confirmation list unusable: {e}'
        return _listed_from(path, digest, counted(doc), True, signed), None

    return _PreparedList(on_disk=on_disk, items=items, updated=updated, write=write), None


def _plan_problem(test):
    """Why a test from the manifest cannot run, or None (〈定義：必要輸入〉, TK-IDN-006, TK-IDN-009)."""
    # Fields that name the test in its ExecutionRecord: an unusable one blocks the test before anything
    # starts (TK-IDN-009), instead of reaching the environment. template_id and resource_ref are
    # checked below against their allow-lists.
    for name in ('test_id', 'requirement_id', 'actor_ref'):
        if not _nonempty_str(test.get(name)):
            return f'{name} must be a non-empty string'
    template = test.get('template_id')
    if not isinstance(template, str) or template not in TEST_TEMPLATES:
        return f'template_id {template!r} is not an allow-listed test template'
    if template in DENIAL_TEMPLATES and not _nonempty_str(test.get('owner_ref')):
        return 'owner_ref must be a non-empty string'
    obs = test.get('observation_ref')
    if (obs is not None and not isinstance(obs, str)) or obs not in TEST_TEMPLATES[template]:
        return f'observation_ref {obs!r} is not an allow-listed observation template for {template}'
    for name in ['resource_ref'] + _typed_params(template, 'marker'):
        if not isinstance(test.get(name), str) or not IDENTIFIER.match(test[name]):
            return f'{name} must be a resource marker identifier (A-Z, 0-9, -)'
    if test.get('fault') is not None and test['fault'] not in environment.FAULTS:
        return f'fault must be one of {list(environment.FAULTS)}'
    if 'limits' in test and not isinstance(test['limits'], dict):
        return 'limits must be an object'
    timeout = (test.get('limits') or {}).get('timeout_seconds', 15)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        return 'limits.timeout_seconds must be a positive number'
    if test.get('api_key', 'anon-jwt') not in API_KEY_FORMATS:
        return f'api_key must be one of {list(API_KEY_FORMATS)}'
    if test.get('fault_api_key') is not None and test['fault_api_key'] not in API_KEY_FORMATS:
        return f'fault_api_key must be one of {list(API_KEY_FORMATS)}'
    for name in _typed_params(template, 'uuid'):
        if not isinstance(test.get(name), str) or not UUID.match(test[name]):
            return f'{name} must be a UUID'
    if 'candidate_group' in test and not _nonempty_str(test['candidate_group']):
        return 'candidate_group must be the identifier of a candidate group'
    unknown = sorted(set(test) - set(DECLARATION_FIELDS))
    if unknown:  # TK-DAT-010: an unknown field is refused, never ignored
        return f'unknown fields {unknown}: a test declaration holds only {sorted(DECLARATION_FIELDS)}'
    return None

# 〈定義：必要輸入〉 checked from the ScanManifest. Every limit must be stated: a missing or
# unbounded limit is never replaced by an unlimited default (TK-SCP-002).
SCOPE_PARTS = ('endpoints', 'resources', 'allowed_operations', 'data_scope')
LIMIT_RULES = {
    'max_cost_usd': (lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0,
                     'a number >= 0 (0 allows no spending)'),
    'max_duration_seconds': (_is_positive_int, 'a positive integer'),
    'max_requests': (_is_positive_int, 'a positive integer'),
    'max_concurrency': (_is_positive_int, 'a positive integer'),
    'model_providers': (lambda v: isinstance(v, list), 'a list ([] allows no provider)'),
    'network_allowlist': (lambda v: isinstance(v, list) and len(v) > 0 and all(_nonempty_str(x) and '*' not in x for x in v),
                          'a non-empty list of hosts without wildcards'),
}

def _commit(manifest):
    """The source commit under test (受測範圍 of 〈定義：必要輸入〉, TK-SCP-002), or None when the ScanManifest
    names no usable one; None then blocks at preflight, the one place TK-DAT-001 allows a null commit."""
    commit = manifest.get('commit')
    return commit if _nonempty_str(commit) else None


EXCLUSION_KEYS = ('ref', *coverage.EXCLUSION_FIELDS)


def _exclusion_problems(scope):
    """〈定義：覆蓋面向〉 排除項 as the ScanManifest gives them (受測範圍 scope.exclusions, optional): a list of
    objects of ref, reason, confirmed_by and version, each a string when given. A wrong shape blocks the run;
    a missing or blank reason, confirmer or version does not, and the item then stays in the denominator
    (TK-EVD-009)."""
    if 'exclusions' not in scope:
        return []
    exclusions = scope['exclusions']
    if not isinstance(exclusions, list):
        return ['scope.exclusions (受測範圍) must be a list']
    problems = []
    for i, e in enumerate(exclusions):
        where = f'scope.exclusions/{i}'
        if not isinstance(e, dict):
            problems.append(f'{where} must be an object')
        elif not _nonempty_str(e.get('ref')):
            problems.append(f'{where}.ref must be a non-empty string naming an inventory item')
        elif unknown := sorted(set(e) - set(EXCLUSION_KEYS), key=str):
            problems.append(f'{where} has fields other than {", ".join(EXCLUSION_KEYS)}: {unknown}')
        elif wrong := [f for f in coverage.EXCLUSION_FIELDS if e.get(f) is not None and not isinstance(e[f], str)]:
            problems.append(f'{where}: {", ".join(wrong)} must be text')
    return problems


def _exclusions(manifest):
    """The exclusions of a ScanManifest whose shape is right, else none: a run blocked for their shape excludes
    nothing."""
    scope = manifest.get('scope')
    if not isinstance(scope, dict) or 'exclusions' not in scope or _exclusion_problems(scope):
        return []
    return scope['exclusions']


def _input_problems(manifest):
    """Missing or invalid required inputs (〈定義：必要輸入〉, TK-SCP-002) of the ScanManifest; each one blocks the run."""
    problems = []
    if not _nonempty_str(manifest.get('id')):
        problems.append('id (ScanManifest identifier) must be a non-empty string')
    if _commit(manifest) is None:
        problems.append('commit (受測範圍: the source commit under test) is missing: dynamic testing is not started')
    target = manifest.get('target')
    if not isinstance(target, dict):
        problems.append('target (受測範圍) must be an object {project, source_digest}')
    else:
        for part in ('project', 'source_digest'):
            if not _nonempty_str(target.get(part)):
                problems.append(f'target.{part} (受測範圍) must be a non-empty string')
    scope = manifest.get('scope')
    if not isinstance(scope, dict):
        problems.append('scope (受測範圍) is missing: dynamic testing is not started')
    else:
        problems += [f'scope.{p} (受測範圍) is missing' for p in SCOPE_PARTS if not scope.get(p)]
        resources = scope.get('resources')
        if resources and not isinstance(resources, list):
            problems.append('scope.resources (受測範圍) must be a list')
        elif resources:
            problems += _resource_problems(resources)
        problems += _exclusion_problems(scope)
        ops = scope.get('allowed_operations')
        if ops and (not isinstance(ops, list) or any(o not in authorization.METHODS for o in ops)):
            problems.append(f'scope.allowed_operations (受測範圍) must list HTTP methods of {list(authorization.METHODS)}')
    problems += _authorization_ref_problems(manifest)
    limits = manifest.get('limits')
    if not isinstance(limits, dict):
        problems.append('limits (執行限制) are missing: no unlimited default is used')
    else:
        for name, (ok, expected) in LIMIT_RULES.items():
            if name not in limits:
                problems.append(f'limits.{name} (執行限制) is missing: no unlimited default is used')
            elif not ok(limits[name]):
                problems.append(f'limits.{name} must be {expected}, got {limits[name]!r}')
        problems += feedback.validate_policy(limits)
    problems += feedback.manifest_problems(manifest)
    tests = manifest.get('tests')
    if not isinstance(tests, list):
        problems.append('tests must be a list of test objects')
    else:
        test_ids = []
        for i, t in enumerate(tests):
            if not isinstance(t, dict):
                problems.append(f'tests/{i} must be an object')
            elif _nonempty_str(tid := t.get('test_id')):
                test_ids.append((i, tid))
        problems += [f'tests: duplicate test_id {tid!r}' for _, tid in _duplicates(test_ids)]
    return problems


def _is_ref(ref):
    """A reference to a control-zone record: its path and digest, and nothing else."""
    return (isinstance(ref, dict) and set(ref) == {'path', 'digest'}
            and all(isinstance(v, str) and v for v in ref.values()))


def _authorization_ref_problems(manifest):
    """〈定義：必要輸入〉 測試授權: the ScanManifest references a control-zone record by path and digest and
    never carries the record itself, which whoever writes the ScanManifest could then grant (TK-ENV-002)."""
    if 'authorization' not in manifest:
        return ['authorization (測試授權) is missing: the run is not started']
    ref = manifest['authorization']
    if not _is_ref(ref):
        return ['authorization (測試授權) must reference a control-zone record by path and digest, '
                'never carry the record or an approval itself']
    return []


RELAXED_FIELDS = ('modified_rule', 'reason', 'basis', 'allowed_tests', 'expiry')


def _relaxations(items, recipe, record, now):
    """〈定義：第二人核准〉 (TK-REQ-014): every relaxation of this run with its second approval: the S2 items in
    scope the owner set aside or made a 合法例外 of, and the domain exceptions of the test data. An approval
    is of the content: anything the owner changes afterwards is another relaxation."""
    found = []
    for item in items.values():
        if not item['out_of_scope'] and confirmation.relaxes(item):
            content = {'item_id': item['item_id'], 'version': item['version'], 'status': item['status'],
                       **{f: item['review'].get(f) for f in RELAXED_FIELDS}}
            found.append(review.relaxation('confirmation_item', item['item_id'], item['version'], content))
    for e in ((recipe or {}).get('test_data') or {}).get('domain_exceptions', []):
        found.append(review.relaxation('domain_exception', e['account'], None,
                                       {'account': e['account'], 'reason': e['reason']}))
    at = control.utc_text(now)
    return [{**r, 'approval': review.approval(record, r, at)} for r in found]


def _load_review_record(manifest):
    """(_Reviewed, None) for the review record the ScanManifest references, an empty one when it references
    none, or (None, problem) (〈定義：覆核紀錄〉)."""
    if 'review_record' not in manifest:
        return _Reviewed(), None
    ref = manifest['review_record']
    if not _is_ref(ref):
        return None, 'review record: review_record must reference a control-zone record by path and digest'
    try:
        doc = control.read(ref['path'], ref['digest'], manifest['target']['project'], 'review record')
    except control.RecordUnusable as e:
        return None, f'review record unusable: {e}'
    problems = review.validate(doc)
    if problems:
        return None, 'review record unusable: not a valid review record: ' + '; '.join(problems)
    return _Reviewed(doc, dict(ref)), None


def _load_candidate_records(manifest):
    """((proposed, decided), None) for the candidate declarations file and the confirmation record of candidate
    declarations the ScanManifest references, each empty when it references none, or (None, problem)
    (〈定義：候選測試宣告的確認紀錄〉). Both are read like any record of the control zone: by path and digest,
    never from inside the source under test."""
    found = []
    for key, what, problem_of in (
            ('candidate_declarations', 'candidate declarations file', declaration_decisions.proposals_problem),
            ('declaration_decisions', declaration_decisions.WHAT, lambda doc: '; '.join(declaration_decisions.validate(doc)))):
        if key not in manifest:
            found.append(_Reviewed())
            continue
        ref = manifest[key]
        if not _is_ref(ref):
            return None, f'{what}: {key} must reference a control-zone record by path and digest'
        try:
            doc = control.read(ref['path'], ref['digest'], manifest['target']['project'], what)
        except control.RecordUnusable as e:
            return None, f'{what} unusable: {e}'
        problem = problem_of(doc)
        if problem:
            return None, f'{what} unusable: {problem}'
        found.append(_Reviewed(doc, dict(ref)))
    return tuple(found), None


def _load_secret_salt(manifest, required):
    """(salt_bytes, None) when present and valid, (None, None) when optional and absent, or (None, problem)
    (〈定義：機密掃描與遮罩〉 佔位符, TK-SEC-003, TK-SEC-005)."""
    if 'secret_salt' not in manifest:
        if required:
            return None, 'secret salt: model review requires a control-zone secret_salt (〈定義：機密掃描與遮罩〉)'
        return None, None
    ref = manifest['secret_salt']
    if not _is_ref(ref):
        return None, 'secret salt: secret_salt must reference a control-zone record by path and digest'
    try:
        return secrets_scan.read_salt(ref['path'], ref['digest'], manifest['target']['project']), None
    except control.RecordUnusable as e:
        return None, f'secret salt unusable: {e}'


def _load_authorization(manifest, now):
    """(_Granted, None) for the referenced record covering a run starting at now, or (None, problem)."""
    ref = manifest['authorization']
    try:
        doc = authorization.read(ref['path'], ref['digest'], manifest['target']['project'])
    except authorization.AuthorizationUnusable as e:
        return None, f'test authorization unusable: {e}'
    problem = authorization.period_problem(doc, now)
    if problem:
        return None, f'test authorization does not cover this run: {problem}'
    owner = doc['roles']['app_owner']
    try:  # 〈定義：測試授權紀錄〉 簽章 (#215): the application owner's key, from the repository's trusted signers
        signed = signature.verify(ref['path'], ref['digest'], signature.AUTHORIZATION, owner)
    except signature.SignatureUnusable as e:
        return None, f'test authorization unusable: {e}'
    try:  # 〈定義：測試授權紀錄〉 目前版本 (#220): a version the owner has replaced is not authorized any more
        current = current_versions.read(manifest.get('current_versions'), manifest['target']['project'], owner, now)
    except current_versions.CurrentVersionsUnusable as e:
        return None, f'test authorization unusable: {e}'
    if ref['digest'] not in current['authorizations']:
        return None, (f'test authorization unusable: {ref["path"]} ({ref["digest"]}) has been superseded: it is not '
                      f'one of the current versions the owner signed in {current["path"]}')
    return _Granted(doc, dict(ref), signature=signed, current=current), None


def _resource_problems(resources):
    """受測資源 of 〈定義：必要輸入〉: each one is {name, impact}, impact listing the 〈定義：高影響類別〉 it
    involves, [] for none. Refused: a missing impact (never taken as none), a code not in the table, a
    code listed twice, a resource listed twice."""
    problems, names = [], []
    for i, r in enumerate(resources):
        if not isinstance(r, dict):
            problems.append(f'scope.resources/{i} must be an object {{name, impact}}, got {r!r}')
            continue
        name = r.get('name')
        if not (isinstance(name, str) and name):
            problems.append(f'scope.resources/{i}.name (受測資源) is missing')
            continue
        where = f'scope.resources/{i} ({name!r})'
        names.append((where, name))
        problems += policy.impact_problems(r.get('impact'), where)
    problems += [f'{where} is listed twice' for where, _ in _duplicates(names)]
    return problems


TEMPLATE_OVERRIDES = ('policy_template', 'policy_template_path')
FAULT_FIELDS = ('fault', 'fault_api_key')


def _template_override_problems(manifest):
    """TK-REQ-008: the S2 template comes from the toolkit only (toolkit.policy.load_template), which
    never reads the ScanManifest. These field names, the ones a ScanManifest would use to bring a
    template, are refused so the run does not look as if it used them; other unknown fields are
    not checked here."""
    return [f'{name}: the S2 template is provided by the toolkit only; a ScanManifest cannot supply '
            f'or replace it' for name in TEMPLATE_OVERRIDES if name in manifest]


def _item_versions(item, items):
    """Version of `item` and of the S1 entry its review.basis names (if any), or None when absent."""
    if item is None:
        return None
    basis = (item.get('review') or {}).get('basis')
    s1 = items.get(basis) if isinstance(basis, str) else None
    return item['version'], (s1['version'] if s1 and s1['source'] == 'S1' else None)


def _needs_handover(prepared, tests, plan):
    """Whether a generated or updated confirmation list itself introduced a new item block or item version on a
    valid planned test (〈定義：確認清單〉 寫入控制區)."""
    if not prepared.updated:
        return False
    old = prepared.on_disk.items
    for t in tests:
        if _plan_problem(t) is not None or (item := report.listed_item(prepared.items, t)) is None:
            continue
        problem = _item_problem(t, prepared.items, plan)
        if problem is not None and (problem, _item_versions(item, prepared.items)) != (
                _item_problem(t, old, plan), _item_versions(report.listed_item(old, t), old)):
            return True
    return False


def _preflight(state, now):
    """Everything a run checks before it starts the environment, in this order (the first problem found is the
    reason, TK-RUN-001): the required inputs (TK-SCP-002), the S2 template and S1 entries (TK-REQ-008), the
    source digest, then the records of the control zone (authorization, confirmation list, review record), the
    secret salt and, for a run with a model, the maz-secrets executable, what the BuildRecipe provides, and each
    test. Returns why the run is blocked, or None; the records it read and the
    checks of each test are then in state."""
    manifest = state.manifest
    missing = _input_problems(manifest)
    if missing:
        return 'required inputs missing; nothing was started: ' + '; '.join(missing)
    overrides = _template_override_problems(manifest) + _s1_problems(manifest)
    if overrides:
        return 'nothing was started: ' + '; '.join(overrides)
    faulted = [str(t.get('test_id')) for t in _planned_tests(manifest)
               if isinstance(t, dict) and any(name in t for name in FAULT_FIELDS)]
    if faulted and not state.self_validation:  # 〈定義：故障注入〉: a scan of an application injects nothing
        return ('nothing was started: tests ' + ', '.join(faulted) + ' carry a fault to inject; faults are injected in '
                'self-validation runs of the toolkit only, not in a scan')
    project = manifest['target']['project']
    pinned, actual = manifest['target']['source_digest'], e1.source_digest(project)
    if pinned != actual:
        return (f'source_digest of the ScanManifest ({pinned}) does not match '
                f'the project ({actual}); nothing was started')
    granted, problem = _load_authorization(manifest, now)
    if problem:
        return f'nothing was started: {problem}'
    # A record is stored only once it is read: one that could not be read stays empty in the blocked report.
    state.granted = dataclasses.replace(granted, checked_at=control.utc_text(now))
    prepared_list, problem = _load_confirmation_list(manifest, now, granted.doc['roles']['app_owner'],
                                                     granted.current['confirmation_lists'])
    if problem:
        return f'nothing was started: {problem}'
    state.listed = prepared_list.on_disk
    reviewed, problem = _load_review_record(manifest)
    if problem:
        return f'nothing was started: {problem}'
    state.reviewed = reviewed
    records, problem = _load_candidate_records(manifest)
    if problem:
        return f'nothing was started: {problem}'
    state.proposed, state.decided = records
    salt, problem = _load_secret_salt(manifest, required=state.model is not None and state.scanner is None)
    if problem:
        return f'nothing was started: {problem}'
    state.salt = salt
    if state.model is not None and state.scanner is None:
        # 〈定義：機密掃描與遮罩〉 送出前: a run masks with maz-secrets, on every machine. Without its executable the
        # run is blocked, never masked by the built-in scanner instead: which scanner masks does not depend on
        # what happens to be built on the machine (#109).
        try:
            scanner = rust_bridge.RustScanner(salt)
            scanner.check()  # an executable with other rules blocks the run here, before anything is sent (#165)
            state.scanner = scanner
        except (OSError, secrets_scan.ScanFailed) as e:
            return f'nothing was started: secret scanner: {e}'
    recipe, _ = e1.load_recipe(project)  # without one, e1.prepare blocks the run at the BuildRecipe step
    if recipe is not None:
        # 測試身分: known as soon as the recipe is read, so every path that blocks the run from here on lists them.
        state.gaps = state.gaps + _identity_gaps(manifest['tests'], _recipe_identities(recipe))
    if recipe is not None and not _nonempty_str(recipe.get('sample')):
        return 'nothing was started: BuildRecipe sample is missing or not a non-empty string'
    state.relaxations = _relaxations(prepared_list.items, recipe, state.reviewed.doc, now)
    refused = [r['subject'] for r in state.relaxations
               if r['kind'] == 'domain_exception' and r['approval']['state'] == 'rejected']
    if refused:  # 〈定義：第二人核准〉 退回: the account is no longer let out of the reserved domains
        return (f'nothing was started: the domain exception of {refused} was rejected by the second approver '
                f'(TK-REQ-014); it no longer exempts the account from the reserved-domain check (TK-SBX-012)')
    problem = recipe and authorization.target_problem(state.granted.doc, recipe['sample'], e1.MODE)
    if problem:
        return f'nothing was started: test authorization does not cover this run: {problem}'
    checks = _TestChecks.of(state, recipe, now, items=prepared_list.items)
    prechecks = [checks.precheck(t) for t in manifest['tests']]
    runnable = any(p.runnable for p in prechecks)
    if runnable or _needs_handover(prepared_list, manifest['tests'], checks.plan):
        listed, problem = prepared_list.write()
        if problem:
            return f'nothing was started: {problem}'
        state.listed = listed
    elif state.listed.ref is not None and prepared_list.updated:
        state.relaxations = _relaxations(state.listed.items, recipe, state.reviewed.doc, now)
        prechecks = [_TestChecks.of(state, recipe, now, items=state.listed.items).precheck(t)
                     for t in manifest['tests']]
    state.prechecks = prechecks
    state.candidates = {t['test_id']: p.candidate for t, p in zip(manifest['tests'], prechecks)
                        if p.candidate and isinstance(t, dict) and isinstance(t.get('test_id'), str)}
    if not runnable:
        return 'no test in the ScanManifest can run; nothing was started'
    return None

def _handover_note(listed):
    """Where a generated or updated confirmation list waits for the owner's review (交付確認)."""
    ref = listed.ref
    if not (ref and ref['updated']):
        return ''
    return (f'; the confirmation list was handed over for review at {ref["path"]} ({ref["digest"]}): review its '
            f'pending items and reference it in the ScanManifest by this path and digest')


def _requirements(manifest, listed):
    """The confirmation items the planned tests rest on, as the report shows them."""
    used = {i['item_id']: i for t in _planned_tests(manifest) if (i := listed.item(t))}  # each item once, in plan order
    return [item_rule.requirement(i) for i in used.values()]

def _reported_scope(manifest):
    """TK-EVD-005 範圍: the scope the ScanManifest states, as far as it is in shape; None when it is not, which
    the report then says."""
    scope = manifest.get('scope')
    if not isinstance(scope, dict):
        return None
    names = [r.get('name') for r in scope.get('resources') or [] if isinstance(r, dict) and _nonempty_str(r.get('name'))] \
        if isinstance(scope.get('resources'), list) else []
    listed = {key: [v for v in scope.get(key) or [] if _nonempty_str(v)] if isinstance(scope.get(key), list) else []
              for key in ('endpoints', 'allowed_operations')}
    return {**listed, 'resources': names,
            'data_scope': scope['data_scope'] if _nonempty_str(scope.get('data_scope')) else '(not stated)'}
