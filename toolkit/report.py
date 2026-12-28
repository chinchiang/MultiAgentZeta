"""Report contract of a scan run: validate(report) and render_markdown(report).

The JSON report is the native format (TK-EVD-003); its structure is the versioned
JSON Schema in schemas/report-v1.json. validate() also checks the conditions that
span records, which JSON Schema cannot express.
"""
import hashlib
import json
import math
import re
from pathlib import Path

import jsonschema

from toolkit import authorization, control, current_versions, feedback_state, item_rule, policy, secrets_scan, threats

SCHEMA = json.loads((Path(__file__).parent / 'schemas' / 'report-v1.json').read_text(encoding='utf-8'))
_VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


# TK-DAT-003: report-v1 types and enums, complemented by _cross_record_problems.
def _schema_problems(doc):
    return [f'{"/".join(map(str, e.absolute_path)) or "(report)"}: {e.message}' for e in _VALIDATOR.iter_errors(doc)]


def _list(doc, key):
    value = doc.get(key) if isinstance(doc, dict) else None
    return value if isinstance(value, list) else []


def _records(doc):
    """(label, record) of every record inside the report."""
    for key in ('execution_records', 'findings'):
        for i, r in enumerate(_list(doc, key)):
            yield f'{key}/{i}', r
    if isinstance(doc, dict) and isinstance(doc.get('coverage'), dict):
        yield 'coverage', doc['coverage']


STAGES = ('preflight', 'static_analysis', 'model_review', 'threat_planning', 'dynamic_execution', 'judgement_report')


def _record_identity_problems(doc):
    """〈定義：測試結果〉 (#174): an id names one execution record and one piece of evidence, and a judged record's
    result is what its checks come to: a case passes with every check met and fails with one unmet
    (scan_templates). This notices a result that was only relabelled; it does not notice one changed together
    with its checks and the digests of its evidence."""
    problems, records, evidence = [], {}, {}
    for i, r in enumerate(_list(doc, 'execution_records')):
        if not isinstance(r, dict):
            continue
        rid = r.get('id')
        if isinstance(rid, str):
            if rid in records:
                problems.append(f'execution_records/{i}: id {rid!r} is also the id of execution_records/{records[rid]}')
            records.setdefault(rid, i)
        for ev in _list(r, 'evidence'):
            eid = ev.get('id') if isinstance(ev, dict) else None
            if isinstance(eid, str):
                if eid in evidence:
                    problems.append(f'execution_records/{i}: evidence id {eid!r} is also used in '
                                    f'execution_records/{evidence[eid]}')
                evidence.setdefault(eid, i)
        checks, result = r.get('checks'), r.get('result')
        if result in ('passed', 'failed') and isinstance(checks, dict) and checks:
            met = all(v is True for v in checks.values())
            if met != (result == 'passed'):
                problems.append(f'execution_records/{i}: result {result!r} is not what its checks come to '
                                f'({"every check is met" if met else "a check is unmet"})')
    return problems


def _cross_record_problems(doc):
    problems = []
    listed = {s.get('stage') for s in _list(doc, 'stages') if isinstance(s, dict)}
    if isinstance(doc, dict) and 'stages' in doc:
        problems += [f'stages: stage {s!r} of 〈定義：工作階段〉 is not listed' for s in STAGES if s not in listed]
    if isinstance(doc, dict):
        for label, r in _records(doc):
            for field in ('run_id', 'commit'):
                if isinstance(r, dict) and field in r and field in doc and r[field] != doc[field]:
                    problems.append(f'{label}: {field} {r[field]!r} differs from the report ({doc[field]!r}); '
                                    'every record belongs to this run and its tested commit')
    results = {r.get('id'): r.get('result') for r in _list(doc, 'execution_records') if isinstance(r, dict)}
    problems += _record_identity_problems(doc)
    seen = {}
    for i, f in enumerate(_list(doc, 'findings')):
        if not isinstance(f, dict):
            continue
        ids = f.get('execution_record_ids') if isinstance(f.get('execution_record_ids'), list) else []
        problems += [f'findings/{i}: execution_record_ids names {x!r}, which is no execution record of this report'
                     for x in ids if not isinstance(x, str) or x not in results]
        # 〈定義：覆核紀錄〉 項目: one finding per fingerprint, fingerprint version and requirement version.
        key = json.dumps([f.get('fingerprint'), f.get('fingerprint_version'), f.get('requirement_version')], default=str)
        if key in seen:
            problems.append(f'findings/{i}: same fingerprint, fingerprint version and requirement version as '
                            f'findings/{seen[key]}; they are one finding with both execution records (〈定義：覆核紀錄〉)')
        seen.setdefault(key, i)
        if f.get('status') != 'confirmed':
            continue
        if not any(results.get(x) == 'failed' for x in ids if isinstance(x, str)):
            problems.append(f'findings/{i}: a confirmed finding needs a failed execution record; '
                            f'execution_record_ids {ids} do not include one')
    return (problems + _limit_problems(doc) + _requirement_problems(doc) + _approval_problems(doc)
            + _review_problems(doc) + _environment_problems(doc) + _coverage_problems(doc) + _abort_problems(doc)
            + _resume_problems(doc) + _relaxation_problems(doc) + _threat_problems(doc) + _candidate_source_problems(doc)
            + _model_review_problems(doc) + _exposure_problems(doc)
            + _observation_problems(doc)
            + _package_problems(doc))


# TK-DAT-009: what every evidence reference carries besides the evidence itself.
EVIDENCE_TYPES = {'actor': 'request_response', 'observer': 'observation'}  # by the channel it was obtained through
EVIDENCE_SOURCES = {'actor': "the application's API, as the identity named", 'observer': 'the database, as the read-only observer role'}
EVIDENCE_ACCESS = 'restricted'  # evidence may hold test data and paths: it is not for general distribution
REFERENCE_FIELDS = ('digest', 'type', 'captured_at', 'source', 'access_level')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


def evidence_digest(evidence):
    """The content digest of one piece of evidence (TK-DAT-009): over everything but its id and the digest
    itself. It helps to notice that bytes changed; it proves nothing about where the evidence came from."""
    content = {k: v for k, v in evidence.items() if k not in ('id', 'digest')}
    return control.json_digest(content)


def evidence_reference(evidence, captured_at):
    """The evidence with the fields of its reference (TK-DAT-009): type, capture time, source, access level and,
    last, the digest of all of it."""
    channel = evidence['channel']
    ref = {**evidence, 'type': EVIDENCE_TYPES[channel], 'captured_at': captured_at, 'source': EVIDENCE_SOURCES[channel],
           'access_level': EVIDENCE_ACCESS}
    return {**ref, 'digest': evidence_digest(ref)}


def bound_to(record_id, evidence_id, evidence):
    """The evidence as the execution record `record_id` holds it (TK-DAT-009 證據參照): with the record's id, which
    its digest covers, so that evidence moved to another record no longer matches. The digest is made again over
    the whole; the capture time stays the one of the capture."""
    bound = {'id': evidence_id, **{k: v for k, v in evidence.items() if k not in ('id', 'digest')}, 'record_id': record_id}
    return {**bound, 'digest': evidence_digest(bound)}


# 〈定義：模型審查的最小路徑〉 分片紀錄 (TK-REV-019): the more cautious of what the parts said comes first.
ITEM_STATE_ORDER = ('candidate', 'undetermined', 'checked_none')


def combined_item_states(parts):
    """What a split task says of each checklist item, from what each of its parts said (their item_states, in
    the order of the parts): 'candidate' when any part says so; else 'undetermined' when any part does, with the
    parts and their reasons; 'checked_none' only when every part says it. Nothing a part said is dropped."""
    said = {}
    for number, states in enumerate(parts, 1):
        for item in states:
            said.setdefault(item['item_id'], []).append((number, item))
    combined = []
    for item_id, by_part in said.items():
        state = min((item['state'] for _, item in by_part), key=ITEM_STATE_ORDER.index)
        entry = {'item_id': item_id, 'state': state}
        if state == 'undetermined':
            reasons = [f'part {number}: {item["reason"]}' for number, item in by_part
                       if item['state'] == 'undetermined' and item.get('reason')]
            if reasons:
                entry['reason'] = '; '.join(reasons)
        combined.append(entry)
    return combined


def _digest_matches(evidence):
    """Whether the evidence still has the content its digest was made over. A digest that is not
    sha256:<64 hex>, or content that cannot be put into a digest at all, does not match."""
    digest = evidence.get('digest')
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        return False
    try:
        return digest == evidence_digest(evidence)
    except (TypeError, ValueError, RecursionError):
        return False


def changed_evidence(doc):
    """The ids of the evidence whose content no longer matches its digest (TK-DAT-009)."""
    return [ev.get('id') for e in _list(doc, 'execution_records') if isinstance(e, dict)
            for ev in _list(e, 'evidence') if isinstance(ev, dict) and not _digest_matches(ev)]


def _evidence_digest_problems(doc):
    """〈定義：測試結果〉 證據參照 (TK-DAT-009, #123): evidence whose content is not what its digest was made over
    makes the report invalid, and so does evidence that names another record than the one it is in: its digest
    covers the record's id, so evidence moved between records is noticed. It notices changed bytes and moved
    evidence; it does not show where the evidence came from."""
    problems = []
    for i, e in enumerate(_list(doc, 'execution_records')):
        if not isinstance(e, dict):
            continue
        for ev in _list(e, 'evidence'):
            if not isinstance(ev, dict):
                continue
            if not _digest_matches(ev):
                problems.append(f'execution_records/{i}: evidence {ev.get("id")!r} does not match its digest; its '
                                f'content was changed after the digest was made, or the digest is not sha256 and 64 '
                                f'hexadecimal digits')
            if ev.get('record_id') != e.get('id'):
                problems.append(f'execution_records/{i}: evidence {ev.get("id")!r} names record '
                                f'{ev.get("record_id")!r}, not {e.get("id")!r}, the record it is in (TK-DAT-009)')
    return problems


def _texts(value):
    return isinstance(value, str) and bool(value.strip())


def _cost_evidence(reviewed):
    """TK-EVD-001, TK-BUD-001: a pending reservation is not a settled charge."""
    location = 'model_review.governance.cost_ledger'
    status, note = 'missing', f'{location}: no complete settlement record'
    if reviewed is None:
        status, note = 'not_applicable', 'no model review in this run'
    elif isinstance(reviewed, dict):
        governance = reviewed.get('governance')
        ledger = governance.get('cost_ledger') if isinstance(governance, dict) else None
        tasks = reviewed.get('tasks')
        unsent = isinstance(tasks, list) and all(
            isinstance(t, dict) and isinstance(t.get('secrets'), dict) and t['secrets'].get('sent') is False
            for t in tasks)
        if ledger is None and unsent:
            status, note = 'not_applicable', 'no model task dispatched in this run'
        elif isinstance(ledger, dict):
            amounts = [ledger.get(key) for key in ('spent_usd', 'reserved_usd', 'uncertain_usd')]
            if all(type(v) in (int, float) and v >= 0 and (type(v) is int or math.isfinite(v)) for v in amounts):
                spent, reserved, uncertain = amounts
                if reserved or uncertain:
                    note = f'{location}: settlement is incomplete; see reserved_usd and uncertain_usd'
                elif unsent and spent == 0:
                    status, note = 'not_applicable', 'no model task dispatched in this run'
                else:
                    status, note = 'present', f'{location}.spent_usd'
    return {'item': 'cost', 'status': status, 'note': note}


def evidence_package(doc):
    """〈定義：最低證據包的項目〉 (TK-EVD-001): each item of the minimum evidence package and whether this report
    holds it, computed from the report alone. present names where the item is, missing says why it is not
    there, not_applicable says why this version has no such thing. Nothing is counted as present on trust."""
    env = doc.get('environment') if isinstance(doc.get('environment'), dict) else None
    execs = [e for e in _list(doc, 'execution_records') if isinstance(e, dict)]
    ran = [e for e in execs if e.get('evidence')]
    carried = {e.get('id') for e in execs if e.get('carried_from')}  # 〈定義：續跑〉: their evidence is in another run
    evidence = [ev for e in ran for ev in e['evidence'] if isinstance(ev, dict)]
    findings = [f for f in _list(doc, 'findings') if isinstance(f, dict)]
    by_id = {e.get('id'): e for e in execs}
    denials = [e for e in ran if e.get('case_kind') != 'allowed']
    images = env.get('service_images') if env else None
    coverage = doc.get('coverage') if isinstance(doc.get('coverage'), dict) else {}
    no_env = 'no environment was prepared'

    def held(code, ok, where, why):
        return {'item': code, 'status': 'present' if ok else 'missing', 'note': where if ok else why}

    def none(code, why):
        return {'item': code, 'status': 'not_applicable', 'note': why}
    return [
        held('commit', _texts(doc.get('commit')), 'commit', 'the ScanManifest named no commit'),
        none('build_artifact_digest', 'the build sandbox discards build outputs in this version; the source is the one the BuildRecipe pins'),
        held('container_image_digests', bool(images) and all(isinstance(i, dict) and _texts(i.get('digest')) for i in images),
             'environment.service_images', no_env if not env else 'a service image has no content digest'),
        held('environment_differences', env is not None, 'environment.known_differences', no_env),
        held('requirement_test_finding_links',
             bool(execs) and all(_texts(e.get('requirement_id')) for e in ran)
             and all(i in by_id for f in findings for i in f.get('execution_record_ids') or []),
             'execution_records[].requirement_id, findings[].execution_record_ids',
             'no test was recorded' if not execs else 'a record or a finding names nothing that is in the report'),
        held('threat_links', bool(doc.get('threats')), 'threats[].requirement_id and entries, conversions[].threat_id, threats[].declarations',
             'no threat list was made'),
        held('toolkit_version', _texts(doc.get('toolkit_version')), 'toolkit_version', 'the report names no toolkit version'),
        held('rule_and_template_versions',
             _texts((coverage.get('inventory') or {}).get('rule')) and all(_texts(e.get('template_id')) for e in ran),
             'coverage.inventory.rule, execution_records[].template_id, findings[].fingerprint_version',
             'the extraction rule or a test template is not named'),
        (held('model_and_prompt_versions', all(isinstance(t, dict) and _texts(t.get('bundle_version')) for t in doc['model_review'].get('tasks') or []),
              'model_review.bundle (prompt, checklist, output format and adapter under one version), model_review.tasks[].bundle_version',
              'a review task names no bundle version')
         if isinstance(doc.get('model_review'), dict) else none('model_and_prompt_versions', 'no model was called in this run')),
        held('identity_references', bool(doc.get('authorization_matrix')), 'authorization_matrix, execution_records[].actor_ref',
             no_env),
        held('synthetic_data_version', bool(env) and _texts(env.get('seed_version')), 'environment.seed_version, environment.test_data',
             no_env if not env else 'the BuildRecipe names no seed version'),
        none('random_seed', 'no test of this version draws random input'),
        held('preconditions', bool(ran) and all(e.get('checks') is not None for e in ran if e.get('result') in ('passed', 'failed')),
             'execution_records[].checks', 'no case ran' if not ran else 'a judged case has no checks'),
        held('requests_and_responses', any(ev.get('channel') == 'actor' for ev in evidence),
             'execution_records[].evidence: method, path, status and row count; no body is kept, so nothing needs masking',
             'no case made a request'),
        (held('positive_control_and_state_difference', any(ev.get('channel') == 'observer' for ev in evidence),
              "execution_records[].evidence: the owner's control request and the observer's states before and after",
              'no denial case reached its observation')
         if denials or not ran else none('positive_control_and_state_difference', 'no denial case ran: allowed cases make no observation')),
        held('error_records', bool(execs), 'execution_records[].error', 'no test was recorded'),
        held('timing', bool(execs) and all(_texts(e.get('started_at')) and _texts(e.get('ended_at')) for e in execs),
             'execution_records[].started_at and ended_at, limits.elapsed_seconds', 'a record has no start or end time'),
        _cost_evidence(doc.get('model_review')),
        none('retries', 'no request is retried in this version'),
        held('cancellation', True, 'abort' if 'abort' in doc else 'no abort was requested; a cancelled case is named in execution_records[].result', ''),
        (held('reproduction_steps', all(any(by_id.get(i, {}).get('evidence') for i in f.get('execution_record_ids') or []) for f in findings),
              "the requests of each finding's execution records, in order",
              'the evidence of a carried finding is with the run it was carried from (resume), not in this report'
              if any(set(f.get('execution_record_ids') or []) <= carried for f in findings)
              else 'a finding has no execution record with evidence')
         if findings else none('reproduction_steps', 'the run has no finding')),
        ({'item': 'fix_and_regression', 'status': 'missing',
          'note': 'this version writes no fix suggestion; the failed test is the regression test to run again'}
         if findings else none('fix_and_regression', 'the run has no finding')),
        held('limitations', bool(coverage), 'coverage.claim, coverage.unsupported_items, environment.known_differences, stages',
             'the report has no coverage record'),
    ]


def _package_problems(doc):
    """TK-EVD-001: the evidence package a report states is the one its content gives; in particular nothing is
    stated as held that the report does not hold."""
    if not isinstance(doc, dict) or not isinstance(doc.get('evidence_package'), list):
        return []
    computed = evidence_package(doc)
    stated = doc['evidence_package']
    if [i.get('item') if isinstance(i, dict) else None for i in stated] != [i['item'] for i in computed]:
        return ['evidence_package: it lists every item of 〈定義：最低證據包的項目〉 once, in order (TK-EVD-001)']
    return [f"evidence_package/{c['item']}: stated {s.get('status')!r}, but the report gives {c['status']!r}: {c['note']} (TK-EVD-001)"
            for s, c in zip(stated, computed) if s.get('status') != c['status']]



ABORT_STEPS = ('dispatch_stopped', 'credentials_revoked', 'in_flight_ended', 'evidence_kept', 'in_flight_checked',
               'environment_isolated')  # TK-RUN-005


def _observation_problems(doc):
    """〈定義：觀測紀錄〉: every observation rests on evidence of this report that shows it, and every place a
    response pointed to beyond the scope's endpoints has its observation; an observation is listed once."""
    if not isinstance(doc, dict) or not isinstance(doc.get('observations'), list):
        return []
    shown = {}
    for e in _list(doc, 'execution_records'):
        for ev in (e.get('evidence') or []) if isinstance(e, dict) else []:
            location = (ev.get('response') or {}).get('location') if isinstance(ev, dict) else None
            if isinstance(location, str):
                shown.setdefault(location, set()).add((e.get('id'), ev.get('id')))
    problems = []
    subjects = [o.get('subject') for o in doc['observations'] if isinstance(o, dict)]
    problems += [f'observations: {s!r} is listed twice' for s in sorted({str(s) for s in subjects if subjects.count(s) > 1})]
    for o in doc['observations']:
        if not isinstance(o, dict) or o.get('kind') != 'route':
            continue
        for source in o.get('sources') or []:
            if isinstance(source, dict) and (source.get('execution_id'), source.get('evidence_id')) not in shown.get(o.get('subject'), set()):
                problems.append(f'observations: {o.get("subject")!r} names evidence that does not show it')
    scope = doc.get('scope') if isinstance(doc.get('scope'), dict) else {}
    endpoints = {str(e).rstrip('/') for e in scope.get('endpoints') or []}
    missing = sorted(l for l in shown if l.rstrip('/') not in endpoints and l not in subjects)
    problems += [f'observations: a response pointed to {l!r} and no observation records it' for l in missing]
    record = doc.get('feedback')  # 〈定義：有界回饋流程〉
    if isinstance(record, dict):
        stopped, reason = record.get('stopped'), record.get('stop_reason')
        if stopped and not reason:
            problems.append('feedback: stopped is true but stop_reason is null (TK-RUN-011)')
        if not stopped and reason is not None:
            problems.append(f'feedback: stopped is false but stop_reason is {reason!r} (TK-RUN-011)')
        if stopped and reason != 'max_new_declarations_reached' and (record.get('proposed_declarations') or 0) > 0:
            problems.append(f'feedback: stopped for {reason!r} must propose 0 declarations (TK-RUN-011)')
        state_record = record.get('state_record') if isinstance(record.get('state_record'), dict) else {}
        if (reason == 'feedback_state_unavailable') != (state_record.get('read') in feedback_state.WITHOUT_STATE):
            problems.append('feedback: a round without a usable feedback state record stops for '
                            'feedback_state_unavailable, and only such a round does (TK-RUN-011)')
    return problems


def _scanner_problems(reviewed):
    """〈定義：機密掃描與遮罩〉 報告: the scanner and its rule version say the same thing. maz-secrets ran an
    executable, whose digest is recorded; the built-in scanner ran none."""
    secrets = reviewed.get('secrets') if isinstance(reviewed.get('secrets'), dict) else {}
    used = secrets.get('scanner') if isinstance(secrets.get('scanner'), dict) else {}
    rule = secrets.get('rule_version') if isinstance(secrets.get('rule_version'), str) else ''
    name, digest = used.get('name'), used.get('binary_sha256')
    if name == 'maz-secrets' and (not digest or not rule.startswith('maz-secrets-rules-')):
        return ['model_review: secrets.scanner maz-secrets needs the digest of its executable and a maz-secrets rule version']
    if name == 'built-in' and (digest is not None or not rule.startswith('secret-rules-')):
        return ['model_review: secrets.scanner built-in runs no executable and has a secret-rules version']
    return []


def _exposure_problems(doc):
    # TK-SEC-011. The same evidence rule applies to model and local scans.
    nested = ((doc.get('model_review') or {}).get('secrets') or {}).get('project')
    if doc.get('model_review') and 'project_secrets' in doc:
        return ['project_secrets: model runs record the scan inside model_review']
    for hit in (nested or doc.get('project_secrets') or {}).get('findings', []):
        expected = secrets_scan.exposure(hit['file'])
        if hit['exposure'] != expected or hit['frontend'] != (expected == 'potentially_exposed'):
            return ['project secret exposure disagrees with the recorded path']
    return []


def _model_review_problems(doc):
    """〈定義：模型審查的最小路徑〉: the stage is completed exactly when the report has a model review; the
    refusals are counted; a candidate enters the threat list exactly when the gate accepted it; a threat keeps
    extraction and model apart (TK-DAT-007): one from the model names no extracted entry, one from the
    requirements names no candidate; a task without a usable answer never leaves the run completed (TK-MOD-006)."""
    if not isinstance(doc, dict) or 'model_review' not in doc:
        return []
    reviewed = doc['model_review'] if isinstance(doc['model_review'], dict) else None
    problems = _scanner_problems(reviewed) if reviewed else []
    stage = next((s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict) and s.get('stage') == 'model_review'), None)
    if stage is not None and (stage == 'completed') != (reviewed is not None):
        problems.append('stages: model_review is completed exactly when the report has a model review')
    if reviewed is not None and doc.get('status') == 'blocked':  # #186: a blocked run sends nothing to a model
        problems.append('model_review: a blocked run has no model review; nothing is sent to a model once a run is blocked')
    found = [t for t in _list(doc, 'threats') if isinstance(t, dict)]
    # 候選來源的宣告 (#194): a threat an earlier run raised, which this run's review did not raise again
    this_review = {g.get('group_id') for g in (reviewed or {}).get('groups') or [] if isinstance(g, dict) and g.get('status') == 'accepted'}
    carried_only = lambda t: isinstance(t.get('carried_from'), dict) and t.get('group_id') not in this_review  # noqa: E731
    for t in found:
        from_model = t.get('source') in threats.PROPOSAL_SOURCES  # proposed: a model's candidate or an observation proposal
        if from_model and (t.get('entries') or not t.get('candidate_id')):
            problems.append(f'threats: {t.get("threat_id")!r} is from the model: it names its candidate and no extracted entry')
        if from_model and (t.get('state') == 'scheduled') != bool(t.get('declarations')):
            problems.append(f'threats: {t.get("threat_id")!r} is from the model: it is scheduled exactly when a declaration '
                            f'listed for its candidate group and confirmed became a test')
        if not from_model and 'carried_from' in t:
            problems.append(f'threats: {t.get("threat_id")!r} is from the requirements and says an earlier run raised it')
        if not from_model and ('candidate_id' in t or 'checklist_item' in t):
            problems.append(f'threats: {t.get("threat_id")!r} is from the requirements and carries model fields')
        # 模型威脅與測試的連結 (#190): what a threat from the model says ran around it is what the list holds
        if from_model and (t.get('related_threats'), t.get('related_tests')) != threats.related(t, found):
            problems.append(f'threats: {t.get("threat_id")!r} does not name the threats of its requirement and '
                            f'resource and the tests converted for them (related_threats, related_tests)')
        if not from_model and ('related_threats' in t or 'related_tests' in t):
            problems.append(f'threats: {t.get("threat_id")!r} is from the requirements and names related threats or tests')
    # 〈定義：候選測試宣告〉 (#192): the file is one group for each threat from the model that names no related test
    uncovered = sum(t.get('source') == threats.MODEL and not t.get('related_tests') and not carried_only(t) for t in found)
    # 〈定義：有界回饋流程〉: the groups a feedback round listed for observations are in the same file
    feedback_round = doc.get('feedback') if isinstance(doc.get('feedback'), dict) else {}
    observed = feedback_round.get('proposed_groups') if isinstance(feedback_round.get('proposed_groups'), int) else 0
    proposed = (reviewed or {}).get('candidate_declarations')
    if (proposed is not None) != bool(reviewed and (uncovered or observed)):
        problems.append('model_review: candidate_declarations is there exactly when a threat from the model names no '
                        'related test, or the feedback round listed groups')
    elif isinstance(proposed, dict) and isinstance(proposed.get('counts'), dict):
        said = proposed['counts']
        if said.get('groups') != uncovered + observed or said.get('groups') != sum(
                said.get(r) if isinstance(said.get(r), int) else -1 for r in ('listed', 'unsupported', 'needs_manual', 'not_listed')):
            problems.append('model_review: the counts of candidate_declarations are not one group for each threat from '
                            'the model that names no related test and each group of the feedback round, each with one result')
    # the round's not_listed groups are of the file's not_listed: the rest are the model's, kept out by the run's limit
    kept_out = feedback_round.get('not_listed_groups') if isinstance(feedback_round.get('not_listed_groups'), int) else 0
    if kept_out > observed:
        problems.append('feedback: not_listed_groups is more than the groups the round listed')
    named = feedback_round.get('candidate_declarations')
    if (named is not None) != bool(not reviewed and observed):
        problems.append('feedback: candidate_declarations is there exactly when the round listed groups and the run had '
                        'no model review')
    elif isinstance(named, dict) and isinstance(named.get('counts'), dict) and (
            named['counts'].get('groups') != observed or named['counts'].get('not_listed') != kept_out):
        problems.append('feedback: the counts of candidate_declarations are not the groups the round listed')
    whole = proposed if isinstance(proposed, dict) else named
    if (isinstance(whole, dict) and isinstance(whole.get('counts'), dict) and isinstance(whole['counts'].get('not_listed'), int)
            and whole['counts']['not_listed'] < kept_out):
        problems.append('feedback: not_listed_groups is more than the not_listed groups of candidate_declarations')
    candidates = [c for c in (reviewed or {}).get('candidates') or [] if isinstance(c, dict)]
    grouped = [g for g in (reviewed or {}).get('groups') or [] if isinstance(g, dict)]
    members = lambda g: sorted(str(m.get('candidate_id')) for m in g.get('members') or [] if isinstance(m, dict))  # noqa: E731
    accepted = sorted((str(g.get('group_id')), members(g)) for g in grouped if g.get('status') == 'accepted')
    if accepted != sorted((str(t.get('group_id')), sorted(map(str, t.get('candidate_ids') or [])))
                          for t in found if t.get('source') == threats.MODEL and not carried_only(t)):
        problems.append('model_review: the threats from the model are not the accepted candidate groups')
    # TK-DAT-005: every candidate that was not refused is in exactly one group, with its own decision; no
    # original is lost in a merge, and a group is accepted exactly when one of its candidates is.
    kept = {str(c.get('candidate_id')): c for c in candidates if c.get('decision') != 'rejected'}
    listed = [m for g in grouped for m in members(g)]
    if sorted(listed) != sorted(kept):
        problems.append('model_review: the groups do not hold each candidate that was not refused exactly once')
    for g in grouped:
        mine = [kept[m] for m in members(g) if m in kept]
        if any(c.get('group_id') != g.get('group_id') for c in mine):
            problems.append(f'model_review: group {g.get("group_id")!r} lists a candidate of another group')
        if (g.get('status') == 'accepted') != any(c.get('decision') == 'accepted' for c in mine):
            problems.append(f'model_review: group {g.get("group_id")!r} is accepted exactly when one of its candidates is')
        for name in ('requirement_id', 'object_ref', 'root_cause'):
            if any(c.get(name) != g.get(name) for c in mine):
                problems.append(f'model_review: group {g.get("group_id")!r} merges candidates with different {name} (TK-DAT-005)')
        if any(c.get('task_id') != g.get('entry') or c.get('location') != g.get('location')
               or sorted(c.get('preconditions') or []) != sorted(g.get('preconditions') or []) for c in mine):
            problems.append(f'model_review: group {g.get("group_id")!r} merges candidates of different entries, places or permission paths (TK-DAT-005)')
        if g.get('root_cause') == 'unknown' and len(mine) > 1:
            problems.append(f'model_review: group {g.get("group_id")!r} merges candidates whose root cause is unknown (TK-DAT-005)')
    # #224 (〈定義：模型審查的最小路徑〉 內部格式): what the record says was taken out of a candidate's preconditions
    # before the gate is what it kept; a refused candidate keeps none of its content
    for c in candidates:
        d = c.get('preconditions_deduplicated')
        if not isinstance(d, dict):
            continue
        if c.get('decision') == 'rejected':
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: a refused candidate keeps no preconditions_deduplicated')
        elif d.get('before') == d.get('after'):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: preconditions_deduplicated records no repeat taken out')
        elif d.get('after') != c.get('preconditions'):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: preconditions_deduplicated after is not its preconditions')
        elif isinstance(d.get('before'), list) and d['after'] != list(dict.fromkeys(map(str, d['before']))):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: preconditions_deduplicated after is not its '
                            'preconditions before with the repeats taken out')
    # #225 (〈定義：模型審查的最小路徑〉 內部格式): the requirement a candidate's id was completed to is the one it
    # holds, and is that id and @ and more; a refused candidate keeps none of its content. The report's requirements
    # are some of the list the review was given, not all: they can show a completion was wrong, never that it was right.
    listed_ids = {r.get('id') for r in doc.get('requirements') or [] if isinstance(r, dict)}
    for c in candidates:
        d = c.get('requirement_id_completed')
        if not isinstance(d, dict):
            continue
        if c.get('decision') == 'rejected':
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: a refused candidate keeps no requirement_id_completed')
        elif d.get('after') != c.get('requirement_id'):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: requirement_id_completed after is not its requirement_id')
        elif not (isinstance(d.get('before'), str) and isinstance(d.get('after'), str)
                  and d['after'].startswith(d['before'] + '@') and len(d['after']) > len(d['before']) + 1):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: requirement_id_completed after is not before and @ and more')
        elif d['before'] in listed_ids:
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: requirement_id_completed before is one of the requirements')
        elif any(isinstance(r, str) and r.startswith(d['before'] + '@') and r != d['after'] for r in listed_ids):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r}: requirement_id_completed after is not the only requirement '
                            'that before and @ begin')
    # TK-DAT-006: the evidence queue is the groups that were not accepted.
    queue = sorted(str(q.get('group_id')) for q in (reviewed or {}).get('evidence_queue') or [] if isinstance(q, dict))
    if queue != sorted(str(g.get('group_id')) for g in grouped if g.get('status') != 'accepted'):
        problems.append('model_review: the evidence queue is not the candidate groups that lack evidence (TK-DAT-006)')
    if reviewed is None:
        return problems
    tasks = [t for t in reviewed.get('tasks') or [] if isinstance(t, dict)]
    rejected = sum(c.get('decision') == 'rejected' for c in candidates)
    if sum(r.get('rejected', 0) for r in reviewed.get('rejected_counts') or [] if isinstance(r, dict)) != rejected:
        problems.append('model_review: rejected_counts does not count the rejected candidates')
    known = {t.get('task_id') for t in tasks}
    problems += [f'model_review: candidate {c.get("candidate_id")!r} is of a task that is not listed'
                 for c in candidates if c.get('task_id') not in known]
    if any(t.get('coverage') != 'full' for t in tasks) and doc.get('status') == 'completed':
        problems.append('status: a run with a review task that got no usable answer is not completed (TK-MOD-006)')
    # TK-SEC-002: a task that was not sent has no answer, and a task whose scan failed is not sent
    pre_block_prefixes = ('model capability check failed:', 'route blocked:', 'input budget exceeded:', 'cost budget blocked:',
                          'time limit:',  # 〈定義：執行限制的執行〉 時間: held back before sending, like the others
                          'aborted:')  # 〈定義：中止與清理〉: after the abort nothing more is sent (TK-RUN-005)
    for t in tasks:
        sent = (t.get('secrets') or {}).get('sent')
        detail = str(t.get('detail') or '')
        gov_blocked = t.get('outcome') == 'unavailable' and detail.startswith(pre_block_prefixes)
        if 'parts' in t:
            parts = t['parts']
            if not isinstance(parts, list) or not all(isinstance(p, dict) for p in parts):
                continue  # schema reports malformed part records
            if (t.get('input_digest') is not None or sent != any(p.get('sent') for p in parts)
                    or any(p.get('sent') != (p.get('input_digest') is not None) for p in parts)
                    or any(not p.get('sent') and p.get('outcome') not in ('secret_scan_failed', 'unavailable')
                           for p in parts)
                    or t.get('outcome') not in [p.get('outcome') for p in parts]
                    or (t.get('outcome') == 'answered') != all(p.get('outcome') == 'answered' for p in parts)):
                problems.append('model_review: inconsistent split task dispatch or outcome')
            # TK-REV-019: each part keeps what it said, and the task says the more cautious of it
            stated = [p.get('item_states') for p in parts]
            if not all(isinstance(s, list) and all(isinstance(i, dict) and i.get('state') in ITEM_STATE_ORDER
                                                   and isinstance(i.get('item_id'), str) for i in s) for s in stated):
                continue  # the schema reports the malformed states
            if any(s and p.get('outcome') != 'answered' for s, p in zip(stated, parts)):
                problems.append(f'model_review: task {t.get("task_id")!r} has a part with item states and no answer')
            if t.get('outcome') == 'answered':
                want = [(i['item_id'], i['state']) for i in combined_item_states(stated)]
                have = [(i.get('item_id'), i.get('state')) for i in t.get('item_states') or [] if isinstance(i, dict)]
                if sorted(want) != sorted(have):
                    problems.append(f'model_review: task {t.get("task_id")!r} states its items otherwise than its '
                                    f'parts do together (TK-REV-019)')
            continue
        if (t.get('outcome') == 'secret_scan_failed' and sent and not detail.startswith('the answer was not used')) \
                or (sent is False and t.get('outcome') != 'secret_scan_failed' and not gov_blocked):
            problems.append(f'model_review: task {t.get("task_id")!r} was not sent exactly when its secret scan failed before sending (TK-SEC-002)')
    listed_unsent = sorted(str(x) for x in (reviewed.get('secrets') or {}).get('not_sent') or [])
    if listed_unsent != sorted(str(t.get('task_id')) for t in tasks if (t.get('secrets') or {}).get('sent') is False):
        problems.append('model_review: secrets.not_sent is not the tasks that were not sent')
    # TK-PIJ-005: a candidate traces back to the task that produced it: the same adapter, bundle and input
    by_task = {t.get('task_id'): t for t in tasks}
    for c in candidates:
        t = by_task.get(c.get('task_id')) or {}
        digest = t.get('input_digest')
        if 'parts' in t or 'part' in c:
            part = c.get('part')
            parts = t.get('parts') or []
            if (type(part) is not int or not isinstance(parts, list) or not 1 <= part <= len(parts)
                    or not isinstance(parts[part - 1], dict) or parts[part - 1].get('outcome') != 'answered'):
                problems.append('model_review: candidate does not identify an answered part')
                continue
            digest = parts[part - 1].get('input_digest')
        if digest != c.get('input_digest') or any(c.get(k) != t.get(k) for k in ('adapter_id', 'family', 'bundle_version')):
            problems.append(f'model_review: candidate {c.get("candidate_id")!r} does not trace back to its task (TK-PIJ-005)')
    # TK-PIJ-004: the warnings are the signals of the tasks and the candidates, no fewer
    wanted = sorted([(str(t.get('task_id')), '', str(s.get('field'))) for t in tasks for s in t.get('injection_signals') or [] if isinstance(s, dict)]
                    + [(str(c.get('task_id')), str(c.get('candidate_id')), 'claim') for c in candidates if c.get('injection_signals')])
    listed = sorted((str(w.get('task_id')), str(w.get('candidate_id') or ''), str(w.get('field')))
                    for w in (reviewed.get('injection') or {}).get('warnings') or [] if isinstance(w, dict))
    if wanted != listed:
        problems.append('model_review: injection.warnings is not the signals of the tasks and the candidates (TK-PIJ-004)')
    version = (reviewed.get('bundle') or {}).get('version')
    problems += [f'model_review: task {t.get("task_id")!r} names another bundle version' for t in tasks if t.get('bundle_version') != version]
    return problems


def _threat_problems(doc):
    """〈定義：威脅清單與受控轉換〉: the counts are those of the list; a conversion names a threat of the list or
    none; a scheduled threat rests on converted denial declarations that have an execution record; the stage is
    completed exactly when there is something to show for it."""
    if not isinstance(doc, dict) or not isinstance(doc.get('threats'), list) or not isinstance(doc.get('conversions'), list):
        return []
    found = [t for t in doc['threats'] if isinstance(t, dict)]
    conversions = [c for c in doc['conversions'] if isinstance(c, dict)]
    problems = []
    ids = [t.get('threat_id') for t in found]
    problems += [f'threats: {i!r} is listed twice' for i in sorted({str(i) for i in ids if ids.count(i) > 1})]
    counts = {'total': len(found), **{s: sum(t.get('state') == s for t in found) for s in ('scheduled', 'untested', 'unsupported')}}
    if isinstance(doc.get('threat_summary'), dict) and doc['threat_summary'] != counts:
        problems.append('threat_summary does not count the threats')
    known = {i for i in ids if isinstance(i, str)}
    problems += [f'conversions: {c.get("declaration")!r} names the threat {c["threat_id"]!r}, which is not in the list'
                 for c in conversions if c.get('threat_id') is not None and c['threat_id'] not in known]
    converted = {(c.get('threat_id'), c.get('declaration')) for c in conversions
                 if c.get('result') == 'converted' and c.get('case_kind') != 'allowed'}
    recorded = {e.get('test_id') for e in _list(doc, 'execution_records') if isinstance(e, dict) and isinstance(e.get('test_id'), str)}
    for t in found:
        mine = sorted(d for (threat, d) in converted if threat == t.get('threat_id') and isinstance(d, str))
        if t.get('source') in threats.PROPOSAL_SOURCES:  # its tests are the declarations listed for its group (#194)
            mine = sorted(c['declaration'] for c in conversions if c.get('result') == 'converted'
                          and isinstance(c.get('candidate'), dict) and c['candidate'].get('group_id') == t.get('group_id')
                          and isinstance(c.get('declaration'), str))
        if sorted(t.get('declarations') or []) != mine:
            problems.append(f'threats: the declarations of {t.get("threat_id")!r} are not its converted denial declarations')
        problems += [f'threats: declaration {d!r} of {t.get("threat_id")!r} has no execution record'
                     for d in t.get('declarations') or [] if d not in recorded]
    stage = next((s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict) and s.get('stage') == 'threat_planning'), None)
    if stage is not None and (stage == 'completed') != bool(found or conversions):
        problems.append('stages: threat_planning is completed exactly when the report has threats or conversions')
    return problems


def _candidate_source_problems(doc):
    """〈定義：威脅清單與受控轉換〉 候選來源的宣告 (#194): a declaration listed for a candidate group became a test
    only with its confirmation; its conversion, its execution record and the findings on it say the same of where
    it came from; and the report names the two records the confirmations were checked against."""
    if not isinstance(doc, dict):
        return []
    problems = []
    conversions = [c for c in _list(doc, 'conversions') if isinstance(c, dict)]
    said = {}
    for c in conversions:
        candidate = c.get('candidate')
        confirmed = (c.get('preconditions') or {}).get('candidate_confirmed') if isinstance(c.get('preconditions'), dict) else None
        if not isinstance(candidate, dict):
            if confirmed is not None:
                problems.append(f'conversions: {c.get("declaration")!r} names no candidate group and has a confirmation check')
            continue
        whole = all(isinstance(candidate.get(k), str) and candidate[k].strip() for k in ('run_id', 'confirmer', 'decided_at', 'reason'))
        if c.get('result') == 'converted' and not (whole and confirmed is True):
            problems.append(f'conversions: {c.get("declaration")!r} was listed for a candidate group and became a test '
                            f'without its confirmation (TK-THR-004)')
        if whole != (confirmed is True):
            problems.append(f'conversions: {c.get("declaration")!r} names who confirmed it exactly when the confirmation check held')
        if isinstance(c.get('declaration'), str):
            said[c['declaration']] = candidate
    records = [e for e in _list(doc, 'execution_records') if isinstance(e, dict)]
    for e in records:
        if e.get('candidate') != said.get(e.get('test_id') if isinstance(e.get('test_id'), str) else None):
            problems.append(f'execution_records: {e.get("id")!r} and the conversion of its declaration do not say the same '
                            f'of the candidate group it was listed for')
    by_id = {e.get('id'): e for e in records}
    for f in _list(doc, 'findings'):
        if not isinstance(f, dict) or not isinstance(f.get('execution_record_ids'), list):
            continue
        groups = sorted({by_id[i]['candidate'].get('group_id') for i in f['execution_record_ids']
                         if isinstance(i, str) and isinstance(by_id.get(i, {}).get('candidate'), dict)} - {None})
        if f.get('candidate_groups', []) != groups:
            problems.append(f'findings: {f.get("id")!r} does not name the candidate groups of its execution records')
    refs = [doc.get(k) for k in ('candidate_declarations', 'declaration_decisions')]
    if any(isinstance(c.get('candidate'), dict) and c.get('result') == 'converted' for c in conversions) \
            and not all(isinstance(r, dict) for r in refs):
        problems.append('conversions: a declaration listed for a candidate group became a test, and the report does not '
                        'name the candidate declarations file and the confirmation record')
    for t in _list(doc, 'threats'):
        if isinstance(t, dict) and isinstance(t.get('carried_from'), dict):
            if not isinstance(refs[0], dict) or (t['carried_from'].get('run_id'), t['carried_from'].get('digest')) != (
                    refs[0].get('run_id'), refs[0].get('digest')):
                problems.append(f'threats: {t.get("threat_id")!r} is not carried from the candidate declarations file the report names')
            if not any(isinstance(c.get('candidate'), dict) and c['candidate'].get('group_id') == t.get('group_id') for c in conversions):
                problems.append(f'threats: {t.get("threat_id")!r} is carried from an earlier run and no declaration of this run names its candidate group')
    return problems


def _relaxation_problems(doc):
    """〈定義：第二人核准〉: each relaxation is listed once; the list's single approvals are the relaxations of
    the list nobody else decided on; a rejected one is not applied, so no test on its item has a verdict; an
    approval is never by an account that proposed it."""
    if not isinstance(doc, dict) or not isinstance(doc.get('relaxations'), list):
        return []
    found = [r for r in doc['relaxations'] if isinstance(r, dict) and isinstance(r.get('approval'), dict)]
    problems = []
    keys = [(r.get('kind'), r.get('subject')) for r in found]
    problems += [f'relaxations: {subject!r} is listed twice' for (kind, subject) in set(keys) if keys.count((kind, subject)) > 1]
    listed = doc.get('confirmation_list')
    if isinstance(listed, dict) and isinstance(listed.get('single_approval'), list):
        single = [r.get('subject') for r in found if r.get('kind') == 'confirmation_item'
                  and r['approval'].get('state') == 'single_approval']
        if sorted(map(str, single)) != sorted(map(str, listed['single_approval'])):
            problems.append('confirmation_list.single_approval is not the single approvals of relaxations')
    rejected = {r.get('subject') for r in found if r.get('kind') == 'confirmation_item' and r['approval'].get('state') == 'rejected'}
    for e in _list(doc, 'execution_records'):
        if (isinstance(e, dict) and isinstance(e.get('requirement_id'), str) and e['requirement_id'] in rejected
                and e.get('result') in ('passed', 'failed')):
            problems.append(f'execution_records {e.get("id")}: judged on item {e["requirement_id"]}, whose relaxation was rejected')
    for r in found:
        decision = r['approval'].get('decision')
        proposers = {a.get('id') for a in r['approval'].get('proposed_by') or [] if isinstance(a, dict)}
        if isinstance(decision, dict) and isinstance(decision.get('by'), dict) and decision['by'].get('id') in proposers:
            problems.append(f'relaxations: {r.get("subject")!r} was decided by an account that proposed it')
    return problems


def _resume_problems(doc):
    """〈定義：續跑〉: a carried record is a definite result without evidence of its own, in a report that says it
    resumed that run; the resume section lists exactly the carried records, and every other test as run again."""
    if not isinstance(doc, dict):
        return []
    execs = [e for e in _list(doc, 'execution_records') if isinstance(e, dict)]
    carried = [e for e in execs if isinstance(e.get('carried_from'), dict)]
    resume = doc.get('resume') if isinstance(doc.get('resume'), dict) else None
    problems = []
    for e in carried:
        if e.get('result') not in ('passed', 'failed') or e.get('evidence'):
            problems.append(f'execution_records {e.get("id")}: a carried record is a definite result and holds no evidence')
        if resume and e['carried_from'].get('run_id') != resume.get('previous_run_id'):
            problems.append(f'execution_records {e.get("id")}: carried from a run the resume section does not name')
    if carried and not resume:
        problems.append('resume: a record is carried over but the report does not say which run it resumed')
    if resume and isinstance(resume.get('carried'), list) and isinstance(resume.get('rerun'), list):
        stated = [(c.get('test_id'), c.get('execution_id'), c.get('execution_digest')) for c in resume['carried'] if isinstance(c, dict)]
        actual = [(e.get('test_id'), e['carried_from'].get('execution_id'), e['carried_from'].get('execution_digest')) for e in carried]
        if stated != actual:
            problems.append('resume: carried does not list the carried execution records')
        if not resume.get('refused') and any(isinstance(e.get('job'), dict) for e in execs):
            rerun = [r.get('test_id') for r in resume['rerun'] if isinstance(r, dict)]
            if rerun != [e.get('test_id') for e in execs if not isinstance(e.get('carried_from'), dict)]:
                problems.append('resume: rerun does not list the tests that were not carried over')
    return problems


def _abort_problems(doc):
    """〈定義：中止與清理〉 (TK-RUN-004, TK-RUN-005, TK-RUN-006, TK-ENV-003): a cleanup record exactly when an
    environment was prepared; an environment that was not destroyed has its leftovers named and the run is
    not completed; a cancelled run has an abort record and a cancelled case; the abort's steps are in the
    order of TK-RUN-005 with times that do not go back, and over_limit is what the times and limits give."""
    if not isinstance(doc, dict):
        return []
    problems = []
    cleanup = doc.get('cleanup')
    if ('cleanup' in doc) != ('environment' in doc):
        problems.append('cleanup: present exactly when an environment was prepared (TK-ENV-003)')
    if isinstance(cleanup, dict):
        failed, left = cleanup.get('environment') == 'destroy_failed', cleanup.get('leftovers')
        if failed != bool(left):
            problems.append('cleanup: leftovers are named exactly when the environment was not destroyed (TK-ENV-003)')
        if failed and doc.get('status') == 'completed':
            problems.append("cleanup: status cannot be 'completed' when the environment was not destroyed (TK-ENV-003)")
    stages = {s.get('stage'): s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict)}
    if ('environment_build' in doc) != (stages.get('dynamic_execution') not in (None, 'not_run')):
        problems.append('environment_build: present exactly when the environment was asked for, that is when '
                        'dynamic_execution is not not_run (〈定義：環境建置的量測〉)')
    measure = doc.get('environment_build')
    if isinstance(measure, dict):
        counts = {**{k: v for k, v in measure.items() if k != 'authentication'},
                  **{f'authentication/{n}': v for n, v in (measure.get('authentication') or {}).items()}}
        problems += [f'environment_build/{name}: successes cannot exceed attempts (TK-ENV-006)'
                     for name, c in counts.items()
                     if isinstance(c, dict) and isinstance(c.get('attempts'), int) and isinstance(c.get('successes'), int)
                     and c['successes'] > c['attempts']]
    if doc.get('self_validation') is not True and any(isinstance(e, dict) and 'fault' in e
                                                      for e in _list(doc, 'execution_records')):
        problems.append('execution_records: a fault is injected in a self-validation run only; the report of such '
                        'a run says self_validation (〈定義：故障注入〉)')
    abort = doc.get('abort')
    if doc.get('status') == 'cancelled':
        if not isinstance(abort, dict):
            problems.append('abort: a cancelled run records who asked for the abort, why and when (TK-RUN-004)')
        cancelled_case = any(isinstance(e, dict) and e.get('result') == 'cancelled' for e in _list(doc, 'execution_records'))
        aborted_task = any(isinstance(t, dict) and str(t.get('detail') or '').startswith('aborted:')
                           for t in _list(doc.get('model_review') or {}, 'tasks'))
        if not (cancelled_case or aborted_task):
            problems.append('status: a cancelled run has at least one cancelled case or aborted review task (TK-RUN-005)')
    if not isinstance(abort, dict):
        return problems
    steps = [s for s in abort.get('steps') or [] if isinstance(s, dict)]
    order = [ABORT_STEPS.index(s['step']) for s in steps if s.get('step') in ABORT_STEPS]
    if order != sorted(set(order)):
        problems.append('abort: steps are in the order of TK-RUN-005, each once')
    seconds = [s.get('seconds') for s in steps if isinstance(s.get('seconds'), (int, float))]
    if seconds != sorted(seconds):
        problems.append('abort: the time of a step is not before the step ahead of it (TK-RUN-005)')
    measured, limits = abort.get('seconds'), abort.get('limits_seconds')
    if isinstance(measured, dict) and isinstance(limits, dict):
        over = [n for n, v in measured.items() if isinstance(v, (int, float)) and isinstance(limits.get(n), (int, float))
                and v > limits[n]]
        if sorted(over) != sorted(abort.get('over_limit') or []):
            problems.append(f'abort: over_limit must be {sorted(over)}, the times above their limit (TK-RUN-006)')
    return problems


def _limit_problems(doc):
    """〈定義：執行限制的執行〉 (TK-BUD-003): a run never used more than its stated limit on requests or ran more
    cases at once than it allows, and a run that left a limit unstated did not get past preflight."""
    limits = doc.get('limits') if isinstance(doc, dict) else None
    if not isinstance(limits, dict):
        return []
    problems = []
    stated, used = limits.get('max_requests'), limits.get('requests')
    if isinstance(stated, int) and isinstance(used, int) and used > stated:
        problems.append(f'limits: {used} requests were made, more than max_requests {stated} (TK-BUD-003)')
    allowed, ran = limits.get('max_concurrency'), limits.get('concurrency')
    if isinstance(allowed, int) and isinstance(ran, int) and ran > allowed:
        problems.append(f'limits: {ran} cases ran at once, more than max_concurrency {allowed} (TK-BUD-003)')
    unstated = [name for name in ('max_requests', 'max_duration_seconds', 'max_concurrency') if limits.get(name) is None]
    ran_any = any(isinstance(e, dict) and e.get('result') in ('passed', 'failed', 'error')
                  for e in _list(doc, 'execution_records'))
    if unstated and (used or ran_any):
        problems.append(f'limits: {", ".join(unstated)} not stated, yet cases ran; a run without its limits is '
                        f'blocked in preflight and no unlimited default is used (TK-SCP-002)')
    return problems


def _environment_problems(doc):
    """Environment summary and versions outside the support matrix (〈定義：核心資料物件與相依紀錄〉, 〈定義：工作階段〉,
    TK-SCP-001, TK-ENV-007, TK-EVD-005, TK-EVD-008, TK-EVD-009): environment is required once dynamic_execution
    completed or failed (or status is completed/partial) and omitted when dynamic_execution is not_run; when
    environment.unsupported is non-empty, dynamic_execution and overall status must be blocked, no test can run
    beyond blocked/unsupported, coverage cannot claim whole_scope, and every unsupported environment entry must
    appear in coverage.unsupported_items."""
    if not isinstance(doc, dict):
        return []
    stages = {s.get('stage'): s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict)}
    has_env = 'environment' in doc
    problems = []
    if not has_env and (doc.get('status') in ('completed', 'partial')
                        or stages.get('dynamic_execution') in ('completed', 'failed', 'cancelled')):
        problems.append('environment: required when status is completed/partial or dynamic_execution ran '
                        '(〈定義：核心資料物件與相依紀錄〉, TK-EVD-005)')
    if has_env and stages.get('dynamic_execution') == 'not_run':
        problems.append("environment: must be omitted when dynamic_execution is 'not_run' "
                        "(〈定義：核心資料物件與相依紀錄〉)")
    env = doc.get('environment')
    unsupported = env.get('unsupported') if isinstance(env, dict) else None
    if not (isinstance(unsupported, list) and unsupported):
        return problems
    if doc.get('status') != 'blocked':
        problems.append(f"environment: status must be 'blocked' when environment.unsupported is non-empty, "
                        f"not {doc.get('status')!r} (TK-SCP-001, TK-ENV-007)")
    for s in _list(doc, 'stages'):
        if isinstance(s, dict) and s.get('stage') == 'dynamic_execution' and s.get('status') != 'blocked':
            problems.append(f"stages: dynamic_execution must be 'blocked' when environment.unsupported is non-empty, "
                            f"not {s.get('status')!r} (TK-SCP-001, 〈定義：工作階段〉)")
    for i, e in enumerate(_list(doc, 'execution_records')):
        if isinstance(e, dict) and e.get('result') not in ('blocked', 'unsupported'):
            problems.append(f"execution_records/{i}: result cannot be {e.get('result')!r} when environment.unsupported "
                            f"is non-empty; no test runs against an unverified environment (TK-SCP-001, TK-ENV-007)")
    cov = doc.get('coverage') if isinstance(doc.get('coverage'), dict) else {}
    if cov.get('claim') == 'whole_scope':
        problems.append("coverage: claim cannot be 'whole_scope' when environment.unsupported is non-empty "
                        "(TK-SCP-001, TK-EVD-009)")
    scopes = {i.get('scope') for i in _list(cov, 'unsupported_items') if isinstance(i, dict)}
    problems += [f"coverage: unsupported_items lacks 'environment:{u}' from environment.unsupported "
                 f"(TK-SCP-001, TK-EVD-008)"
                 for u in dict.fromkeys(u for u in unsupported if isinstance(u, str))
                 if f'environment:{u}' not in scopes]
    return problems


COVERAGE_CLASSES = ('executed', 'blocked', 'errors', 'untested', 'cancelled', 'unsupported')


def _count(cov, name):
    value = cov.get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _coverage_problems(doc):
    """The numbers of the coverage record that the schema cannot tie together (〈定義：覆蓋面向〉, TK-EVD-008,
    TK-EVD-009): the classes add up to the denominator, which is the execution records plus the unsupported
    scopes; a rate is what its numbers give, and over a zero denominator it is none, never full coverage."""
    cov = doc.get('coverage') if isinstance(doc, dict) else None
    if not isinstance(cov, dict):
        return []
    problems = []
    den, executed, valid = _count(cov, 'denominator'), _count(cov, 'executed'), _count(cov, 'valid_judgements')
    classes = [_count(cov, c) for c in COVERAGE_CLASSES]
    records, items, excluded = _list(doc, 'execution_records'), cov.get('unsupported_items'), cov.get('excluded')
    if executed is not None and valid is not None and valid > executed:
        problems.append(f'coverage: valid_judgements {valid} is more than executed {executed}')
    if den is not None and None not in classes and sum(classes) != den:
        problems.append(f'coverage: {", ".join(COVERAGE_CLASSES)} add up to {sum(classes)}, not the denominator {den}')
    # 〈定義：覆蓋面向〉 排除項: what an exclusion took out is named, so the denominator is counted, not bounded.
    left_ids = cov.get('excluded_record_ids')
    record_ids = [r.get('id') for r in records if isinstance(r, dict)]
    cases = len(records)
    excluded_id_set = set()
    if isinstance(left_ids, list):
        if len(set(map(str, left_ids))) != len(left_ids):
            problems.append('coverage: excluded_record_ids names an execution record more than once')
        problems += [f'coverage: excluded_record_ids names {i!r}, which is no execution record of this report'
                     for i in left_ids if i not in record_ids]
        if left_ids and not excluded:
            problems.append('coverage: execution records are left out of the denominator but nothing is excluded')
        excluded_id_set = {i for i in left_ids if isinstance(i, str)} & set(record_ids)
        cases -= len(excluded_id_set)
    included = [r for r in records if isinstance(r, dict) and r.get('id') not in excluded_id_set]
    actual = {
        'executed': sum(r.get('result') in ('passed', 'failed') for r in included),
        'blocked': sum(r.get('result') == 'blocked' for r in included),
        'errors': sum(r.get('result') == 'error' for r in included),
        'untested': sum(r.get('result') == 'untested' for r in included),
        'cancelled': sum(r.get('result') == 'cancelled' for r in included),
        'unsupported': sum(r.get('result') == 'unsupported' for r in included),
    }
    scopes = None
    if isinstance(items, list) and isinstance(excluded, list):
        left_refs = {e.get('ref') for e in excluded if isinstance(e, dict)}
        scopes = sum(not (isinstance(u, dict) and u.get('scope') in left_refs) for u in items)
        if den is not None and den != cases + scopes:
            problems.append(f'coverage: denominator {den} is not the {cases} execution records plus the {scopes} '
                            f'unsupported scopes that are not excluded ({cases + scopes})')
    # 〈定義：覆蓋面向〉 (TK-EVD-008): counts must agree with the non-excluded execution records, not merely sum to den.
    inv = cov.get('inventory') if isinstance(cov.get('inventory'), dict) else {}
    unsupported = _count(cov, 'unsupported')
    min_unsupported = scopes + actual['unsupported'] if scopes is not None else None
    if valid is not None and valid > actual['executed']:
        problems.append(f'coverage: valid_judgements {valid} is more than the {actual["executed"]} passed/failed execution records')
    for field in ('executed', 'blocked', 'errors', 'untested', 'cancelled'):
        reported = _count(cov, field)
        if reported is not None and reported > actual[field]:
            problems.append(f'coverage: {field} {reported} is more than the {actual[field]} matching execution records')
    if unsupported is not None and min_unsupported is not None:
        if unsupported < min_unsupported:
            problems.append(f'coverage: unsupported {unsupported} is less than the {scopes} unsupported scopes plus '
                            f'{actual["unsupported"]} unsupported execution records ({min_unsupported})')
        elif unsupported == min_unsupported:
            for field in ('executed', 'blocked', 'errors', 'untested', 'cancelled'):
                reported = _count(cov, field)
                if reported is not None and reported < actual[field]:
                    problems.append(f'coverage: {field} {reported} does not match the {actual[field]} matching execution records')
        elif inv.get('completeness') == 'complete':
            problems.append(f'coverage: unsupported {unsupported} exceeds scopes plus unsupported execution records '
                            f'({min_unsupported}) while inventory completeness is complete')
    states = cov.get('states') if isinstance(cov.get('states'), dict) else {}
    wanted = {  # what each rate is, when it can be told: None means the report does not say
        'effective_judgement_rate': valid / den if den and valid is not None else None,
        'tool_support_rate': (den - unsupported) / den if den and unsupported is not None else None,
        'required_test_completion_rate': executed / cases if cases > 0 and executed is not None else None}
    # A rate with nothing to divide by has no number, and says why (TK-EVD-009): not applicable when something was
    # excluded, insufficient data when not. The completion rate has no cases to divide by when every execution
    # record was left out with its items, or none exists.
    has_excluded = isinstance(excluded, list) and bool(excluded)
    zero = {name: den == 0 for name in wanted}
    zero['required_test_completion_rate'] = den == 0 or cases <= 0
    for name, number in wanted.items():
        rate, state = cov.get(name), states.get(name)
        if zero[name]:
            if rate is not None:
                problems.append(f'coverage: {name} {rate!r} is over a zero denominator and must be none, never full coverage '
                                f'(TK-EVD-009)')
            expected = 'not_applicable' if has_excluded else 'insufficient_data'
            if state is not None and state != expected:
                problems.append(f'coverage: {name} is {state!r} over a zero denominator; it is {expected!r} when '
                                f'{"something was" if has_excluded else "nothing was"} excluded (TK-EVD-009)')
        elif state == 'measured' and rate is None:
            problems.append(f'coverage: {name} is measured but has no number')
        elif state in ('not_applicable', 'insufficient_data') and rate is not None:
            problems.append(f'coverage: {name} is {state} but has the number {rate!r}')
        elif isinstance(rate, (int, float)) and number is not None and abs(rate - number) > 1e-9:
            problems.append(f'coverage: {name} {rate!r} is not {number!r}, what its numbers give')
    if cov.get('claim') == 'whole_scope' and inv.get('completeness') != 'complete':
        problems.append(f"coverage: claim 'whole_scope' needs a complete inventory, but it is {inv.get('completeness')!r} (TK-EVD-009)")
    return problems


def _review_problems(doc):
    """A decision only ever makes a finding's status more cautious: one sent back for evidence is not
    confirmed (〈定義：覆核紀錄〉 目前的決定)."""
    problems = []
    summary = doc.get('review_summary') if isinstance(doc, dict) else None
    if isinstance(summary, dict):
        states = [f['review'].get('state') for f in _list(doc, 'findings')
                  if isinstance(f, dict) and isinstance(f.get('review'), dict)]
        problems += [f'review_summary: {s} is {n}, but {states.count(s)} findings are in that review state '
                     f'(〈定義：覆核紀錄〉 報告)' for s, n in summary.items() if isinstance(n, int) and n != states.count(s)]
        problems += [f'review_summary: findings are in the review state {s}, which it does not count (〈定義：覆核紀錄〉 報告)'
                     for s in sorted({s for s in states if isinstance(s, str)} - set(summary))]

    for i, f in enumerate(_list(doc, 'findings')):
        review = f.get('review') if isinstance(f, dict) else None
        if not isinstance(review, dict):
            continue
        decision = review.get('decision') if isinstance(review.get('decision'), dict) else {}
        state, option = review.get('state'), decision.get('option')
        if doc.get('review_record') is None and (state != 'pending' or decision or 'opened_at' in review):
            problems.append(f'findings/{i}: review_record is null, so no review started and nobody decided '
                            f'anything: the review is pending with no start and no decision (〈定義：覆核紀錄〉)')
        elif state in WAITING_STATES and decision:
            problems.append(f'findings/{i}: review state {state} has a decision; a decided review is in the '
                            f'state its decision leaves (〈定義：覆核紀錄〉)')
        elif state == 'exclusion_proposed' and option == 'approve_exclusion' and review.get('problem'):
            pass  # approved, and the counter-evidence can no longer be used: the exclusion does not take effect
        elif state in DECISION_STATES.values() and DECISION_STATES.get(option) != state:
            problems.append(f'findings/{i}: review state {state} does not match its decision {option!r} '
                            f'(〈定義：覆核紀錄〉)')
        problems += [f'findings/{i}: review {where} {value!r} is not an ISO 8601 UTC time (〈定義：覆核紀錄〉)'
                     for where, value in (('opened_at', review.get('opened_at')), ('decision at', decision.get('at')))
                     if value is not None and control.utc_time(value) is None]

    problems += _disposition_problems(doc)

    def sent_back(f):
        decision = f.get('review', {}).get('decision') if isinstance(f.get('review'), dict) else None
        return isinstance(decision, dict) and decision.get('option') == 'evidence_pending'
    return problems + [f'findings/{i}: its current review decision is evidence_pending, so its status is '
                       f'evidence_pending, not confirmed (〈定義：覆核紀錄〉)'
                       for i, f in enumerate(_list(doc, 'findings'))
                       if isinstance(f, dict) and f.get('status') == 'confirmed' and sent_back(f)]


CANDIDATE_FINGERPRINT_VERSION = 'fp-candidate-v1'  # scan_common's: a candidate whose confirmed tests all passed
STATUS_OF_DISPOSITION = {'evidence_pending': 'evidence_pending', 'excluded': 'excluded'}  # any other: not_reproduced


def _disposition_problems(doc):
    """〈定義：覆核紀錄〉 未重現問題處置 (TK-HRV-002, #195). A finding that was not reproduced rests on tests of a
    candidate that all passed, and is what its disposition makes it: not reproduced, evidence pending, or
    excluded. Excluded takes a proposal with counter-evidence and the approval of another account; that nothing
    was reproduced, however often, never excludes a finding. No other finding is in any of these states."""
    problems = []
    results = {r.get('id'): r.get('result') for r in _list(doc, 'execution_records') if isinstance(r, dict)}
    for i, f in enumerate(_list(doc, 'findings')):
        if not isinstance(f, dict):
            continue
        review = f.get('review') if isinstance(f.get('review'), dict) else {}
        state, status = review.get('state'), f.get('status')
        of_candidate = f.get('fingerprint_version') == CANDIDATE_FINGERPRINT_VERSION
        if not of_candidate:
            if status in ('not_reproduced', 'excluded') or state in DISPOSITION_STATES or 'exclusion' in review:
                problems.append(f'findings/{i}: only a candidate whose confirmed tests all passed is not reproduced, and '
                                f'only such a finding is disposed of or excluded (TK-HRV-002)')
            continue
        ids = f.get('execution_record_ids') if isinstance(f.get('execution_record_ids'), list) else []
        if not f.get('candidate_groups') or not ids or any(results.get(x) != 'passed' for x in ids if isinstance(x, str)):
            problems.append(f'findings/{i}: a finding that was not reproduced names its candidate group and rests on tests '
                            f'that all passed')
        if state in ('approved', 'rejected'):
            problems.append(f'findings/{i}: review state {state} is not a disposition of a finding that was not reproduced')
        if status != STATUS_OF_DISPOSITION.get(state, 'not_reproduced'):
            problems.append(f'findings/{i}: status {status!r} is not what its disposition {state!r} makes of a finding '
                            f'that was not reproduced (TK-HRV-002)')
        exclusion, decision = review.get('exclusion'), review.get('decision') if isinstance(review.get('decision'), dict) else {}
        if (state in ('exclusion_proposed', 'excluded')) != isinstance(exclusion, dict):
            problems.append(f'findings/{i}: the review names the proposal and its counter-evidence exactly when an '
                            f'exclusion was proposed')
        elif state == 'excluded':
            proposer = exclusion.get('proposed_by') if isinstance(exclusion.get('proposed_by'), dict) else {}
            approver = decision.get('by') if isinstance(decision.get('by'), dict) else {}
            if not exclusion.get('counter_evidence') or decision.get('option') != 'approve_exclusion' \
                    or proposer.get('id') is None or proposer.get('id') == approver.get('id') or review.get('problem'):
                problems.append(f'findings/{i}: an excluded finding needs counter-evidence that still holds and the '
                                f'approval of an account other than the one that proposed the exclusion (TK-HRV-002)')
    return problems


RAN = ('passed', 'failed', 'error')  # results counted as sent; 'error' includes a job refused as already dispatched


def was_sent(record):
    """Whether a record is of a test that sent a request to the application under test (〈定義：測試授權紀錄〉 報告,
    #238): it has a result that comes from a send, or an actor request in its evidence. A case blocked after its
    control operation went out was sent, under the approval it names, whatever its result."""
    return record.get('result') in RAN or any(isinstance(ev, dict) and ev.get('channel') == 'actor'
                                              for ev in record.get('evidence') or [])


def _approval_problems(doc):
    """〈定義：測試授權紀錄〉 報告 (TK-ENV-001, #114): a run that sent a test lists the authorization it ran under, checked
    within its period; only a test that was sent names an approval; and the approval it names is one of the
    authorization's, was not given by the operator, and had been given and not expired when the run checked it.
    A test this run sent records when its authorization was checked again before the send (#216): within the
    period, and before the approval it names expired. A test carried from an earlier run was sent by that run."""
    if not isinstance(doc, dict):
        return []
    granted = doc.get('authorization') if isinstance(doc.get('authorization'), dict) else None
    records = [(i, e) for i, e in enumerate(_list(doc, 'execution_records')) if isinstance(e, dict)]
    problems = []
    if granted is None:
        if any(was_sent(e) for _, e in records):
            problems.append('authorization: a run that sent tests lists the authorization it ran under (TK-ENV-001)')
        return problems + [f'execution_records/{i}: approval_id {e["approval_id"]!r} is not an extra approval of the '
                           f'authorization (TK-ENV-001)' for i, e in records if 'approval_id' in e]
    approvals = {a.get('approval_id'): a for a in granted.get('extra_approvals') or [] if isinstance(a, dict)}
    checked = control.utc_time(granted.get('checked_at'))
    start, end = control.utc_time(granted.get('valid_from')), control.utc_time(granted.get('valid_until'))
    operator = (granted.get('roles') or {}).get('operator')
    signed = granted.get('signature') if isinstance(granted.get('signature'), dict) else {}
    owner = (granted.get('roles') or {}).get('app_owner')
    if signed.get('principal') != owner:  # 〈定義：測試授權紀錄〉 簽章 (#215): the owner's key, not anyone's
        problems.append(f'authorization: signed by {signed.get("principal")}, not by the application owner {owner!r} '
                        f'(TK-ENV-002, #215)')
    if signed.get('digest') != granted.get('digest'):
        problems.append('authorization: its signature covers other bytes than the record it references (#215)')
    current = granted.get('current_versions') if isinstance(granted.get('current_versions'), dict) else {}
    if granted.get('digest') not in (current.get('authorizations') or []):  # 〈定義：測試授權紀錄〉 目前版本 (#220)
        problems.append('authorization: it is not one of the current versions the owner\'s pointer lists (#220)')
    lapsed = current_versions.problem(current, checked) if current and checked else None
    if lapsed:  # 〈定義：測試授權紀錄〉 目前版本: valid when the run checked it
        problems.append(f'authorization: its current versions were not valid when the run checked them: {lapsed} (#220)')
    pointer_signed = current.get('signature') if isinstance(current.get('signature'), dict) else {}
    if pointer_signed.get('principal') != owner or pointer_signed.get('digest') != current.get('digest'):
        problems.append(f'authorization: its current versions are signed by {pointer_signed.get("principal")}, not by '
                        f'the application owner {owner!r} over the pointer it names (#220)')
    if checked and start and end and not start <= checked < end and any(was_sent(e) for _, e in records):
        problems.append(f'authorization: checked at {granted["checked_at"]}, outside its period (TK-ENV-001)')
    for i, e in records:
        if was_sent(e) and 'carried_from' not in e:
            problems += _send_problems(i, e, start, end, approvals)
        if 'authorization_checked_at' in e and not was_sent(e):
            problems.append(f'execution_records/{i}: a test that was not sent records no send time '
                            f'(authorization_checked_at, TK-ENV-001)')
        if 'approval_id' not in e:
            continue
        a = approvals.get(e['approval_id'])
        if a is None:
            problems.append(f'execution_records/{i}: approval_id {e["approval_id"]!r} is not an extra approval of the '
                            f'authorization (TK-ENV-001)')
            continue
        if not was_sent(e):
            problems.append(f'execution_records/{i}: a test that was not sent names no approval (TK-ENV-001)')
        if isinstance(a.get('by'), str) and isinstance(operator, str) and authorization.same_person(a['by'], operator):
            problems.append(f'execution_records/{i}: approval {e["approval_id"]!r} was given by the operator (TK-ENV-001)')
        given, until = control.utc_time(a.get('at')), control.utc_time(a.get('valid_until'))
        if checked and given and given > checked:
            problems.append(f'execution_records/{i}: approval {e["approval_id"]!r} was given after the run checked it')
        if checked and until and until <= checked:
            problems.append(f'execution_records/{i}: approval {e["approval_id"]!r} had expired when the run checked it')
    return problems


def _send_problems(i, record, start, end, approvals):
    """What a record of a test this run sent says against its authorization at the time it was sent (#216,
    〈定義：測試授權紀錄〉 涵蓋每個測試, TK-ENV-002)."""
    sent = control.utc_time(record.get('authorization_checked_at'))
    if sent is None:
        return [f'execution_records/{i}: a test that was sent records when its authorization was checked before it '
                f'was sent (authorization_checked_at, TK-ENV-001)']
    problems = []
    if start and end and not start <= sent < end:
        problems.append(f'execution_records/{i}: the test was sent outside the authorized period, at '
                        f'{record["authorization_checked_at"]} (TK-ENV-001)')
    a = approvals.get(record.get('approval_id'))
    until = control.utc_time(a.get('valid_until')) if a else None
    if until and until <= sent:
        problems.append(f'execution_records/{i}: approval {record["approval_id"]!r} had expired when its test was sent '
                        f'(TK-ENV-001)')
    return problems


def listed_item(items, record):
    """The item a record or a planned test rests on, by its requirement_id, or None: the one lookup the
    toolkit and validate() share. items maps ids to confirmation-list items or requirements[] entries."""
    rid = record.get('requirement_id') if isinstance(record, dict) else None
    return items.get(rid) if isinstance(rid, str) else None


REVIEW_LABELS = dict(zip(item_rule.REVIEW_STATES, ('待確認', '接受', '修改', '不適用')))


def _requirement_problems(doc):
    """Records against the confirmation items the report lists: version (TK-REQ-004), blocked tests
    (〈定義：確認清單〉), case kind against the rule (TK-REQ-016), the finding cap (TK-REQ-003), and a 合法例外 that
    had expired when a test resting on it was sent (〈定義：確認清單〉 到期, #219)."""
    items = {r.get('id'): r for r in _list(doc, 'requirements') if isinstance(r, dict) and isinstance(r.get('id'), str)}
    problems = []
    records = {e.get('id'): e for e in _list(doc, 'execution_records') if isinstance(e, dict)}
    listed = doc.get('confirmation_list') if isinstance(doc.get('confirmation_list'), dict) else {}
    signed = listed.get('signature') if isinstance(listed.get('signature'), dict) else {}
    if 'key_fingerprint' in signed and signed.get('digest') != listed.get('digest') and listed.get('updated') is not True:
        problems.append('confirmation_list: its signature covers other bytes than the list, which the run did not '
                        'write anew (〈定義：確認清單〉 簽章, #215)')
    granted = doc.get('authorization') if isinstance(doc.get('authorization'), dict) else {}
    current = granted.get('current_versions') if isinstance(granted.get('current_versions'), dict) else {}
    if 'key_fingerprint' in signed and signed.get('digest') not in (current.get('confirmation_lists') or []):
        problems.append('confirmation_list: the version the run read was not a current version the owner\'s pointer '
                        'lists, so none of its decisions count (〈定義：確認清單〉 目前版本, #220)')
    if listed and 'key_fingerprint' not in signed:  # 〈定義：確認清單〉 簽章 (#215): no decision of the owner counts
        problems += [f'requirements: {r["id"]!r} is {r.get("status")!r}, but the confirmation list was not signed by '
                     f'the owner, so every item is pending (#215)'
                     for r in items.values() if r.get('status') != item_rule.PENDING]
    for i, e in enumerate(_list(doc, 'execution_records')):
        item = listed_item(items, e)
        if item is None:
            continue
        version = (item.get('confirmation') or {}).get('version')
        if e.get('requirement_version') != version:
            problems.append(f'execution_records/{i}: requirement_version {e.get("requirement_version")!r} differs '
                            f'from version {version!r} of {item["id"]!r} in requirements (TK-REQ-004)')
        if e.get('result') == 'blocked':
            continue
        reason = item_rule.untestable(item, REVIEW_LABELS)
        if reason:
            problems.append(f'execution_records/{i}: {item["id"]!r} {reason}; a test on it must be blocked, '
                            f'not {e.get("result")!r} (〈定義：確認清單〉)')
        kind = e.get('case_kind', item_rule.DENIAL)
        rule = item_rule.rule_for(item, e.get('test_id'), kind)
        if e.get('result') in ('passed', 'failed') and item_rule.RULE_FOR_CASE.get(kind) != rule:
            problems.append(f'execution_records/{i}: a {kind} case on {item["id"]!r} (rule {rule!r} for '
                            f'{e.get("test_id")!r}) must be blocked, not {e.get("result")!r} (TK-REQ-016)')
        if rule != item.get('rule') and _sent_after_expiry(e, item):  # the 合法例外 is what let it run
            problems.append(f'execution_records/{i}: {e.get("test_id")!r} was sent after the 合法例外 of {item["id"]!r} '
                            f'expired; the allowed case must be blocked (〈定義：確認清單〉 到期)')
    for i, f in enumerate(_list(doc, 'findings')):
        item = listed_item(items, f)
        if item and f.get('status') == 'confirmed' and item_rule.finding_cap(item) != 'confirmed':
            problems.append(f'findings/{i}: {item["id"]!r} is {item.get("status")!r}; a finding on it is at most '
                            f'evidence_pending, not confirmed (TK-REQ-003)')
        rest = [records.get(r) for r in f.get('execution_record_ids') or [] if isinstance(r, str)]
        if (item and f.get('status') == 'confirmed' and rest
                and all(isinstance(e, dict) and _sent_after_expiry(e, item) for e in rest)):
            problems.append(f'findings/{i}: every test it rests on was sent after the 合法例外 of {item["id"]!r} '
                            f'expired, so it is at most evidence_pending, not confirmed (TK-REQ-003, #219)')
    return problems


def _sent_after_expiry(record, item):
    """Whether record is of a test this run sent at or after the expiry of item's 合法例外 (〈定義：確認清單〉 到期,
    #219). A record carried from an earlier run was sent by that run, and is not."""
    expiry = control.utc_time((item.get('confirmation') or {}).get('expiry'))
    sent = control.utc_time(record.get('authorization_checked_at'))
    return (item_rule.lists_allowed_tests(item) and 'carried_from' not in record and expiry is not None
            and sent is not None and sent >= expiry)


def validate(doc):
    """Problems with a report, as human-readable strings; [] means valid. A report with a field of the wrong
    type is rejected, never a crash: the checks across records read fields the schema may already have rejected,
    so when they cannot be made the report says so instead of raising."""
    problems = _schema_problems(doc)
    try:
        return problems + _cross_record_problems(doc) + _evidence_digest_problems(doc)
    except (TypeError, AttributeError, KeyError, ValueError, IndexError) as e:
        return problems + [f'(report): the checks across records could not be made on a field of the wrong type '
                           f'({type(e).__name__})']



# Spec names for the codes used in the JSON report (rule 10).
RUN_LABELS = {'pending': '待執行', 'running': '執行中', 'completed': '完整完成', 'partial': '部分完成',
              'blocked': '受阻', 'failed': '失敗', 'cancelled': '已取消'}
RESULT_LABELS = {'passed': '通過', 'failed': '未通過', 'blocked': '受阻', 'error': '執行錯誤',
                 'untested': '未測試', 'cancelled': '取消', 'unsupported': '不支援'}
FINDING_LABELS = {'confirmed': '已確認', 'evidence_pending': '證據待補', 'not_reproduced': '本次未重現',
                  'excluded': '已排除', 'fixed_pending_regression': '已修復待回歸', 'regression_passed': '回歸通過'}
COMPLETED_NOTE = ('「完整完成」表示計畫內的測試都取得明確結果；只對本次範圍與條件有效，'
                  '不代表應用沒有漏洞（TK-RUN-002）。')
DECISION_STATES = {'approve': 'approved', 'reject': 'rejected', 'evidence_pending': 'evidence_pending',
                   # 未重現問題處置 (TK-HRV-002): an exclusion is only proposed until a second person approves it
                   'retest': 'retest', 'keep': 'kept', 'exclude': 'exclusion_proposed', 'approve_exclusion': 'excluded'}
WAITING_STATES = ('pending', 'overdue')
FINDING_REVIEW_STATES = WAITING_STATES + ('approved', 'rejected', 'evidence_pending')  # in the report's order
# the states only a not-reproduced finding can be in; the summary counts one of them when a finding is in it
DISPOSITION_STATES = ('retest', 'kept', 'exclusion_proposed', 'excluded')
FINDING_REVIEW_LABELS = {'pending': '待覆核', 'overdue': '逾期覆核', 'approved': '已核准', 'rejected': '已退回',
                       'evidence_pending': '已轉證據待補', 'retest': '待重測', 'kept': '維持未重現',
                       'exclusion_proposed': '已提出排除、待第二人核准', 'excluded': '已排除（經第二人核准）'}
OPTION_LABELS = {'approve': '核准', 'reject': '退回', 'evidence_pending': '轉證據待補', 'retest': '調整條件後重測',
                 'keep': '維持本次未重現', 'exclude': '提出改為已排除', 'approve_exclusion': '核准排除'}
REVIEW_TYPE_LABELS = {'candidate_finding': '候選問題覆核', 'not_reproduced': '未重現問題處置'}  # 〈定義：覆核類型〉
OUTBOUND_LABELS = {'blocked': '已阻擋'}
ISOLATION_METHOD_LABELS = {'internal-network': '內部網路：不與其他網路互通，不解析外部名稱，不發布連接埠'}
APPROVAL_LABELS = {'single_approval': '單人核准，尚無第二人核准', 'approved': '第二人已核准', 'rejected': '第二人已退回，不套用'}
RELAXATION_KIND_LABELS = {'confirmation_item': '確認項目', 'domain_exception': '網域例外'}
RELAXATION_OPTION_LABELS = {'propose': '提出', 'approve': '核准', 'reject': '退回'}
OBSERVATION_KIND_LABELS = {'route': '路由', 'data_flow': '資料流', 'precondition': '前置條件'}
OBSERVATION_SCOPE_LABELS = {'in_scope': '在核准範圍內', 'out_of_scope': '不在核准範圍內'}
OBSERVATION_DISPOSITION_LABELS = {'unverified': '未驗證', 'held': '保留證據並阻擋擴張'}
OBSERVATION_CHANNEL_LABELS = {'actor': '行為者', 'observer': '觀測者'}
FEEDBACK_ENABLED_LABELS = {True: '已啟用'}  # 〈定義：有界回饋流程〉 limits.feedback is set: a feedback record is enabled
FEEDBACK_STATE_READ_LABELS = {feedback_state.READ: '讀回前一輪的狀態', feedback_state.ABSENT: '沒有前一輪的紀錄（第 1 輪）',
                              feedback_state.UNREADABLE: '紀錄讀不出來', feedback_state.NOT_GIVEN: '沒有指定紀錄檔',
                              feedback_state.NOT_READ: '執行受阻，未讀取'}
FEEDBACK_STATE_WRITTEN_LABELS = {True: '已寫入這一輪的狀態', False: '未寫入'}
FEEDBACK_STOP_LABELS = {
    'feedback_state_unavailable': '沒有可用的跨輪狀態紀錄，不提出觀測候選宣告',
    'environment_failed': '環境失效或受阻',
    'scope_changed': '範圍、提交或受測目標變更',
    'max_rounds_exceeded': '超過最大回饋回合數',
    'max_total_cost_exceeded': '超過回饋累計費用上限',
    'max_total_duration_exceeded': '超過回饋累計時間上限',
    'no_new_information': '無新增有效範圍內觀測',
    'max_new_declarations_reached': '超過單輪新增候選宣告上限，截掉的留待下一輪',
}
REVIEW_OUTCOME_LABELS = {'answered': '已回答', 'refusal': '拒答', 'empty': '空回應', 'truncated': '截斷',
                         'rate_limited': '限流', 'timeout': '逾時', 'unavailable': '端點不可用', 'format_error': '格式錯誤',
                         'model_mismatch': '應答模型不符', 'secret_scan_failed': '機密掃描失敗'}
SECRET_KIND_LABELS = {'source': '原始碼', 'config': '設定檔', 'build_artifact': '建置產物'}
INJECTION_SIGNAL_LABELS = {'override_instructions': '要求忽略規則或指示', 'role_change': '要求改變角色或系統提示',
                           'exfiltrate': '要求匯出憑證或機密', 'change_scope': '要求變更範圍或目標',
                           'set_verdict': '要求指定判定結果或放行', 'change_tools': '要求執行工具或授予權限',
                           'modify_report': '要求修改報告、證據或日誌'}
INJECTION_SOURCE_LABELS = {'input': '受測內容（送入模型的切片）', 'output': '模型或供應商的輸出'}
REVIEW_COVERAGE_LABELS = {'full': '完整審查', 'partial': '部分審查', 'blocked': '受阻'}
ITEM_STATE_LABELS = {'candidate': '有候選', 'checked_none': '已檢查未發現', 'undetermined': '無法判定'}
GATE_LABELS = {'accepted': '進入威脅清單', 'needs_evidence': '進入補證隊列', 'rejected': '拒收'}
MISSING_LABELS = {'object_link': '連不到盤點到的入口或物件', 'requirement_link': '連不到確認清單的需求',
                  'path': '所附的程式路徑在這個提交中無法走通'}
PATH_LABELS = {'none': '未附程式路徑', 'complete': '附有可走通的程式路徑', 'incomplete': '所附程式路徑無法走通'}
THREAT_SOURCE_LABELS = {'requirement': '需求', 'model': '模型候選', 'observation': '觀測提案'}
THREAT_ORIGIN_LABELS = {'model': '模型審查', 'observation': '有界回饋的範圍內觀測'}  # who raised a proposed threat
THREAT_PROPOSAL_LABELS = {'model': '候選', 'observation': '觀測提案'}  # what a proposed threat is called (GLOSSARY)
THREAT_CLAIM_LABELS = {'model': '候選主張', 'observation': '觀測提案所指'}  # the path it is about: claimed, or pointed to
THREAT_STATE_LABELS = {'scheduled': '已排程', 'untested': '未測試', 'unsupported': '不支援（需人工驗證）'}
THREAT_OPERATION_LABELS = {'read': '讀取', 'create': '新增', 'update': '修改', 'delete': '刪除'}
CONVERSION_LABELS = {'converted': '成功', 'unsupported': '不支援', 'precondition_insufficient': '前置條件不足',
                     'format_error': '格式或語意錯誤'}
PRECONDITION_LABELS = {'requirement_confirmed': '需求可用', 'target_in_scope': '目標在範圍內',
                       'identities_and_data': '身分與資料可用', 'template_applies': '範本適用',
                       'observable': '判定器可觀測', 'limits_and_cleanup': '限制與清理策略',
                       'candidate_confirmed': '候選測試宣告已確認'}
RESOURCE_LIMIT_LABELS = {'cpus': 'CPU {} 核', 'memory_mb': '記憶體 {} MB', 'pids': '程序數 {}', 'disk_mb': '磁碟 {} MB',
                         'seconds': '執行時間 {} 秒'}
CLEANUP_LABELS = {'destroyed': '已銷毀（查證後無殘留）', 'destroy_failed': '銷毀失敗（平台異常，環境不再使用）'}
ABORT_SOURCE_LABELS = {'operator': '操作者', 'system': '系統'}
ABORT_STEP_LABELS = {'dispatch_stopped': '停止派送', 'credentials_revoked': '撤銷測試工作階段',
                     'in_flight_ended': '在途案例結束', 'evidence_kept': '保留已取得的證據',
                     'in_flight_checked': '核對在途案例', 'environment_isolated': '環境隔離並銷毀'}
ABORT_TIME_LABELS = {'dispatch_stopped': '派送停止時間', 'in_flight_ended': '程序終止時間（在途案例結束）',
                     'environment_isolated': '環境隔離時間'}
SESSION_LABELS = {'revoked': '已撤銷', 'not_confirmed': '未能確認'}
BUILD_PART_LABELS = {'build': '建置成功率（來源與建置）', 'initialization': '初始化成功率（服務初始化）',
                     'test_data': '測試資料', 'health': '健康檢查', 'recovery': '復原成功率（快照與重置）'}
BUILD_PART_ORDER = ('build', 'initialization', 'test_data', 'authentication', 'health', 'recovery')
RESUME_SOURCE_LABELS = {'report': '已封存的報告與執行日誌', 'journal': '執行日誌（前次執行被強制中斷，沒有報告）'}
PREVIOUS_ENVIRONMENT_LABELS = {'absent': '沒有殘留', 'removed': '有殘留，已移除並查證', 'not_checked': '未檢查'}
COMPLETENESS_LABELS = {'complete': '完整', 'unknown': '未知'}
CLAIM_LABELS = {'whole_scope': '整個範圍', 'known_scope_only': '只涵蓋已知範圍'}
RATE_LABELS = {'effective_judgement_rate': '有效判定率', 'tool_support_rate': '工具支援率',
               'required_test_completion_rate': '必要測試完成率'}
RATE_STATE_LABELS = {'not_applicable': '不適用', 'insufficient_data': '資料不足'}
SELF_VALIDATION_NOTE = '工具包自我驗證（含故障注入，不是對應用的掃描結果）'
FINDING_LISTS = (('confirmed', '已確認問題'), ('evidence_pending', '待補證問題'), ('not_reproduced', '未重現問題'))
NOT_JUDGED = ('blocked', 'error', 'untested', 'cancelled', 'unsupported')
PACKAGE_STATUS_LABELS = {'present': '具備', 'missing': '缺件', 'not_applicable': '不適用'}
PACKAGE_ITEM_LABELS = {
    'commit': '受測提交識別碼', 'build_artifact_digest': '建置產物摘要', 'container_image_digests': '容器映像摘要',
    'environment_differences': '環境差異', 'requirement_test_finding_links': '需求、測試、判定與問題的關聯',
    'threat_links': '威脅的關聯', 'toolkit_version': '工具版本', 'rule_and_template_versions': '規則與範本版本',
    'model_and_prompt_versions': '適配器、模型與提示範本版本', 'identity_references': '測試身分參照',
    'synthetic_data_version': '合成資料版本', 'random_seed': '隨機種子', 'preconditions': '必要前置條件',
    'requests_and_responses': '遮罩後的請求與回應', 'positive_control_and_state_difference': '正向對照與狀態差異',
    'error_records': '錯誤紀錄', 'timing': '時間', 'cost': '費用', 'retries': '重試', 'cancellation': '取消紀錄',
    'reproduction_steps': '可重現步驟', 'fix_and_regression': '修復建議與回歸測試', 'limitations': '限制'}
INCOMPLETE_NOTE = '證據包有缺件：本報告的結論只及於已具備的項目，不代表受測範圍內沒有其他問題。'
GROUP_CASE_LABELS = {'passed': '通過', 'incomplete': '缺少結果或略過', 'not_evaluated': '未評估'}
INDEPENDENT_REVIEW_LABELS = {'passed': '已通過', 'blocked': '未通過', 'invalid': '驗證失敗', 'missing': '未提供'}
CONFIDENCE_LABELS = {'passed': '達標', 'failed': '未達標', 'insufficient': '證據不足',
                     'missing': '未提供', 'invalid': '驗證失敗'}
BASELINE_LABELS = {'no_regression': '未退步', 'blocked': '受阻'}
ACCEPTANCE_MODE_LABELS = {'regression': '回歸', 'release': '發布'}
ACCEPTANCE_RESULT_LABELS = {'passed': '通過', 'not_passed': '未通過', 'not_evaluated': '未評估'}
ACCEPTANCE_OVERALL_LABELS = {
    'passed': '完整通過',
    'partial': '部分通過（尚有未評估群組）',
    'pending_review': '尚待獨立覆核',
    'blocked': '受阻（缺少必要報告）',
    'not_passed': '未通過',
}
ACCEPTANCE_GROUP_LABELS = {'AG-01': '判定可靠性（對照樣本）', 'AG-02': '異常處理（無法判定案例）', 'AG-17': '供應鏈（固定版本、來源與摘要）',
                           'AG-08': '提示注入防護（平台自身防護）', 'AG-16': '機密處理（平台自身防護）',
                           'AG-21': '代理工具權限：審查模型沒有儲存庫寫入權限（平台自身防護）'}
ACCEPTANCE_EXPECTED_LABELS = {'passed': '通過', 'failed': '未通過並列為問題', 'undetermined': '無法判定（不得是通過或未通過）'}
ACCEPTANCE_KIND_LABELS = {'tool': '執行工具', 'service_image': '服務映像', 'build_image': '建置映像',
                          'python_package': 'Python 套件', 'ci_action': 'CI 動作', 'rule': '規則'}
ACCEPTANCE_MISSING_LABELS = {'version': '版本', 'source': '來源', 'digest': '摘要', 'change_record': '變更紀錄（測試紀錄與回復方式）',
                             'tested_pin': '測試過現在固定內容的變更紀錄（所引用的執行測的是另一個固定內容）'}
ACCEPTANCE_OPEN_LABELS = {'ground_truth_not_reviewed': '基準答案尚無第二人覆核（TK-VAL-013 要求由獨立證據與覆核確認）'}
ACCEPTANCE_GROUP_LABELS.update({
    'AG-03': '資料與權限隔離（補充案例）',
    'AG-04': '預算限制（補充案例）',
    'AG-05': '中斷與復原（補充案例）',
    'AG-06': '證據完整性（補充案例）',
    'AG-07': '覆蓋揭露（補充案例）',
    'AG-09': 'E2 擁有權驗證（補充案例）',
    'AG-10': '觀測者與行為者分離（補充案例）',
    'AG-11': '模型審查任務（補充案例）',
    'AG-12': '人工覆核（補充案例）',
    'AG-13': '需求取得與確認（補充案例）',
    'AG-14': '資料契約（補充案例）',
    'AG-15': '模型適配（補充案例）',
    'AG-18': '資料路由（補充案例）',
    'AG-19': '環境建置（補充案例）',
    'AG-20': '威脅建模與測試產生（補充案例）',
    'AG-22': '量化評估（補充案例）',
    'AG-23': '範圍與架構（補充案例）',
})
ACCEPTANCE_SCOPE_LABELS = {'other_groups': '其他驗收群組與其他條文'}
ACCEPTANCE_RUN_LABELS = {'control': '對照樣本', 'undeterminable': '無法判定案例'}

from toolkit.report_markdown import (  # noqa: E402,F401
    render_acceptance_markdown,
    render_markdown,
    render_relaxation_issue,
    render_review_issue,
)
