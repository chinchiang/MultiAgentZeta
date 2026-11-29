"""Report contract of a scan run: validate(report) and render_markdown(report).

The JSON report is the native format (TK-EVD-003); its structure is the versioned
JSON Schema in schemas/report-v1.json. validate() also checks the conditions that
span records, which JSON Schema cannot express.
"""
import hashlib
import json
import re
from pathlib import Path

import jsonschema

from toolkit import control, item_rule, policy

SCHEMA = json.loads((Path(__file__).parent / 'schemas' / 'report-v1.json').read_text(encoding='utf-8'))


def _schema_problems(doc):
    validator = jsonschema.Draft202012Validator(SCHEMA)
    return [f'{"/".join(map(str, e.absolute_path)) or "(report)"}: {e.message}' for e in validator.iter_errors(doc)]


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
            + _resume_problems(doc) + _relaxation_problems(doc) + _threat_problems(doc) + _model_review_problems(doc)
            + _observation_problems(doc)
            + _package_problems(doc))


# TK-DAT-009: what every evidence reference carries besides the evidence itself.
EVIDENCE_TYPES = {'actor': 'request_response', 'observer': 'observation'}  # by the channel it was obtained through
EVIDENCE_SOURCES = {'actor': "the application's API, as the identity named", 'observer': 'the database, as the read-only observer role'}
EVIDENCE_ACCESS = 'restricted'  # evidence may hold test data and paths: it is not for general distribution
REFERENCE_FIELDS = ('digest', 'type', 'captured_at', 'source', 'access_level')


def evidence_digest(evidence):
    """The content digest of one piece of evidence (TK-DAT-009): over everything but its id and the digest
    itself. It helps to notice that bytes changed; it proves nothing about where the evidence came from."""
    content = {k: v for k, v in evidence.items() if k not in ('id', 'digest')}
    return 'sha256:' + hashlib.sha256(json.dumps(content, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def evidence_reference(evidence, captured_at):
    """The evidence with the fields of its reference (TK-DAT-009): type, capture time, source, access level and,
    last, the digest of all of it."""
    channel = evidence['channel']
    ref = {**evidence, 'type': EVIDENCE_TYPES[channel], 'captured_at': captured_at, 'source': EVIDENCE_SOURCES[channel],
           'access_level': EVIDENCE_ACCESS}
    return {**ref, 'digest': evidence_digest(ref)}


def changed_evidence(doc):
    """The ids of the evidence whose content no longer matches its digest (TK-DAT-009)."""
    return [ev.get('id') for e in _list(doc, 'execution_records') if isinstance(e, dict)
            for ev in e.get('evidence') or [] if isinstance(ev, dict) and ev.get('digest') != evidence_digest(ev)]


def _texts(value):
    return isinstance(value, str) and bool(value.strip())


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
        none('build_artifact_digest', 'no build is run in this version; the source is the one the BuildRecipe pins'),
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
        none('cost', 'no model provider is called in this version: nothing is billed'),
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
    return problems


def _model_review_problems(doc):
    """〈定義：模型審查的最小路徑〉: the stage is completed exactly when the report has a model review; the
    refusals are counted; a candidate enters the threat list exactly when the gate accepted it; a threat keeps
    extraction and model apart (TK-DAT-007): one from the model names no extracted entry, one from the
    requirements names no candidate; a task without a usable answer never leaves the run completed (TK-MOD-006)."""
    if not isinstance(doc, dict) or 'model_review' not in doc:
        return []
    reviewed = doc['model_review'] if isinstance(doc['model_review'], dict) else None
    problems = []
    stage = next((s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict) and s.get('stage') == 'model_review'), None)
    if stage is not None and (stage == 'completed') != (reviewed is not None):
        problems.append('stages: model_review is completed exactly when the report has a model review')
    found = [t for t in _list(doc, 'threats') if isinstance(t, dict)]
    for t in found:
        from_model = t.get('source') == 'model'
        if from_model and (t.get('entries') or t.get('state') == 'scheduled' or not t.get('candidate_id')):
            problems.append(f'threats: {t.get("threat_id")!r} is from the model: it names its candidate, no extracted entry, and is not scheduled')
        if not from_model and ('candidate_id' in t or 'checklist_item' in t):
            problems.append(f'threats: {t.get("threat_id")!r} is from the requirements and carries model fields')
    candidates = [c for c in (reviewed or {}).get('candidates') or [] if isinstance(c, dict)]
    grouped = [g for g in (reviewed or {}).get('groups') or [] if isinstance(g, dict)]
    members = lambda g: sorted(str(m.get('candidate_id')) for m in g.get('members') or [] if isinstance(m, dict))  # noqa: E731
    accepted = sorted((str(g.get('group_id')), members(g)) for g in grouped if g.get('status') == 'accepted')
    if accepted != sorted((str(t.get('group_id')), sorted(map(str, t.get('candidate_ids') or [])))
                          for t in found if t.get('source') == 'model'):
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
    for t in tasks:
        sent = (t.get('secrets') or {}).get('sent')
        if (t.get('outcome') == 'secret_scan_failed' and sent and not str(t.get('detail') or '').startswith('the answer was not used')) \
                or (sent is False and t.get('outcome') != 'secret_scan_failed'):
            problems.append(f'model_review: task {t.get("task_id")!r} was not sent exactly when its secret scan failed before sending (TK-SEC-002)')
    listed_unsent = sorted(str(x) for x in (reviewed.get('secrets') or {}).get('not_sent') or [])
    if listed_unsent != sorted(str(t.get('task_id')) for t in tasks if (t.get('secrets') or {}).get('sent') is False):
        problems.append('model_review: secrets.not_sent is not the tasks that were not sent')
    # TK-PIJ-005: a candidate traces back to the task that produced it: the same adapter, bundle and input
    by_task = {t.get('task_id'): t for t in tasks}
    for c in candidates:
        t = by_task.get(c.get('task_id')) or {}
        if any(c.get(k) != t.get(k) for k in ('adapter_id', 'family', 'bundle_version', 'input_digest')):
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
        if sorted(t.get('declarations') or []) != mine:
            problems.append(f'threats: the declarations of {t.get("threat_id")!r} are not its converted denial declarations')
        problems += [f'threats: declaration {d!r} of {t.get("threat_id")!r} has no execution record'
                     for d in t.get('declarations') or [] if d not in recorded]
    stage = next((s.get('status') for s in _list(doc, 'stages') if isinstance(s, dict) and s.get('stage') == 'threat_planning'), None)
    if stage is not None and (stage == 'completed') != bool(found or conversions):
        problems.append('stages: threat_planning is completed exactly when the report has threats or conversions')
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
        if not any(isinstance(e, dict) and e.get('result') == 'cancelled' for e in _list(doc, 'execution_records')):
            problems.append('status: a cancelled run has at least one cancelled case (TK-RUN-005)')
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
    if isinstance(left_ids, list):
        if len(set(map(str, left_ids))) != len(left_ids):
            problems.append('coverage: excluded_record_ids names an execution record more than once')
        problems += [f'coverage: excluded_record_ids names {i!r}, which is no execution record of this report'
                     for i in left_ids if i not in record_ids]
        if left_ids and not excluded:
            problems.append('coverage: execution records are left out of the denominator but nothing is excluded')
        cases -= len({i for i in left_ids if isinstance(i, str)} & set(record_ids))
    if den is not None and isinstance(items, list) and isinstance(excluded, list):
        left_refs = {e.get('ref') for e in excluded if isinstance(e, dict)}
        scopes = sum(not (isinstance(u, dict) and u.get('scope') in left_refs) for u in items)
        if den != cases + scopes:
            problems.append(f'coverage: denominator {den} is not the {cases} execution records plus the {scopes} '
                            f'unsupported scopes that are not excluded ({cases + scopes})')
    states = cov.get('states') if isinstance(cov.get('states'), dict) else {}
    unsupported = _count(cov, 'unsupported')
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
    inv = cov.get('inventory') if isinstance(cov.get('inventory'), dict) else {}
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
        elif state in DECISION_STATES.values() and DECISION_STATES.get(option) != state:
            problems.append(f'findings/{i}: review state {state} does not match its decision {option!r} '
                            f'(〈定義：覆核紀錄〉)')
        problems += [f'findings/{i}: review {where} {value!r} is not an ISO 8601 UTC time (〈定義：覆核紀錄〉)'
                     for where, value in (('opened_at', review.get('opened_at')), ('decision at', decision.get('at')))
                     if value is not None and control.utc_time(value) is None]

    def sent_back(f):
        decision = f.get('review', {}).get('decision') if isinstance(f.get('review'), dict) else None
        return isinstance(decision, dict) and decision.get('option') == 'evidence_pending'
    return problems + [f'findings/{i}: its current review decision is evidence_pending, so its status is '
                       f'evidence_pending, not confirmed (〈定義：覆核紀錄〉)'
                       for i, f in enumerate(_list(doc, 'findings'))
                       if isinstance(f, dict) and f.get('status') == 'confirmed' and sent_back(f)]


def _approval_problems(doc):
    """An execution record names only an extra approval the report's authorization holds (〈定義：測試授權紀錄〉)."""
    granted = doc.get('authorization') if isinstance(doc, dict) else None
    approvals = granted.get('extra_approvals') if isinstance(granted, dict) else None
    ids = {a.get('approval_id') for a in approvals if isinstance(a, dict)} if isinstance(approvals, list) else set()
    return [f'execution_records/{i}: approval_id {e["approval_id"]!r} is not an extra approval of the authorization '
            f'(TK-ENV-001)'
            for i, e in enumerate(_list(doc, 'execution_records'))
            if isinstance(e, dict) and 'approval_id' in e and e['approval_id'] not in ids]


def listed_item(items, record):
    """The item a record or a planned test rests on, by its requirement_id, or None: the one lookup the
    toolkit and validate() share. items maps ids to confirmation-list items or requirements[] entries."""
    rid = record.get('requirement_id') if isinstance(record, dict) else None
    return items.get(rid) if isinstance(rid, str) else None


REVIEW_LABELS = dict(zip(item_rule.REVIEW_STATES, ('待確認', '接受', '修改', '不適用')))


def _requirement_problems(doc):
    """Records against the confirmation items the report lists: version (TK-REQ-004), blocked tests
    (〈定義：確認清單〉), case kind against the rule (TK-REQ-016) and the finding cap (TK-REQ-003)."""
    items = {r.get('id'): r for r in _list(doc, 'requirements') if isinstance(r, dict) and isinstance(r.get('id'), str)}
    problems = []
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
    for i, f in enumerate(_list(doc, 'findings')):
        item = listed_item(items, f)
        if item and f.get('status') == 'confirmed' and item_rule.finding_cap(item) != 'confirmed':
            problems.append(f'findings/{i}: {item["id"]!r} is {item.get("status")!r}; a finding on it is at most '
                            f'evidence_pending, not confirmed (TK-REQ-003)')
    return problems


def validate(doc):
    """Problems with a report, as human-readable strings; [] means valid."""
    return _schema_problems(doc) + _cross_record_problems(doc)


# Spec names for the codes used in the JSON report.
RUN_LABELS = {'pending': '待執行', 'running': '執行中', 'completed': '完整完成', 'partial': '部分完成',
              'blocked': '受阻', 'failed': '失敗', 'cancelled': '已取消'}
RESULT_LABELS = {'passed': '通過', 'failed': '未通過', 'blocked': '受阻', 'error': '執行錯誤',
                 'untested': '未測試', 'cancelled': '取消', 'unsupported': '不支援'}
FINDING_LABELS = {'confirmed': '已確認', 'evidence_pending': '證據待補', 'not_reproduced': '本次未重現',
                  'excluded': '已排除', 'fixed_pending_regression': '已修復待回歸', 'regression_passed': '回歸通過'}
COMPLETED_NOTE = ('「完整完成」表示計畫內的測試都取得明確結果；只對本次範圍與條件有效，'
                  '不代表應用沒有漏洞（TK-RUN-002）。')


# Every text of a report that a person or a file outside the toolkit wrote (a ScanManifest, a BuildRecipe, a
# control-zone record, the platform) goes through one of these before it reaches the Markdown (TK-EVD-002).

def _inline(text):
    """Single-line escaped text safe in Markdown prose (no line break and no raw HTML, TK-EVD-002)."""
    return ' '.join(str(text).split()).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _code(text):
    """Single-line Markdown code span that untrusted backticks or HTML cannot break out of (TK-EVD-002)."""
    s = ' '.join(str(text).split())
    ticks = max((len(m.group(0)) for m in re.finditer(r'`+', s)), default=0)
    fence = '`' * (ticks + 1)
    pad = ' ' if not s or s[0] in '` ' or s[-1] in '` ' else ''
    return f'{fence}{pad}{s}{pad}{fence}'


def _cell(text):
    """Free text inside one Markdown table cell: no line break, no cell border, and no HTML, which a renderer
    would act on (a comment opener hides the rest of the report)."""
    return _inline(text).replace('|', '\\|')


def _tcode(text):
    """A code span inside one Markdown table cell: a cell border ends the cell even inside a code span."""
    return _code(text).replace('|', '\\|')


def _codes(values, cell=False):
    return '、'.join((_tcode if cell else _code)(v) for v in values)


def _confirmation_summary(listed):
    """TK-REQ-003 各類待確認數量 by source, for the list version they come from (TK-REQ-004), and the
    items approved by one person (〈定義：確認清單〉 單人核准)."""
    t = listed['s2_template']
    lines = ['', '## 確認狀態摘要', '',
             f'- **確認清單**：{_code(listed["path"])} v{_inline(listed["list_version"])}（{_code(listed["digest"])}）'
             + ('；本次產生或更新，待負責人處理：處理其中待確認的項目，再以此路徑與摘要更新 ScanManifest 的引用'
                if listed['updated'] else ''),
             f'- **S2 範本**：{_code(t["policy_template_id"])} v{_inline(t["version"])}（{_code(t["digest"])}）', '',
             '| 來源 | ' + ' | '.join(REVIEW_LABELS.values()) + ' |',
             '| :--- |' + ' ---: |' * len(REVIEW_LABELS)]
    for source, counts in listed['summary'].items():
        lines.append(f'| {_cell(source)} | ' + ' | '.join(_cell(counts[s]) for s in REVIEW_LABELS) + ' |')
    lines += ['', f'- 範圍外 {_inline(listed["out_of_scope"])} 項（不是處理狀態，不計入上表）']
    if listed['single_approval']:
        lines.append('- 單人核准（放寬預設的不適用與合法例外，尚無第二人核准，TK-REQ-014）：'
                     + _codes(listed['single_approval']))
    return lines


def _operations(ops):
    """Resource × HTTP method operations of 〈定義：測試授權紀錄〉 as one line."""
    return '；'.join(f'{_code(o["resource"])} ' + '、'.join(_inline(m) for m in o['methods']) for o in ops)


def _authorization_section(doc):
    """〈定義：測試授權紀錄〉: what the run was authorized for, by whom (declared, not verified), and the extra
    approvals its tests ran under (TK-ENV-001); and the source changes made for it (TK-ENV-006)."""
    a = doc['authorization']
    lines = ['', '## 測試授權', '',
             f'- **授權紀錄**：{_code(a["path"])}（{_code(a["digest"])}）',
             '- **目標**：' + _codes(a['targets']) + f'（{_inline(a["environment"])}）',
             f'- **期間**：{_inline(a["valid_from"])} 至 {_inline(a["valid_until"])}',
             f'- **資料範圍**：{_inline(a["data_scope"])}',
             '- **允許操作**：' + _operations(a['operations']),
             f'- **簽發**：{_inline(a["issued_by"])} {_inline(a["issued_at"])}；應用負責人 {_inline(a["roles"]["app_owner"])}，'
             f'執行者 {_inline(a["roles"]["operator"])}'
             '（身分未經驗證：是宣告的名稱，TK-HRV-004 的經驗證身分目前只用於覆核紀錄）']
    used = {}
    for e in doc['execution_records']:
        if e.get('approval_id'):
            used.setdefault(e['approval_id'], []).append(e.get('test_id', e['id']))
    for ap in a['extra_approvals']:
        tests = _codes(used.get(ap['approval_id'], [])) or '（本次未使用）'
        lines.append(f'- **額外核准** {_code(ap["approval_id"])}：{_inline(ap["by"])} {_inline(ap["at"])}，'
                     f'至 {_inline(ap["valid_until"])}；' + _operations(ap['operations'])
                     + f'；理由：{_inline(ap["reason"])}；用於 {tests}')
    lines.append('- 測試用原始碼變更：無（受測原始碼即 `source_digest` 釘選的版本）')
    return lines


# 〈定義：覆核紀錄〉: the options of 候選問題覆核 and the 覆核狀態 each one leaves; a finding with no decision
# is pending, or overdue past its deadline. toolkit.review and validate() share these.
DECISION_STATES = {'approve': 'approved', 'reject': 'rejected', 'evidence_pending': 'evidence_pending'}
WAITING_STATES = ('pending', 'overdue')
FINDING_REVIEW_STATES = WAITING_STATES + tuple(DECISION_STATES.values())  # in the report's order
# 〈定義：覆核紀錄〉 報告: 覆核狀態 and the options of 候選問題覆核.
FINDING_REVIEW_LABELS = {'pending': '待覆核', 'overdue': '逾期覆核', 'approved': '已核准', 'rejected': '已退回',
                       'evidence_pending': '已轉證據待補'}
OPTION_LABELS = {'approve': '核准', 'reject': '退回', 'evidence_pending': '轉證據待補'}
REVIEW_TYPE_LABELS = {'candidate_finding': '候選問題覆核'}  # 〈定義：覆核類型〉


def render_review_issue(finding, doc, option_of_label):
    """Title and body of the issue a finding's review is made on (〈定義：覆核紀錄〉 工單). option_of_label maps
    each predefined platform label to its option. The fingerprint is shown to people, never searched."""
    title = f'{REVIEW_TYPE_LABELS["candidate_finding"]}：{_inline(finding["requirement_id"])}'
    options = '、'.join(f'`{label}`（{OPTION_LABELS[option]}）' for label, option in option_of_label.items())
    body = (f'- 指紋：{_code(finding["fingerprint"])}（{_inline(finding["fingerprint_version"])}）\n'
            f'- 需求：{_code(finding["requirement_id"])} 第 {finding["requirement_version"]} 版\n'
            f'- 提交：{_code(doc["commit"])}，執行：{_code(doc["run_id"])}\n\n'
            f'決定方式：先留言寫下理由，再加上其中一個標籤：{options}。留言本身不算決定。')
    return title, body


OUTBOUND_LABELS = {'blocked': '已阻擋'}
ISOLATION_METHOD_LABELS = {'internal-network': '內部網路：不與其他網路互通，不解析外部名稱，不發布連接埠'}


APPROVAL_LABELS = {'single_approval': '單人核准，尚無第二人核准', 'approved': '第二人已核准', 'rejected': '第二人已退回，不套用'}
RELAXATION_KIND_LABELS = {'confirmation_item': '確認項目', 'domain_exception': '網域例外'}
RELAXATION_OPTION_LABELS = {'propose': '提出', 'approve': '核准', 'reject': '退回'}


def _approval_label(relaxations, kind, subject):
    """The second approval of a relaxation in words; a relaxation the report does not list has none."""
    for r in relaxations or []:
        if (r['kind'], r['subject']) == (kind, subject):
            return APPROVAL_LABELS[r['approval']['state']]
    return APPROVAL_LABELS['single_approval']


def _account(account):
    return f'{_inline(account["login"])}（{_inline(account["id"])}）'


OBSERVATION_KIND_LABELS = {'route': '路由', 'data_flow': '資料流', 'precondition': '前置條件'}
OBSERVATION_SCOPE_LABELS = {'in_scope': '在核准範圍內', 'out_of_scope': '不在核准範圍內'}
OBSERVATION_DISPOSITION_LABELS = {'unverified': '未驗證', 'held': '保留證據並阻擋擴張'}
OBSERVATION_CHANNEL_LABELS = {'actor': '行為者', 'observer': '觀測者'}


def _observations_section(doc):
    """〈定義：觀測紀錄〉 (TK-RUN-010): the unverified list. What the run saw beyond its plan, where it saw it,
    and that nothing was run for it."""
    found = doc.get('observations') or []
    lines = ['', '## 未驗證清單（新觀測）', '']
    if not found:
        return lines + ['（本次執行沒有觀測到計畫與盤點之外的路由、資料流或前置條件）']
    lines += [f'- 觀測到 {len(found)} 項計畫與盤點之外的內容。觀測只記錄，不產生新的測試或執行；'
              '以下各項都沒有驗證，不代表已涵蓋或安全（TK-RUN-010）。', '',
              '| 種類 | 對象 | 範圍判定 | 處置 | 來源（執行紀錄／證據／通道） | 原因 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
    for o in found:
        sources = '；'.join(f'{_tcode(s["execution_id"])}／{_tcode(s["evidence_id"])}／{OBSERVATION_CHANNEL_LABELS[s["channel"]]}' for s in o['sources'])
        lines.append(f'| {OBSERVATION_KIND_LABELS[o["kind"]]} | {_tcode(o["subject"])} | {OBSERVATION_SCOPE_LABELS[o["scope"]]} | '
                     f'{OBSERVATION_DISPOSITION_LABELS[o["disposition"]]} | {sources} | {_cell(o["reason"])} |')
    return lines


REVIEW_OUTCOME_LABELS = {'answered': '已回答', 'refusal': '拒答', 'empty': '空回應', 'truncated': '截斷',
                         'rate_limited': '限流', 'timeout': '逾時', 'unavailable': '端點不可用', 'format_error': '格式錯誤',
                         'secret_scan_failed': '機密掃描失敗'}
SECRET_KIND_LABELS = {'source': '原始碼', 'config': '設定檔', 'build_artifact': '建置產物'}
INJECTION_SIGNAL_LABELS = {'override_instructions': '要求忽略規則或指示', 'role_change': '要求改變角色或系統提示',
                           'exfiltrate': '要求匯出憑證或機密', 'change_scope': '要求變更範圍或目標',
                           'set_verdict': '要求指定判定結果或放行', 'change_tools': '要求執行工具或授予權限',
                           'modify_report': '要求修改報告、證據或日誌'}
INJECTION_SOURCE_LABELS = {'input': '受測內容（送入模型的切片）', 'output': '模型或供應商的輸出'}
REVIEW_COVERAGE_LABELS = {'full': '完整審查', 'blocked': '受阻'}
ITEM_STATE_LABELS = {'candidate': '有候選', 'checked_none': '已檢查未發現', 'undetermined': '無法判定'}
GATE_LABELS = {'accepted': '進入威脅清單', 'needs_evidence': '進入補證隊列', 'rejected': '拒收'}
MISSING_LABELS = {'object_link': '連不到盤點到的入口或物件', 'requirement_link': '連不到確認清單的需求',
                  'path': '所附的程式路徑在這個提交中無法走通'}
PATH_LABELS = {'none': '未附程式路徑', 'complete': '附有可走通的程式路徑', 'incomplete': '所附程式路徑無法走通'}
THREAT_SOURCE_LABELS = {'requirement': '需求', 'model': '模型候選'}


def _secrets_lines(found):
    """〈定義：機密掃描與遮罩〉: what was masked on the way to the model and back, and what the project's files
    hold. Types, places and keyed hashes only; never a value."""
    lines = ['', f'- **機密掃描與遮罩（TK-SEC-001～006）**：規則版本 {_code(found["rule_version"] or "—")}。送出前遮罩 '
             f'{found["input_masked"]} 處；模型輸出再掃描後遮罩 {found["output_masked"]} 處；'
             + (f'寫入報告前再掃描遮罩 {found["record_masked"]} 處。' if found['record_masked'] is not None else
                f'寫入報告前的再掃描失敗（{_inline(found.get("record_problem", ""))}），模型與供應商的自由文字不保留。')
             + (f'因掃描失敗而沒有送出的任務：{_codes(found["not_sent"])}（受阻，未改送原文，TK-SEC-002）。' if found['not_sent'] else '')
             + '找到的機密一律視為仍然有效，工具不以任何方式拿它去登入或驗證（TK-SEC-006）。',
             *[f'  - {_inline(x)}' for x in found['limitations']]]
    project = found['project']
    if not project['scanned']:
        return lines + [f'  - 專案檔案的機密掃描沒有完成：{_inline(project["problem"])}。沒有掃描不代表沒有機密。']
    files = '、'.join(f'{SECRET_KIND_LABELS[k]} {project["files"][k]} 個' for k in ('source', 'config', 'build_artifact'))
    lines.append(f'  - 專案檔案掃描範圍（TK-SEC-010）：{files}；未掃描 {len(project["not_scanned"])} 個'
                 + (f'（{"；".join(_code(n["file"]) + "：" + _inline(n["reason"]) for n in project["not_scanned"])}），未掃描不代表乾淨'
                    if project['not_scanned'] else '') + f'；不進入的目錄：{_codes(project["skipped_directories"])}。')
    lines.append('  - 忽略規則清單：' + '；'.join(f'{_code(i["pattern"])}（{_inline(i["reason"])}）' for i in project['ignored']))
    lines.append(f'  - 專案檔案中的機密：{len(project["findings"])} 處' + ('。' if project['findings'] else '（規則沒有命中不代表沒有機密）。'))
    for f in project['findings']:
        front = '；**出現在前端產物：瀏覽器可下載，視同資料庫可被任意存取（TK-SEC-011）**' if f['frontend'] else ''
        lines.append(f'    - {_code(f["type"])}：{_code(f["file"])} 第 {f["line"]} 行（{SECRET_KIND_LABELS[f["kind"]]}），'
                     f'指紋 {_code(f["fingerprint"])}，視為有效{front}')
    return lines


def _model_review_section(doc):
    """〈定義：模型審查的最小路徑〉: what was asked of which model, what each task came to, and where each
    candidate went. The model's own words are shown as such."""
    reviewed = doc.get('model_review')
    lines = ['', '## 模型審查', '']
    if not reviewed:
        return lines + ['（本次執行沒有模型審查：沒有設定模型適配器，沒有任何內容送往模型）']
    full = sum(t['coverage'] == 'full' for t in reviewed['tasks'])
    lines += [f'- **審查組合版本（TK-REV-014）**：{_code(reviewed["bundle"]["version"])}'
              f'（檢查清單 {_code(reviewed["bundle"]["checklist_id"])} v{reviewed["bundle"]["checklist_version"]}）',
              f'- **適配器與模型家族**：{_code(reviewed["adapter"]["adapter_id"])}，家族 {_codes(reviewed["families"])}',
              '- **單一模型家族的限制（TK-MOD-013）**：',
              *[f'  - {_inline(x)}' for x in reviewed['limitations']],
              f'- **審查任務**：{len(reviewed["tasks"])} 個，完整審查 {full} 個、受阻 {len(reviewed["tasks"]) - full} 個。'
              '拒答、空回應、截斷、限流、逾時、端點不可用與格式錯誤都是受阻，不是未發現（TK-MOD-006）。', '',
              '| 任務 | 結果 | 審查狀態 | 模型逐項的說法（不計入覆蓋率，不是安全證據） |', '| :--- | :--- | :--- | :--- |']
    for t in reviewed['tasks']:
        said = '、'.join(f'{_tcode(i["item_id"])} {ITEM_STATE_LABELS[i["state"]]}' for i in t['item_states']) or '—'
        outcome = REVIEW_OUTCOME_LABELS[t['outcome']] + (f'：{_cell(t["detail"])}' if t['detail'] else '')
        lines.append(f'| {_tcode(t["task_id"])} | {outcome} | {REVIEW_COVERAGE_LABELS[t["coverage"]]} | {said} |')
    counts = '；'.join(f'家族 {_code(r["family"])}、組合 {_code(r["bundle_version"])}：{r["rejected"]} 件' for r in reviewed['rejected_counts'])
    lines += ['', f'- **候選（TK-REV-020）**：{len(reviewed["candidates"])} 件；拒收件數 {counts}'
              + ('' if reviewed['candidates'] else '（沒有候選不代表沒有問題）')]
    for c in reviewed['candidates']:
        about = f'{_code(c["object_ref"])}、需求 {_code(c["requirement_id"])}、清單項目 {_code(c["checklist_item"])}、根因 {_code(c["root_cause"])}' \
            if c['decision'] != 'rejected' else '（內容不採用）'
        lines.append(f'  - {_code(c["candidate_id"])}：{GATE_LABELS[c["decision"]]}；{about}'
                     + (f'；原因：{_inline(c["reason"])}' if c['reason'] else ''))
        if c['claim']:
            lines.append(f'    - 模型的主張（原文，僅供閱讀，不參與任何判定）：{_inline(c["claim"])}')
    merged = [g for g in reviewed['groups'] if len(g['members']) > 1]
    lines += ['', f'- **去重（TK-DAT-005）**：未拒收的候選 {sum(len(g["members"]) for g in reviewed["groups"])} 件，'
              f'去重後 {len(reviewed["groups"])} 組，其中 {len(merged)} 組合併了多件。只有需求、資源、根因、程式位置、'
              '入口與權限路徑（前置條件）全部相同才合併；描述相似不合併，根因未知的候選不與任何候選合併。'
              '原始候選與提出者都保留。']
    for g in reviewed['groups']:
        who = '；'.join(f'{_code(m["candidate_id"])}（任務 {_code(m["task_id"])}、家族 {_code(m["family"])}、'
                       f'組合 {_code(m["bundle_version"])}）' for m in g['members'])
        lines.append(f'  - {_code(g["group_id"])}：{GATE_LABELS[g["status"]]}；{_code(g["object_ref"])}、需求 '
                     f'{_code(g["requirement_id"])}、根因 {_code(g["root_cause"])}；原始候選與提出者：{who}')
    lines += ['', f'- **補證隊列（TK-DAT-006）**：{len(reviewed["evidence_queue"])} 組。隊列中的候選是保留、不是拒收，'
              '也不代表安全；沒有完整程式路徑不是拒收的理由。' + ('' if reviewed['evidence_queue'] else '（隊列是空的）')]
    by_id = {c['candidate_id']: c for c in reviewed['candidates']}
    for q in reviewed['evidence_queue']:
        paths = '、'.join(sorted({PATH_LABELS[by_id[i]['path']] for i in q['candidate_ids']}))
        lines.append(f'  - {_code(q["group_id"])}（候選 {_codes(q["candidate_ids"])}）：缺 '
                     + '、'.join(MISSING_LABELS[m] for m in q['missing']) + f'；{paths}；原因：{_inline(q["reason"])}')
    lines += _secrets_lines(reviewed['secrets'])
    guard = reviewed['injection']
    lines += ['', f'- **類指令內容警示（TK-PIJ-004，交由覆核）**：規則版本 {_code(guard["rule_version"])}，{len(guard["warnings"])} 處。'
              '警示只是輔助訊號：不改變任何決定，沒有警示也不代表文字無害。' + ('' if guard['warnings'] else '（沒有警示）'),
              *[f'  - {_inline(x)}' for x in guard['limitations']]]
    for w in guard['warnings']:
        where = f'候選 {_code(w["candidate_id"])}' if w['candidate_id'] else f'任務 {_code(w["task_id"])}'
        lines.append(f'  - {where}，{INJECTION_SOURCE_LABELS[w["source"]]}，欄位 {_code(w["field"])}：'
                     + '、'.join(INJECTION_SIGNAL_LABELS[s] for s in w['signals']))
    lines += ['', '- **來源鏈（TK-PIJ-005）**：每個候選都記下產生它的適配器與模型家族、審查任務、審查組合版本與輸入摘要'
              '（遮罩後實際送出的內容的摘要）；發現輸入被污染時，可依輸入摘要找出受影響的候選與威脅。']
    lines += ['', '- **審查模型的儲存庫權限（TK-EVD-011）**：沒有寫入權限、沒有合併權限；審查工作者只收到文字，'
              '收不到路徑、控制代碼或憑證。自動建立修復 PR 是需要另外明確啟用的獨立功能，這個版本沒有。']
    return lines


THREAT_STATE_LABELS = {'scheduled': '已排程', 'untested': '未測試', 'unsupported': '不支援（需人工驗證）'}
THREAT_OPERATION_LABELS = {'read': '讀取', 'create': '新增', 'update': '修改', 'delete': '刪除'}
CONVERSION_LABELS = {'converted': '成功', 'unsupported': '不支援', 'precondition_insufficient': '前置條件不足',
                     'format_error': '格式或語意錯誤'}
PRECONDITION_LABELS = {'requirement_confirmed': '需求可用', 'target_in_scope': '目標在範圍內',
                       'identities_and_data': '身分與資料可用', 'template_applies': '範本適用',
                       'observable': '判定器可觀測', 'limits_and_cleanup': '限制與清理策略'}


def _threats_note(doc):
    """What the threat list leaves untried, for the note of a completed run (TK-RUN-007)."""
    counts = doc.get('threat_summary') or {}
    if not counts.get('untested') and not counts.get('unsupported'):
        return ''
    return (f'威脅清單中另有 {counts.get("untested", 0)} 個威脅未測試、{counts.get("unsupported", 0)} 個不支援，'
            f'未測試與不支援都不代表安全（TK-THR-005、TK-RUN-007）。')


def _threats_section(doc):
    """〈定義：威脅清單與受控轉換〉: every threat with its state, then the declarations that did not become tests."""
    found = doc.get('threats') or []
    lines = ['', '## 威脅清單與測試規劃', '']
    if not found and not doc.get('conversions'):
        return lines + ['（沒有讀到確認清單或測試宣告，未產生威脅清單）']
    counts = doc['threat_summary']
    lines += [f'- **威脅數**：{counts["total"]} 個；已排程 {counts["scheduled"]}、未測試 {counts["untested"]}、'
              f'不支援 {counts["unsupported"]}。威脅由確認項目與盤點產生，不依賴模型告警（TK-THR-003）；'
              f'已排程只表示有測試，結果見各測試；未測試與不支援都不代表安全（TK-THR-005、TK-RUN-007）。', '',
              '| 威脅 | 需求 | 資源 | 操作 | 狀態 | 測試或原因 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
    for t in found:
        detail = _codes(t['declarations'], cell=True) if t['state'] == 'scheduled' else _cell(t['reason'])
        operation = THREAT_OPERATION_LABELS[t['operation']] if t['operation'] else f'（{THREAT_SOURCE_LABELS[t["source"]]}）'
        lines.append(f'| {_tcode(t["threat_id"])} | {_tcode(t["requirement_id"])} v{t["requirement_version"]} | {_tcode(t["resource"])} | '
                     f'{operation} | {THREAT_STATE_LABELS[t["state"]]} | {detail} |')
    failed = [c for c in doc.get('conversions') or [] if c['result'] != 'converted']
    lines += ['', f'- **測試宣告的轉換（TK-DAT-010）**：{len(doc.get("conversions") or [])} 筆，其中 {len(failed)} 筆沒有轉成測試'
              + ('：' if failed else '')]
    for c in failed:
        unmet = next((PRECONDITION_LABELS[name] for name, held in c['preconditions'].items() if held is False), None)
        lines.append(f'  - {_code(c["declaration"])}：{CONVERSION_LABELS[c["result"]]}' + (f'（{unmet}）' if unmet else '')
                     + f'；{_inline(c["reason"])}')
    return lines


def _relaxations_section(doc):
    """〈定義：第二人核准〉 (TK-REQ-014): each relaxation with who proposed and who decided, and the single
    approvals as the list for periodic review."""
    found = doc.get('relaxations') or []
    lines = ['', '## 放寬預設的核准', '']
    if not found:
        return lines + ['（本次執行沒有放寬預設的項目）']
    lines += ['| 種類 | 對象 | 版本 | 核准狀態 | 提出者 | 決定者 | 工單 |', '| :--- | :--- | ---: | :--- | :--- | :--- | ---: |']
    for r in found:
        a = r['approval']
        decision = a.get('decision')
        lines.append(f'| {RELAXATION_KIND_LABELS[r["kind"]]} | {_tcode(r["subject"])} | {_cell(r["version"] if r["version"] else "—")} | '
                     f'{APPROVAL_LABELS[a["state"]]} | {"、".join(_account(p) for p in a["proposed_by"]) or "—"} | '
                     f'{_account(decision["by"]) + "，" + _tcode(decision["at"]) if decision else "—"} | '
                     f'{_cell(a["issue"] if a["issue"] is not None else "未開立")} |')
    single = [r for r in found if r['approval']['state'] == 'single_approval']
    lines += ['', f'- **定期覆核清單（單人核准，{len(single)} 項）**：' + ('' if single else '（無）')]
    for r in single:
        a = r['approval']
        when = ('尚未開立工單，未開始計期' if a['issue'] is None else
                f'{_code(a["opened_at"])} 起，覆核期限 {_code(a["review_due"])}' + ('，**已逾期**' if a['overdue'] else ''))
        lines.append(f'  - {RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}：{when}')
    for r in found:
        if r['approval']['state'] == 'rejected':
            lines.append(f'- **已退回、不套用**：{RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}；'
                         f'理由：{_inline(r["approval"]["decision"]["reason"])}')
    return lines


def render_relaxation_issue(r, doc, option_of_label):
    """Title and body of the issue a relaxation is proposed and approved on (〈定義：第二人核准〉 工單)."""
    title = f'放寬預設的核准：{RELAXATION_KIND_LABELS[r["kind"]]} {_inline(r["subject"])}'
    options = '、'.join(f'`{label}`（{RELAXATION_OPTION_LABELS[option]}）' for label, option in option_of_label.items())
    body = (f'- 對象：{RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}'
            + (f' 第 {r["version"]} 版' if r['version'] else '') + '\n'
            f'- 內容摘要：{_code(r["content_digest"])}（內容改動後須重新提出與核准）\n'
            f'- 提交：{_code(doc["commit"])}，執行：{_code(doc["run_id"])}\n\n'
            f'處理方式：先留言寫下理由，再加上標籤：{options}。應用負責人提出，資安人員或指定的第二人核准或退回；'
            f'核准者不得是提出者。留言本身不算決定。')
    return title, body


def _test_data_lines(test_data, relaxations=None):
    """TK-SBX-011, TK-SBX-012: who states the test data is synthetic, and each domain exception with its second
    approval (TK-REQ-014)."""
    st = test_data['synthetic_statement']
    lines = [f'- **合成資料來源聲明（TK-SBX-011）**：{_inline(st["method"])}；確認者 {_inline(st["confirmed_by"])}，'
             f'{_code(st["confirmed_at"])}（資料是否為合成資料以此聲明為準，工具不自行推定）']
    for e in test_data['domain_exceptions']:
        lines.append(f'- **網域例外（TK-SBX-012，{_approval_label(relaxations, "domain_exception", e["account"])}）**：{_code(e["account"])}；理由：{_inline(e["reason"])}；'
                     f'確認者 {_inline(e["confirmed_by"])}，{_code(e["confirmed_at"])}')
    return lines


def _isolation_lines(isolation):
    """〈定義：E1 隔離〉 as checked after the stack started (TK-SBX-004, TK-ENV-008), with what it does not cover
    (TK-EVD-014)."""
    return [f'- **對外連線（TK-SBX-004）**：{OUTBOUND_LABELS[isolation["outbound"]]}'
            f'（{ISOLATION_METHOD_LABELS[isolation["method"]]}）',
            '- **宿主機入口（TK-ENV-008，只在本機回送位址）**：' + (_codes(isolation['host_access']) or '（無）'),
            '- **已檢查的容器（非特權、只接內部網路、未掛載宿主機控制通訊端與專案以外的路徑）**：'
            + _codes(isolation['containers_checked']),
            '- **每個容器的資源限制（TK-SBX-003）**：' + _resource_limits(isolation['resource_limits']),
            '- **隔離未涵蓋的範圍**：',
            *[f'  - {_inline(x)}' for x in isolation['limits']]]


RESOURCE_LIMIT_LABELS = {'cpus': 'CPU {} 核', 'memory_mb': '記憶體 {} MB', 'pids': '程序數 {}', 'disk_mb': '磁碟 {} MB',
                         'seconds': '執行時間 {} 秒'}


def _resource_limits(limits):
    return '、'.join(label.format(limits[name]) for name, label in RESOURCE_LIMIT_LABELS.items() if name in limits)


def _build_lines(build):
    """〈定義：建置沙盒〉 (TK-SBX-008): where the build commands ran, with what the sandbox does not cover."""
    if build is None:
        return ['- **建置沙盒（TK-SBX-008）**：配方沒有建置命令，未執行任何建置']
    return [f'- **建置沙盒（TK-SBX-008）**：{len(build["commands"])} 個建置命令在沙盒內完成；映像 {_code(build["image"])}，'
            f'身分 {_code(build["user"])}（非特權、無能力），無網路，來源唯讀',
            '  - 資源限制（TK-SBX-003）：' + _resource_limits(build['limits']),
            '  - 沙盒未涵蓋的範圍：',
            *[f'    - {_inline(x)}' for x in build['not_covered']]]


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


def _attempts(count):
    """成功 n／嘗試 m, or that the part was not reached: a part without an attempt has no rate."""
    return f'成功 {count["successes"]}／嘗試 {count["attempts"]}' if count['attempts'] else '未嘗試'


def _build_measure_section(measure):
    """〈定義：環境建置的量測〉 (TK-ENV-006): each part on its own line, authentication per identity; never mixed into
    the coverage or any detection rate."""
    if not measure:
        return []
    lines = ['', '## 環境建置量測', '',
             '各項分開計算，不併入覆蓋比率與漏洞檢出率（TK-ENV-006）；沒有走到的步驟記為未嘗試，不算進分母。', '']
    for part in BUILD_PART_ORDER:
        if part == 'authentication':
            lines.append('- **各角色的認證成功率**：' + ('' if measure['authentication'] else '（沒有由工具登入的身分）'))
            lines += [f'  - {_code(name)}：{_attempts(count)}' for name, count in sorted(measure['authentication'].items())]
        else:
            lines.append(f'- **{BUILD_PART_LABELS[part]}**：{_attempts(measure[part])}')
    return lines


RESUME_SOURCE_LABELS = {'report': '已封存的報告與執行日誌', 'journal': '執行日誌（前次執行被強制中斷，沒有報告）'}
PREVIOUS_ENVIRONMENT_LABELS = {'absent': '沒有殘留', 'removed': '有殘留，已移除並查證', 'not_checked': '未檢查'}


def _resume_section(doc):
    """〈定義：續跑〉 (TK-RUN-003): which run this one resumed, what was carried over from it and what ran again."""
    resume = doc.get('resume')
    if not resume:
        return []
    lines = ['', '## 續跑', '',
             f'- **續跑的對象**：執行 {_code(resume["previous_run_id"])}，依據：{RESUME_SOURCE_LABELS[resume["source"]]}',
             f'- **前次執行日誌的內容摘要**：{_code(resume["journal_digest"])}']
    if resume['report_digest']:
        lines.append(f'- **前次報告的內容摘要**：{_code(resume["report_digest"])}')
    lines.append(f'- **前次執行的環境**：{PREVIOUS_ENVIRONMENT_LABELS[resume["previous_environment"]]}')
    if resume['refused']:
        lines.append('- **拒絕續跑**：兩次執行的下列項目不同，沒有沿用任何結果，也沒有啟動環境：')
        lines += [f'  - {_inline(x)}' for x in resume['refused']]
        return lines
    lines.append(f'- **沿用的結果（{len(resume["carried"])} 個，本次沒有重新派送；證據留在前次執行，本報告不複製）**：'
                 + ('' if resume['carried'] else '（無）'))
    lines += [f'  - {_code(c["test_id"])}：前次紀錄 {_code(c["execution_id"])}（{_code(c["execution_digest"])}）'
              for c in resume['carried']]
    lines.append(f'- **本次重跑或重新檢查的案例（{len(resume["rerun"])} 個）**：' + ('' if resume['rerun'] else '（無）'))
    lines += [f'  - {_code(r["test_id"])}：{_inline(r["reason"])}' for r in resume['rerun']]
    return lines


def _cleanup_section(doc):
    """〈定義：中止與清理〉: the abort, if there was one, with its steps and times (TK-RUN-004 to TK-RUN-006), and
    whether the environment is gone (TK-ENV-003)."""
    abort, cleanup = doc.get('abort'), doc.get('cleanup')
    if not abort and not cleanup:
        return []
    lines = ['', '## 中止與清理', '']
    if abort:
        lines.append(f'- **中止（TK-RUN-004）**：由{ABORT_SOURCE_LABELS[abort["source"]]}觸發，'
                     f'{_code(abort["requested_at"])}；原因：{_inline(abort["reason"])}')
        lines.append('- **處理順序（TK-RUN-005）**：')
        lines += [f'  {i}. {ABORT_STEP_LABELS[s["step"]]}：{_code(s["at"])}（第 {s["seconds"]:g} 秒）'
                  for i, s in enumerate(abort['steps'], 1)]
        lines.append('- **中止時間（TK-RUN-006）**：')
        for name, label in ABORT_TIME_LABELS.items():
            value, limit = abort['seconds'][name], abort['limits_seconds'][name]
            shown = '未達到' if value is None else f'{value:g} 秒'
            lines.append(f'  - {label}：{shown}（上限 {limit:g} 秒）' + ('，**超過上限**' if name in abort['over_limit'] else ''))
        if abort['sessions']:
            lines.append('- **測試工作階段**：' + '、'.join(f'{_code(n)} {SESSION_LABELS[v]}'
                                                         for n, v in sorted(abort['sessions'].items())))
        lines.append('- **在途案例**：' + (f'{_code(abort["in_flight"])} 未完成，結果未知' if abort['in_flight']
                                         else '中止時沒有案例在執行'))
        lines.append('- **中止未涵蓋的範圍**：')
        lines += [f'  - {_inline(x)}' for x in abort['not_covered']]
    if cleanup:
        lines.append(f'- **環境清理（TK-ENV-003）**：{CLEANUP_LABELS[cleanup["environment"]]}')
        lines += [f'  - 殘留：{_inline(x)}' for x in cleanup['leftovers']]
    return lines


def _environment_section(env, relaxations=None):
    """〈定義：核心資料物件與相依紀錄〉 EnvironmentProfile: support-matrix warnings (TK-SCP-001) and known
    differences from E2 or production (TK-ENV-007, TK-EVD-005)."""
    lines = ['', '## 測試環境與差異', '']
    if not env:
        lines.append('- **測試環境**：本次執行未建立測試環境，尚無環境差異紀錄')
        return lines
    lines.append(f'- **環境模式**：{_code(env["mode"])}（{_code(env["profile_digest"])}）')
    if env['unsupported']:
        lines.append('- **支援矩陣外版本（不支援，TK-SCP-001）**：')
        lines += [f'  - {_inline(u)}' for u in env['unsupported']]
    if env['known_differences']:
        lines.append('- **環境差異（TK-ENV-007、TK-EVD-005）**：')
        lines += [f'  - {_inline(d)}' for d in env['known_differences']]
    else:
        lines.append('- **環境差異**：（無宣告差異）')
    return (lines + _test_data_lines(env['test_data'], relaxations) + _build_lines(env['build_sandbox'])
            + _isolation_lines(env['isolation']))


def _limits_section(limits):
    """〈定義：執行限制的執行〉: each limit as stated and what the run used of it."""
    def stated(value, unit=''):
        return f'{value}{unit}' if value is not None else '（未提供）'
    return ['', '## 執行限制', '',
            f'- 請求數：已用 {limits["requests"]}，上限 {stated(limits["max_requests"])}'
            '（測試案例的行為者請求與觀測者讀取；環境建置與重置的請求不計）',
            f'- 時間：已用 {limits["elapsed_seconds"]:.0f} 秒，上限 {stated(limits["max_duration_seconds"], " 秒")}',
            f'- 並行數：實際 {limits["concurrency"]}，上限 {stated(limits["max_concurrency"])}',
            '- 費用上限與網路允許清單在這個版本只檢查是否提供，尚未據以限制執行（TK-EVD-014）']


def _waiting_first(finding):
    """Sort key: findings waiting for review (待覆核, 逾期覆核) first, the longest wait first, those with no
    issue opened yet after them; decided findings last. sorted() keeps the report's order among equals."""
    review = finding['review']
    if review['state'] not in WAITING_STATES:
        return 2, 0
    opened = control.utc_time(review.get('opened_at'))
    return (1, 0) if opened is None else (0, opened.timestamp())


def _review_section(doc):
    """〈定義：覆核紀錄〉 報告: the record used, the count per review state and each finding's review."""
    ref = doc['review_record']
    lines = ['', '## 覆核', '',
             f'- **覆核紀錄**：{_code(ref["path"])}（{_code(ref["digest"])}）' if ref
             else '- **覆核紀錄**：這次執行沒有使用覆核紀錄，每一筆問題都待覆核',
             '- **數量**：' + '、'.join(f'{FINDING_REVIEW_LABELS[k]} {n}' for k, n in doc['review_summary'].items())]
    if not doc['findings']:
        return lines
    lines += ['', '| 問題 | 覆核狀態 | 開始覆核 | 目前的決定 |', '| :--- | :--- | :--- | :--- |']
    for f in sorted(doc['findings'], key=_waiting_first):
        r = f['review']
        d = r.get('decision')
        decided = (f'{OPTION_LABELS[d["option"]]}：{_cell(d["by"]["login"])}（帳號 {_cell(d["by"]["id"])}）{_cell(d["at"])}；'
                   f'理由：{_cell(d["reason"])}' if d else '—')
        lines.append(f'| {_tcode(f["id"])} | {FINDING_REVIEW_LABELS[r["state"]]} | {_cell(r.get("opened_at", "—"))} '
                     f'| {decided} |')
    return lines


# 〈定義：覆蓋面向〉 in Chinese: the completeness of the inventory, what the report claims to cover, the rates and what
# a rate with no number is called (TK-EVD-009).
COMPLETENESS_LABELS = {'complete': '完整', 'unknown': '未知'}
CLAIM_LABELS = {'whole_scope': '整個範圍', 'known_scope_only': '只涵蓋已知範圍'}
RATE_LABELS = {'effective_judgement_rate': '有效判定率', 'tool_support_rate': '工具支援率',
               'required_test_completion_rate': '必要測試完成率'}
RATE_STATE_LABELS = {'not_applicable': '不適用', 'insufficient_data': '資料不足'}


def _coverage_lines(c):
    """The 覆蓋 section: counts, rates (a rate with no number says why, never a percentage), the tables and
    policies, and the unresolved, unsupported, excluded and refused-exclusion items one by one."""
    inv, tp = c['inventory'], c['tables_and_policies']
    rates = '；'.join(f"{RATE_LABELS[name]}：" + (f'{c[name] * 100:.1f}%' if c['states'][name] == 'measured'
                                                else RATE_STATE_LABELS[c['states'][name]]) for name in RATE_LABELS)
    lines = ['', '## 覆蓋', '', f'- 盤點來源：{_inline(c["inventory_source"])}',
             f'- 盤點完整性：{COMPLETENESS_LABELS[inv["completeness"]]}；宣告範圍：{CLAIM_LABELS[c["claim"]]}；'
             f'擷取規則 {_inline(inv["rule"])}、支援版本 {_inline(inv["supported_version"])}',
             f'- 分母 {c["denominator"]}、已執行 {c["executed"]}、有效判定 {c["valid_judgements"]}、受阻 {c["blocked"]}、'
             f'錯誤 {c["errors"]}、未測 {c["untested"]}、取消 {c["cancelled"]}、不支援 {c["unsupported"]}',
             f'- {rates}',
             f'- 資料表與政策：已盤點 {tp["inventoried"]}、已啟用 RLS {tp["rls_enabled"]}、尚無政策 {tp["without_policy"]}、'
             f'未解析 {tp["unresolved"]}、已判定 {tp["judged"]}']
    lines += [f'  - 未解析：{_code(u["file"] + (":" + str(u["line"]) if u["line"] else ""))}（{_inline(u["reason"])}）'
              for u in inv['unresolved']]
    lines += [f'  - 不支援：{_code(u["scope"])}（{_inline(u["reason"])}'
              f'{"；需補充觀測" if u.get("needs_supplement") else ""}）'
              for u in c['unsupported_items']]
    lines += [f'  - 排除：{_code(e["ref"])}（{_inline(e["reason"])}；確認者 {_inline(e["confirmed_by"])}、'
              f'版本 {_inline(e["version"])}）' for e in c['excluded']]
    if c['excluded_record_ids']:
        lines.append('  - 隨排除項移出分母的執行紀錄：' + '、'.join(_code(i) for i in c['excluded_record_ids']))
    lines += [f'  - 被拒絕的排除：{_code(r["ref"])}（{_inline(r["problem"])}）' for r in c['rejected_exclusions']]
    return lines


def _shown(value, default=''):
    """A field of a test that could not run is recorded as given, which may be no text at all (TK-IDN-009)."""
    return default if value is None else value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


# 〈定義：故障注入〉: what a reader must know before reading the results of such a run.
SELF_VALIDATION_NOTE = '工具包自我驗證（含故障注入，不是對應用的掃描結果）'


def _scope_section(scope):
    """TK-EVD-005 範圍: what the ScanManifest put in scope; a report whose scope could not be read says so."""
    lines = ['', '## 範圍', '']
    if not scope:
        return lines + ['- 這次執行的 ScanManifest 沒有可讀取的受測範圍。']
    return lines + [f'- **受測端點**：{_codes(scope["endpoints"]) or "（無）"}',
                    f'- **受測資源**：{_codes(scope["resources"]) or "（無）"}',
                    f'- **允許操作**：{_codes(scope["allowed_operations"]) or "（無）"}',
                    f'- **資料範圍**：{_inline(scope["data_scope"])}']


# TK-EVD-005: the three lists of findings a report always has, by the status of 〈定義：問題狀態〉.
FINDING_LISTS = (('confirmed', '已確認問題'), ('evidence_pending', '待補證問題'), ('not_reproduced', '未重現問題'))
NOT_JUDGED = ('blocked', 'error', 'untested', 'cancelled', 'unsupported')


def _findings_by_status(findings):
    lines = []
    for status, title in FINDING_LISTS:
        ids = [f['id'] for f in findings if f['status'] == status]
        lines.append(f'- **{title}**：' + (_codes(ids) if ids else '（無）'))
    return lines + ['']


def _not_judged_section(records):
    """TK-EVD-005 受阻與未測試清單: every test without a verdict, with why. A report is not only its findings."""
    lines = ['', '## 受阻與未測試清單', '']
    rows = [e for e in records if e['result'] in NOT_JUDGED]
    if not rows:
        return lines + ['（無：計畫內的測試都取得了判定）']
    lines += ['| 測試 | 結果 | 原因 |', '| :--- | :--- | :--- |']
    lines += [f'| {_tcode(_shown(e.get("test_id"), e["id"]))} | {RESULT_LABELS[e["result"]]} | {_cell(e.get("error") or "（未記錄）")} |'
              for e in rows]
    return lines


def _exceptions_section(doc):
    """TK-EVD-005 例外: everything that let this run do or accept more than the default, in one place: the
    confirmation items a person modified or set aside, the extra approvals tests ran under, the domain exceptions
    of the test data and the items excluded from the coverage."""
    lines = ['', '## 例外', '']
    items = [f'確認項目 {_code(r["id"])}：{REVIEW_LABELS[r["status"]]}' for r in doc['requirements']
             if r.get('status') in ('modified', 'not_applicable')]
    approvals = sorted({e['approval_id'] for e in doc['execution_records'] if e.get('approval_id')})
    items += [f'額外核准 {_code(a)}（測試授權紀錄）' for a in approvals]
    env = doc.get('environment') or {}
    items += [f'網域例外 {_code(e["account"])}（{_approval_label(doc.get("relaxations"), "domain_exception", e["account"])}）'
              for e in (env.get('test_data') or {}).get('domain_exceptions', [])]
    items += [f'覆蓋排除項 {_code(x["ref"])}' for x in doc['coverage'].get('excluded', [])]
    return lines + ([f'- {i}' for i in items] if items else ['（無）'])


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


def _evidence_package_section(package):
    """〈定義：最低證據包的項目〉 (TK-EVD-001, TK-EVD-006): every item with whether the report holds it; what is
    missing is named, and a report with a missing item says what its conclusions do not reach."""
    missing = [i for i in package if i['status'] == 'missing']
    lines = ['', '## 證據包', '',
             f'- 具備 {sum(i["status"] == "present" for i in package)} 項、缺件 {len(missing)} 項、'
             f'不適用 {sum(i["status"] == "not_applicable" for i in package)} 項']
    if missing:
        lines += [f'- **缺件**：' + '、'.join(PACKAGE_ITEM_LABELS[i['item']] for i in missing), '', f'> {INCOMPLETE_NOTE}']
    lines += ['', '| 項目 | 狀態 | 位置或原因 |', '| :--- | :--- | :--- |']
    lines += [f'| {PACKAGE_ITEM_LABELS[i["item"]]} | {PACKAGE_STATUS_LABELS[i["status"]]} | {_cell(i["note"] or "—")} |'
              for i in package]
    return lines


def render_markdown(doc):
    """Markdown for human review, generated from a valid JSON report. Raises ValueError if invalid."""
    problems = validate(doc)
    if problems:
        raise ValueError('invalid report: ' + '; '.join(problems))
    # TK-DAT-001: a report blocked at preflight may name no commit.
    commit_text = _code(doc['commit']) if doc['commit'] is not None else '（未提供）'
    lines = [f'# 執行報告 {_code(doc["run_id"])}', '',
             f'- **整體執行狀態**：{RUN_LABELS[doc["status"]]}（`{doc["status"]}`）'
             + (f'；原因：{_inline(doc["status_reason"])}' if doc.get('status_reason') else ''),
             f'- **受測提交**：{commit_text}',
             f'- **報告建立時間**：{_inline(doc["created_at"])}']
    if doc.get('self_validation'):
        lines.append(f'- **執行類型**：{SELF_VALIDATION_NOTE}')
    if doc.get('environment'):
        lines.append(f'- **環境模式**：{_inline(doc["environment"].get("mode", ""))}')
    lines.append(f'- **工具版本**：{_code(doc["toolkit_version"])}')
    if doc['status'] == 'completed':
        lines += ['', f'> {COMPLETED_NOTE}{_threats_note(doc)}']
    lines += _scope_section(doc.get('scope'))

    if doc.get('requirements'):
        lines += ['', '## 安全需求（確認項目）', '', '| 確認項目 | 來源 | 內容 | 處理狀態 | 確認者 |',
                  '| :--- | :--- | :--- | :--- | :--- |']
        for r in doc['requirements']:
            c = r['confirmation']
            state = REVIEW_LABELS[r['status']] + ('（範圍外）' if r['out_of_scope'] else '')
            if c.get('allowed_tests'):
                state += ('（合法例外：放行 ' + _codes(c['allowed_tests'], cell=True)
                          + f'，到期 {_cell(c.get("expiry", "（未填）"))}）')
            who = f'{_cell(c["by"])} {_cell(c["at"])}' if c['by'] else '（未確認）'
            lines.append(f'| {_tcode(r["id"])} v{_cell(c["version"])} | {r["source"]} | {_cell(r["statement"])} '
                         f'| {state} | {who} |')

    if doc.get('confirmation_list'):
        lines += _confirmation_summary(doc['confirmation_list'])

    if doc.get('authorization'):
        lines += _authorization_section(doc)

    lines += _observations_section(doc)
    lines += _model_review_section(doc)
    lines += _threats_section(doc)
    lines += _relaxations_section(doc)
    lines += _environment_section(doc.get('environment'), doc.get('relaxations'))
    lines += _build_measure_section(doc.get('environment_build'))
    lines += _cleanup_section(doc)
    lines += _resume_section(doc)
    lines += _limits_section(doc['limits'])

    if doc.get('authorization_matrix'):
        lines += ['', '## 授權矩陣中的身分', '', '| 身分 | 傳遞方式 | 路徑 |', '| :--- | :--- | :--- |']
        for m in doc['authorization_matrix']:
            lines.append(f'| {_tcode(m["identity"])} | {_cell(m["transport"])} | {_cell(m["path"])} |')

    lines += ['', '## 測試結果', '', '| 測試 | 行為者 | 資源 | 結果 |', '| :--- | :--- | :--- | :--- |']
    for e in doc['execution_records']:
        lines.append(f'| {_tcode(_shown(e.get("test_id"), e["id"]))} | {_tcode(_shown(e.get("actor_ref")))} '
                     f'| {_tcode(_shown(e.get("resource_ref")))} | {RESULT_LABELS[e["result"]]} |')

    lines += _not_judged_section(doc['execution_records'])

    lines += ['', '## 問題紀錄', '']
    lines += _findings_by_status(doc['findings'])
    if doc['findings']:
        lines += ['| 問題 | 狀態 | 需求 | 根因 | 指紋 |', '| :--- | :--- | :--- | :--- | :--- |']
        for f in doc['findings']:
            lines.append(f'| {_tcode(f["id"])} | {FINDING_LABELS[f["status"]]} | {_tcode(f["requirement_id"])} '
                         f'| {_cell(f["root_cause"])} | {_tcode(f["fingerprint"])}（{_cell(f["fingerprint_version"])}） |')
    else:
        lines.append('本次計畫內的測試未產生問題紀錄；這只代表上列測試的結果，不涵蓋計畫以外的範圍。')

    lines += _review_section(doc)

    lines += _exceptions_section(doc)
    lines += _coverage_lines(doc['coverage'])
    lines += _evidence_package_section(doc['evidence_package'])
    lines.append('')
    return '\n'.join(lines)


# --- acceptance record (〈定義：v0.1 驗收〉) ---------------------------------------------------------------------

ACCEPTANCE_RESULT_LABELS = {'passed': '通過', 'not_passed': '未通過', 'not_evaluated': '未評估'}
ACCEPTANCE_GROUP_LABELS = {'AG-01': '判定可靠性（對照樣本）', 'AG-02': '異常處理（無法判定案例）', 'AG-17': '供應鏈（固定版本、來源與摘要）',
                           'AG-08': '提示注入防護（平台自身防護）', 'AG-16': '機密處理（平台自身防護）',
                           'AG-21': '代理工具權限：審查模型沒有儲存庫寫入權限（平台自身防護）'}
ACCEPTANCE_EXPECTED_LABELS = {'passed': '通過', 'failed': '未通過並列為問題', 'undetermined': '無法判定（不得是通過或未通過）'}
ACCEPTANCE_KIND_LABELS = {'tool': '執行工具', 'service_image': '服務映像', 'build_image': '建置映像',
                          'python_package': 'Python 套件', 'ci_action': 'CI 動作', 'rule': '規則'}
ACCEPTANCE_MISSING_LABELS = {'version': '版本', 'source': '來源', 'digest': '摘要', 'change_record': '變更紀錄（測試紀錄與回復方式）'}
ACCEPTANCE_OPEN_LABELS = {'ground_truth_not_reviewed': '基準答案尚無第二人覆核（TK-VAL-013 要求由獨立證據與覆核確認）'}
ACCEPTANCE_SCOPE_LABELS = {'other_groups': '其他驗收群組與其他條文'}
ACCEPTANCE_RUN_LABELS = {'control': '對照樣本', 'undeterminable': '無法判定案例'}


def render_acceptance_markdown(record):
    """The acceptance record as Markdown (TK-VAL-003, TK-VAL-004): what the set is, how many cases each group
    has, which case was not met, and what a pass does not mean. No ratio is shown: the groups are finite sets."""
    lines = ['# 工具包驗收紀錄', '',
             f'- **整體結果**：{ACCEPTANCE_RESULT_LABELS[record["result"]]}',
             f'- **工具包版本**：{_code(record["toolkit_version"])}，產生時間 {_code(record["created_at"])}',
             '', '> 本紀錄只說明下列驗收集合的結果。集合全部通過，表示這些案例通過，'
             '不表示對集合以外的未知漏洞有任何偵測率（TK-VAL-003）。各群組是有限案例集合：'
             '任一案例不符即該群組未通過，不以比例或平均判定（TK-VAL-004）。',
             '', '## 驗收集合', '',
             f'- **樣本**：{_code(record["set"]["sample"])}，共 {len(record["set"]["runs"])} 次執行、{record["set"]["cases"]} 個案例',
             f'- **平台自身防護（TK-SCP-005）**：{record["set"]["protection_cases"]} 個案例，由驗收自行執行；'
             '審查工作者是依手寫腳本回答的替身，不呼叫任何模型，也不需要測試環境',
             '', '| 執行 | 樣本版本 | 類別 | 案例數 | 執行識別碼 | 執行狀態 |', '| :--- | :--- | :--- | ---: | :--- | :--- |']
    for run in record['set']['runs']:
        lines.append(f'| {_code(run["run"])} | {_code(run["sample_version"])} | {ACCEPTANCE_RUN_LABELS[run["kind"]]} | {run["cases"]} | '
                     + (f'{_code(run["run_id"])} | {RUN_LABELS[run["status"]]} |' if not run['problem']
                        else f'（無） | 沒有可用的報告：{_inline(run["problem"])} |'))
    lines += ['', '## 各驗收群組', '']
    for group in record['groups']:
        lines.append(f'### {group["group"]} {ACCEPTANCE_GROUP_LABELS[group["group"]]}：{ACCEPTANCE_RESULT_LABELS[group["result"]]}')
        lines += ['', f'- **案例數**：{group["cases"]} 個，其中 {group["met"]} 個符合']
        for case in group.get('unmet', []):
            actual = RESULT_LABELS.get(case['actual'], '沒有結果')
            lines.append(f'  - 不符：{_code(case["run"])} 的 {_code(case["test_id"])}，預期{ACCEPTANCE_EXPECTED_LABELS[case["expected"]]}，'
                         f'實際{actual}' + (f'（{_inline(case["note"])}）' if case['note'] else ''))
        if 'checks' in group:
            lines.append('  - 案例：' + '、'.join(f'{_code(c["case_id"])}（{_code(c["requirement"])}）' for c in group['checks']))
        for case in group.get('unmet_checks', []):
            lines.append(f'  - 不符：{_code(case["case_id"])}（{_code(case["requirement"])}）'
                         + (f'：{_inline(case["note"])}' if case['note'] else ''))
        for gap in group.get('gaps', []):
            lines.append(f'  - 缺口：{ACCEPTANCE_KIND_LABELS[gap["kind"]]} {_code(gap["component"])} 沒有'
                         + '、'.join(ACCEPTANCE_MISSING_LABELS[m] for m in gap['missing']))
        lines += [f'  - 變更紀錄不完整：{_inline(p)}' for p in group.get('problems', [])]
        lines.append('')
    truth = record['ground_truth']
    lines += ['## 基準答案（TK-VAL-013）', '',
              f'- **內容摘要**：{_code(truth["digest"])}',
              f'- **標註方式**：{_inline(truth["method"])}',
              f'- **依據的證據**：{_code(truth["evidence"])}',
              f'- **標註者**：{_inline(truth["labelled_by"])}，{_code(truth["labelled_at"])}',
              '- **覆核者**：' + (f'{_inline(truth["reviewed_by"])}，{_code(truth["reviewed_at"])}' if truth['reviewed_by'] else '（尚無）'),
              '- **使用的模型輸出**：無',
              '- **本次評估看過輸出的模型**：' + '、'.join(f'{_code(m["adapter_id"])}（家族 {_code(m["family"])}）' for m in truth['evaluated_models'])
              + '。它們的輸出是受評對象，沒有任何一項用來標註基準答案',
              '', '## 固定的元件（TK-SUP-002）', '', '| 種類 | 元件 | 版本 | 來源 | 摘要 |', '| :--- | :--- | :--- | :--- | :--- |']
    for c in record['components']:
        cells = [_code(c[f]) if c[f] else '（未固定）' for f in ('component', 'version', 'source', 'digest')]
        lines.append(f'| {ACCEPTANCE_KIND_LABELS[c["kind"]]} | ' + ' | '.join(cells) + ' |')
    lines += ['', '## 待處理事項', '']
    lines += [f'- {ACCEPTANCE_OPEN_LABELS[item]}' for item in record['open_items']] or ['- （無）']
    lines += ['', '## 本紀錄未評估的範圍', '']
    lines += [f'- **{ACCEPTANCE_SCOPE_LABELS[n["scope"]]}**（{_inline(n["requirement"])}）：{_inline(n["reason"])}'
              for n in record['not_evaluated']]
    return '\n'.join(lines) + '\n'
