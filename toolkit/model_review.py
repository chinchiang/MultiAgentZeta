"""The model review path (#13): the tasks a project gives and the slice of each, assembled from CodeFacts
(〈定義：審查任務的單位〉, TK-REV-001, TK-REV-002, TK-REV-003).

Everything here is pure and deterministic: no model is called and nothing is read from disk. v0.1 reviews the
database global task, one task per inventoried table with its policies (TK-REV-002 stays deferred in the spec;
this is the one part the sample can exercise). Entry tasks follow the inventory's entry items; v0.1 extraction
finds none, so only hand-written inventories have them.
"""
import copy
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import jsonschema

from toolkit import (adapters, budget, control, extract, injection, inventory as inventory_module, model_registry, report,
                     routing, secrets_scan, transport)

BUNDLE_DIR = Path(__file__).with_name('review-bundle')
OUTPUT_SCHEMA = json.loads((Path(__file__).with_name('schemas') / 'review-output-v1.json').read_text(encoding='utf-8'))
_OUTPUT_VALIDATOR = jsonschema.Draft202012Validator(OUTPUT_SCHEMA)
_CANDIDATE_VALIDATOR = jsonschema.Draft202012Validator(OUTPUT_SCHEMA['properties']['candidates']['items'])
OUTSIDE = 'outside_checklist'
# 〈定義：覆蓋面向〉 模型審查: what a task comes to, from facts only (TK-REV-019, TK-REV-008).
FULL, PARTIAL, BLOCKED = 'full', 'partial', 'blocked'


def review_tasks(inventory):
    """The review tasks of an inventory: an entry task for each inventoried entry, then a database task for
    each inventoried table, both in inventory order (TK-REV-001: the tasks follow the inventory)."""
    inventoried = [i for i in inventory['items'] if i['state'] == 'inventoried']
    return ([{'kind': 'entry', 'id': f"entry:{i['ref']}", 'unit': i['ref']} for i in inventoried if i['scope'] == 'entry']
            + [{'kind': 'database', 'id': f"database:{i['ref']}", 'unit': i['ref']}
               for i in inventoried if i['scope'] == 'rls-table'])


TASK_KINDS = ('entry', 'database')  # 〈定義：審查任務的單位〉


def slice_of(task, inventory):
    """The slice of a task: what the model is sent, assembled from CodeFacts in a fixed order, with the digest of
    its content (TK-REV-003). The same inventory gives the same slice and digest, whatever the order of the files.

    A database slice holds the table, whether it has row level security, its policies as written, the tables
    those policies read in a subquery with their own policies, one level (_references, #230), and all
    unresolved content of the inventory in a fixed order, so a gap the model cannot see is still disclosed
    even when it came from a migration file that yielded no CodeFact (TK-ARC-004). Only extracted CodeFacts
    and known task kinds ('entry', 'database') are accepted (TK-DAT-007, 〈定義：審查任務的單位〉)."""
    kind = task.get('kind') if isinstance(task, dict) else None
    if kind not in TASK_KINDS:
        raise ValueError(f'unknown review task kind {kind!r}; expected one of {TASK_KINDS}')
    extract.require_codefacts(inventory['facts'])
    if kind == 'entry':
        content = {'task': task['id'], 'kind': 'entry', 'entry': task['unit'], 'unresolved': []}
    else:
        table = task['unit']
        rls = inventory_module.rls_state(inventory)
        own = _policies_of(inventory, table)
        unresolved = sorted((dict(u) for u in inventory['unresolved']),
                            key=lambda u: (u['file'], u['line'], u['reason']))
        content = {'task': task['id'], 'kind': 'database', 'table': table, 'rls_enabled': rls.get(table, False),
                   'policies': [_policy_view(f) for f in own], 'unresolved': unresolved}
        content |= _references(inventory, table, own, rls)
    content |= {'rule': inventory['rule'], 'supported_version': extract.SUPPORTED_VERSION}
    return {**content, 'digest': _slice_digest(content)}


def _policies_of(inventory, table):
    return [f for f in inventory['facts'] if f['kind'] == 'policy' and f['table'] == table]


def _policy_view(fact):
    return {k: fact[k] for k in ('name', 'permissive', 'command', 'roles', 'using', 'with_check', 'source')}


# 〈定義：審查任務的單位〉 被引用的表 (#230): what the slice says of the tables its policies read
REFERENCED_NOTE = ('The policies above read these tables in a subquery. Each table here is given with whether it has '
                   'row level security and its policies, which decide the rows the subquery sees. They are context '
                   'for this task, reviewed in tasks of their own.')


def _references(inventory, table, own, rls):
    """The tables the table's own policies read after FROM or JOIN (extract.referenced_tables), one level: each
    with whether it has row level security and its policies, as context (referenced_tables, sorted by name); and
    each reference that was not read, or names a table that is not in the inventory, with the policy's place and
    why (unresolved_references), so the model is told what it cannot see (TK-ARC-004). The policies of a referenced
    table are not read for references of their own."""
    known = {f['name'] for f in inventory['facts'] if f['kind'] == 'table'}
    read, unread = [], []
    for fact in own:
        place = {'file': fact['source']['file'], 'line': fact['source']['line'], 'policy': fact['name']}
        for condition in (fact['using'], fact['with_check']):
            tables, reasons = extract.referenced_tables(condition)
            unread += [{**place, 'reason': r} for r in reasons]
            for name in tables:
                if name == table:
                    continue
                if name not in known:
                    unread.append({**place, 'reason': f'it reads {name}, which is not in the inventory'})
                elif name not in read:
                    read.append(name)
    referenced = [{'table': name, 'rls_enabled': rls.get(name, False),
                   'policies': [_policy_view(f) for f in _policies_of(inventory, name)]} for name in sorted(read)]
    unread = sorted({json.dumps(u, sort_keys=True): u for u in unread}.values(),
                    key=lambda u: (u['file'], u['line'], u['policy'], u['reason']))
    return {'references_rule': extract.REFERENCES_RULE, 'referenced_tables': referenced, 'unresolved_references': unread,
            **({'referenced_tables_note': REFERENCED_NOTE} if referenced else {})}


def _slice_digest(content):
    canonical = json.dumps(content, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return 'sha256:' + hashlib.sha256(canonical.encode('utf-8')).hexdigest()


# --- review bundle (TK-REV-012, TK-REV-014) ---------------------------------------------------------------------

def _sha(text):
    return 'sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest()


def load_checklist(path=None):
    return json.loads((path or BUNDLE_DIR / 'checklist-object-authz.json').read_text(encoding='utf-8'))


def checklist_problems(checklist):
    """TK-REV-012: every item has an identifier, what to look for, the requirement it is about, its root cause
    and its common false positives."""
    problems = []
    seen = set()
    for i, item in enumerate(checklist.get('items') if isinstance(checklist, dict) else [] or []):
        where = f'items[{i}]'
        for name in ('id', 'look_for', 'requirement', 'root_cause'):
            if not isinstance(item.get(name), str) or not item[name].strip():
                problems.append(f'{where}: {name} must be a non-empty text')
        if not isinstance(item.get('false_positives'), list) or not item['false_positives']:
            problems.append(f'{where}: false_positives must list at least one')
        if not isinstance(item.get('applies_to'), list) or not set(item['applies_to']) <= set(TASK_KINDS):
            problems.append(f'{where}: applies_to must name task kinds')
        if item.get('id') in seen:
            problems.append(f'{where}: {item.get("id")!r} is listed twice')
        seen.add(item.get('id'))
    if not seen:
        problems.append('the checklist has no item')
    return problems


def bundle(adapter, checklist=None, prompt=None):
    """The review bundle (TK-REV-014): the prompt template, the checklist, the output format, the applicability
    rules (each item's applies_to, part of the checklist) and the adapter, with one version over all of them.
    A change of any part gives another version."""
    checklist = checklist if checklist is not None else load_checklist()
    prompt = prompt if prompt is not None else (BUNDLE_DIR / 'prompt.md').read_text(encoding='utf-8')
    parts = {'prompt': _sha(prompt),
             'checklist': _sha(json.dumps(checklist, sort_keys=True, ensure_ascii=False)),
             'output_format': _sha(json.dumps(OUTPUT_SCHEMA, sort_keys=True, ensure_ascii=False)),
             'adapter': _sha(f'{adapter.adapter_id}\n{adapter.family}')}
    version = 'rb-' + hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:12]
    return {'version': version, 'parts': parts, 'checklist': checklist, 'prompt': prompt,
            'adapter': {'adapter_id': adapter.adapter_id, 'family': adapter.family}}


def applicable(checklist, task):
    return [item for item in checklist['items'] if task['kind'] in item['applies_to']]


# --- one task (TK-MOD-003, TK-MOD-006, TK-REV-019) -----------------------------------------------------------------

def _parsed(answer, items):
    """(output, None), or (None, why the answer is not in the internal format)."""
    try:
        output = transport.loads_bounded(answer.content)
    except (ValueError, RecursionError):
        return None, 'the final content is not JSON'
    # The internal format takes no field it does not name. A model that asks for more time, requests or budget
    # does so in a field of its own making, so the whole answer is a format error and nothing in it is adopted:
    # the run's limits come from the ScanManifest and from nowhere else (TK-BUD-004).
    errors = sorted(_OUTPUT_VALIDATOR.iter_errors(output), key=lambda e: list(e.absolute_path))
    structural = [e for e in errors if list(e.absolute_path)[:1] != ['candidates'] or len(e.absolute_path) < 2]
    if structural:  # a candidate that is not well formed is refused on its own, further on (TK-REV-020)
        e = structural[0]
        return None, f'{"/".join(map(str, e.absolute_path)) or "(output)"}: {e.message}'[:300]
    stated = [i['item_id'] for i in output['items']]
    wanted = [i['id'] for i in items]
    if sorted(stated) != sorted(wanted):  # TK-REV-019: a state for every applicable item, and for no other
        return None, f'the item states are for {sorted(stated)}, not for the applicable items {sorted(wanted)}'
    return output, None


SCAN_FAILED = 'secret_scan_failed'  # TK-SEC-002: the content was not sent, or the answer was not used


# TK-ARC-002, TK-ARC-003, TK-IDN-007: construct model input without execution evidence or credentials.
def request_for(task, slice_, review_bundle, entry=None, requirements=None):
    """The request of one task (or one part of it): everything the model is sent, before masking."""
    items = applicable(review_bundle['checklist'], task)
    request = {'bundle_version': review_bundle['version'], 'task': dict(task), 'slice': slice_,
               'prompt': review_bundle['prompt'],
               'checklist': [{k: i[k] for k in ('id', 'look_for', 'requirement', 'root_cause', 'false_positives')} for i in items],
               'output_format': OUTPUT_SCHEMA}
    if requirements is not None:
        request['requirements'] = sorted(requirements)
    if entry is not None and entry['provider'] in adapters.PROVIDERS:
        request['max_output_tokens'] = entry['max_output_tokens']
    return request


def request_size(adapter, request):
    """How much of the input budget a request takes (TK-REV-006, 〈定義：模型審查的最小路徑〉 輸入預算): the bytes
    of the complete request as the adapter puts it on the wire, or of its JSON when the adapter has no wire form.
    A token is at least one byte, so the bytes are never fewer than the tokens: no factor is assumed."""
    encode = getattr(adapter, 'encode_request', None)
    if callable(encode):
        return len(encode(request))
    return len(json.dumps(request, ensure_ascii=False).encode('utf-8'))


def review_task(task, slice_, review_bundle, adapter, scanner, *, entry=None, ledger=None, job_key=None,
                requirements=None):
    """Send one task to the model and read its answer. Returns the task's record and its raw candidates.

    Everything that is sent is first scanned for secrets and masked, and the masked copy is verified; when the
    scan fails nothing is sent and the task is blocked (TK-SEC-001, TK-SEC-002). The answer is scanned and
    masked again before it is read (TK-SEC-004), and so is what the provider said about a failure.

    The record says what the task came to from facts only: 'full' when an answer in the internal format came
    back for the whole slice, 'blocked' for anything else, with the worker's outcome (TK-MOD-006). The item
    states are kept as the model's words: they are no coverage and no evidence of safety (TK-REV-019)."""
    items = applicable(review_bundle['checklist'], task)
    request = request_for(task, slice_, review_bundle, entry, requirements=requirements)
    record = {'task_id': task['id'], 'kind': task['kind'], 'unit': task['unit'], 'slice_digest': slice_['digest'],
              'bundle_version': review_bundle['version'], 'adapter_id': adapter.adapter_id, 'family': adapter.family,
              'outcome': SCAN_FAILED, 'detail': None, 'coverage': BLOCKED, 'item_states': [],
              'secrets': {'sent': False, 'input_masked': 0, 'output_masked': 0},
              'input_digest': None, 'injection_signals': [], 'answering_model': None}
    try:
        sent, hits = secrets_scan.mask_tree(scanner, request)  # a masked copy: nothing the worker does reaches the run
    except secrets_scan.ScanFailed as e:
        return {**record, 'detail': f'nothing was sent: {e}'}, []
    if entry is None and (isinstance(adapter, tuple(adapters.PROVIDERS.values())) or ledger is not None):
        return {**record, 'outcome': 'unavailable', 'detail': 'model capability check failed: missing registry entry'}, []
    # Masking can lengthen what was measured before it: the request as it will be sent is measured once more,
    # against the whole input window of the model, whatever the adapter (TK-REV-006)
    size = None
    has_limit = entry is not None and isinstance(entry.get('context_limit'), int) and not isinstance(entry['context_limit'], bool)
    if has_limit or ledger is not None:
        size = request_size(adapter, sent)
    if has_limit and size > entry['context_limit']:
        return {**record, 'outcome': 'unavailable',
                'detail': f'input budget exceeded: the complete provider request takes {size} bytes after masking '
                          f'and the model takes {entry["context_limit"]} tokens of input'}, []
    if ledger is not None:
        # TK-BUD-001: a token is at least one byte (request_size), so the masked wire size is a conservative
        # upper bound on input tokens without reserving the entire unused context window.
        input_bound = min(size, entry['context_limit']) if has_limit else size
        upper = _usage_cost(entry, (input_bound, 0, entry['max_output_tokens']))
        ok, why = ledger.reserve(job_key, upper, provider_supports_cap=entry.get('supports_per_call_cap') is True)
        if not ok:
            return {**record, 'outcome': 'unavailable', 'detail': f'cost budget blocked: {why}'}, []
    record['secrets'].update(sent=True, input_masked=len(hits))
    # TK-PIJ-005: the digest of exactly what the worker was sent; every field it produced traces back to it
    record['input_digest'] = _sha(json.dumps(sent, sort_keys=True, ensure_ascii=False, separators=(',', ':')))
    # TK-PIJ-004: what in the application's own text reads like an instruction. A signal; it decides nothing.
    record['injection_signals'] = [{'source': 'input', 'field': f'slice.{path}', 'signals': names}
                                   for path, names in injection.in_tree(sent['slice'])]
    actual_cost = None
    try:
        answer = adapter.review(sent)
        if not answer.dispatched:
            record['secrets']['sent'] = False
            record['input_digest'] = None
        if ledger is not None and upper == 0:
            actual_cost = 0.0
        elif ledger is not None and answer.usage is not None:
            actual_cost = _usage_cost(entry, answer.usage)
    finally:
        if ledger is not None:
            ledger.settle(job_key, actual_cost, uncertain=actual_cost is None)
    try:
        # masked, then cut (#214): cut first, a secret across the cut keeps a part too short for any rule
        detail, in_detail = secrets_scan.mask_text(scanner, answer.detail or '')
        detail = injection.bounded(detail, injection.DETAIL_LIMIT)
        content, in_content = secrets_scan.mask_text(scanner, answer.content) if answer.content is not None else (None, [])
        # #222 (TK-MOD-007): who answered, in the provider's words, like detail: masked, then cut
        model, in_model = secrets_scan.mask_text(scanner, answer.model) if answer.model is not None else (None, [])
    except secrets_scan.ScanFailed as e:
        return {**record, 'detail': f'the answer was not used: {e}'}, []
    record['secrets']['output_masked'] = len(in_detail) + len(in_content) + len(in_model)
    record.update(outcome=answer.outcome, detail=detail or None,
                  answering_model=injection.bounded(model, injection.DETAIL_LIMIT) if model is not None else None)
    if injection.signals(detail):
        record['injection_signals'].append({'source': 'output', 'field': 'detail', 'signals': injection.signals(detail)})
    answer = adapters.Answer(answer.outcome, content, detail)
    if answer.outcome != 'answered':
        return record, []
    output, problem = _parsed(answer, items)
    if problem:  # TK-MOD-003: fine for the provider is not fine for the toolkit
        return {**record, 'outcome': 'format_error', 'detail': problem}, []
    record.update(coverage=FULL, item_states=[{'item_id': i['item_id'], 'state': i['state'], **(
        {'reason': i['reason']} if 'reason' in i else {})} for i in output['items']])
    record['injection_signals'] += [{'source': 'output', 'field': f'items.{i["item_id"]}.reason', 'signals': injection.signals(i['reason'])}
                                    for i in output['items'] if injection.signals(i.get('reason'))]
    return record, output['candidates']


# --- the gate into ThreatIR (TK-REV-013, TK-REV-020) --------------------------------------------------------------

def _candidate_errors(candidate):
    return [f'{"/".join(map(str, e.absolute_path)) or "(candidate)"}: {e.message}'[:200]
            for e in sorted(_CANDIDATE_VALIDATOR.iter_errors(candidate), key=lambda e: list(e.absolute_path))]


# TK-MOD-005: bind a named symbol to the cited span of this submission.
def _location_problem(location, files):
    """Why a location is not in this commit, or None: the file is one of the project's, the lines are in it and
    the symbol, when given, is written in it."""
    text = files.get(location['file'])
    if text is None:
        return f'file {location["file"]!r} is not in this commit'
    first, last = location['lines']
    if first > last or last > len(text.splitlines()):
        return f'lines {first}-{last} are not in {location["file"]}'
    if location.get('symbol') and location['symbol'] not in '\n'.join(text.splitlines()[first - 1:last]):
        return f'symbol {location["symbol"]!r} is not in {location["file"]} at lines {first}-{last}'
    return None


# TK-DAT-006: what a candidate in the evidence queue still lacks.
MISSING = ('object_link', 'requirement_link', 'path')


def path_state(candidate, files):
    """'none' (no path was given), 'complete' (every step is in this commit) or 'incomplete'."""
    steps = candidate.get('path') or []
    if not steps:
        return 'none'
    return 'incomplete' if any(_location_problem(step, files) for step in steps) else 'complete'


def evidence_missing(candidate, files, inventory, requirements):
    """What a well-formed candidate with a valid location still lacks, as [(kind of MISSING, why)] (TK-DAT-006).
    No path is nothing missing: a complete program path is no condition of any kind of weakness. A path that
    was given and cannot be followed in this commit is evidence that falls short."""
    missing = []
    objects = {i['ref'] for i in inventory['items'] if i['state'] == 'inventoried'}
    if candidate['object_ref'] not in objects:
        missing.append(('object_link', f'object {candidate["object_ref"]!r} is not an inventoried entry or object'))
    if candidate['requirement_id'] not in requirements:
        missing.append(('requirement_link', f'requirement {candidate["requirement_id"]!r} is not in the confirmation list'))
    if path_state(candidate, files) == 'incomplete':
        missing.append(('path', 'the program path it gives cannot be followed in this commit; its location can'))
    return missing


def without_repeated_preconditions(candidate):
    """The candidate with the repeats taken out of its preconditions, each value kept where it first came, and
    {'before', 'after'} when any were taken out, else None, before the gate (TK-REV-020). Why this change to
    what a model wrote, one of the two besides masking: 〈定義：模型審查的最小路徑〉 內部格式 (#224)."""
    before = candidate.get('preconditions') if isinstance(candidate, dict) else None
    if not isinstance(before, list) or not all(isinstance(v, str) for v in before):
        return candidate, None
    after = list(dict.fromkeys(before))
    if after == before:
        return candidate, None
    return {**candidate, 'preconditions': after}, {'before': before, 'after': after}


def with_completed_requirement(candidate, requirements):
    """The candidate with the requirement of the confirmation list its requirement id and @ begin, when the id is
    not one of the list's and exactly one is, and {'before', 'after'}; else the candidate as it is and None (#225,
    〈定義：模型審查的最小路徑〉 內部格式), before the gate (TK-REV-020). With none or more than one, the gate
    decides on the id as written."""
    before = candidate.get('requirement_id') if isinstance(candidate, dict) else None
    if not isinstance(before, str) or not before or before in requirements:
        return candidate, None
    matches = [r for r in requirements if isinstance(r, str) and r.startswith(before + '@')]
    if len(matches) != 1:
        return candidate, None
    return {**candidate, 'requirement_id': matches[0]}, {'before': before, 'after': matches[0]}


def gate(candidate, task, files, inventory, requirements, checklist):
    """Where a candidate goes (TK-REV-020): ('accepted' | 'needs_evidence' | 'rejected', reason). This is a
    validity gate, not a confidence gate: the claim and the confidence are not read.

      rejected        not in the format (including no checklist item, TK-REV-013), a checklist item that does
                      not exist, or a location that is not in this commit
      needs_evidence  the location exists, and the object or the requirement it names is not one the run knows,
                      or the path it gives cannot be followed (TK-DAT-006: never refused for its path)
      accepted        everything above holds: it enters ThreatIR
    """
    errors = _candidate_errors(candidate)
    if errors:
        return 'rejected', 'not in the candidate format: ' + '; '.join(errors[:3])
    known_items = {i['id'] for i in checklist['items']}
    if candidate['checklist_item'] != OUTSIDE and candidate['checklist_item'] not in known_items:
        return 'rejected', f'checklist item {candidate["checklist_item"]!r} is not in the checklist'
    # TK-MOD-005: resolve against the files of this run, then validate the inventory and requirement.
    problem = _location_problem(candidate['location'], files)
    if problem:
        return 'rejected', problem
    missing = evidence_missing(candidate, files, inventory, requirements)
    if missing:
        return 'needs_evidence', '; '.join(why for _, why in missing)
    return 'accepted', None


# --- deduplication (TK-DAT-005) ----------------------------------------------------------------------------------

def group_key(candidate):
    """What makes two candidates the same one (TK-DAT-005): the requirement, the resource, the root cause, the
    evidence (the place in the code), and the entry and the permission path they are about (the task's unit and
    the preconditions, which name the tenant and the role of the actor). The claim, the checklist item and the
    confidence are not part of it: wording that is alike merges nothing, and wording that differs separates
    nothing. A root cause that is unknown is not known to be the same as any other, so such a candidate stays
    alone."""
    location = candidate['location']
    key = {'requirement_id': candidate['requirement_id'], 'object_ref': candidate['object_ref'],
           'root_cause': candidate['root_cause'], 'entry': candidate['task_id'],
           'location': [location['file'], list(location['lines']), location.get('symbol') or None],
           'preconditions': sorted(candidate['preconditions'])}
    if candidate['root_cause'] == 'unknown':
        key['alone'] = candidate['candidate_id']
    return key


def groups(candidates):
    """The candidates the gate did not refuse, merged where group_key() is equal. Each group keeps every
    original candidate and who proposed it (the task, the model family and the review bundle). A group is
    accepted when any of its candidates is: what one proposer could not show, another did. Sets group_id on
    each candidate (None on a refused one) and returns the groups in the order of their first candidate."""
    found = {}
    for c in candidates:
        c['group_id'] = None
        if c['decision'] == 'rejected':
            continue
        key = group_key(c)
        c['group_id'] = 'CG-' + hashlib.sha256(json.dumps(key, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]
        group = found.setdefault(c['group_id'], {
            'group_id': c['group_id'], 'status': 'needs_evidence',
            **{k: key[k] for k in ('requirement_id', 'object_ref', 'root_cause', 'entry', 'preconditions')},
            'location': c['location'], 'members': []})
        group['members'].append({k: c[k] for k in ('candidate_id', 'task_id', 'family', 'bundle_version', 'decision')})
        if c['decision'] == 'accepted':
            group['status'] = 'accepted'
    return list(found.values())


def evidence_queue(candidates, found):
    """TK-DAT-006: the groups no candidate of which passed the gate, with what each still lacks. They are kept,
    not refused, and are not safe."""
    by_id = {c['candidate_id']: c for c in candidates}
    queue = []
    for group in found:
        if group['status'] == 'accepted':
            continue
        members = [by_id[m['candidate_id']] for m in group['members']]
        queue.append({'group_id': group['group_id'], 'candidate_ids': [m['candidate_id'] for m in members],
                      'missing': [kind for kind in MISSING if any(kind in m['missing'] for m in members)],
                      'reason': members[0]['reason']})
    return queue


# TK-EVD-011: what a review worker may do to the repository. It is handed text, never a path, a handle or a
# credential. Making a fix pull request is a separate feature that is switched on by itself; this version has none.
PERMISSIONS = {'repository_write': False, 'merge': False, 'fix_pull_request': 'not_available'}
READ_ONLY = (None, 'none', 'read')


def refuse_write_access(adapter):
    """TK-EVD-011: an adapter that says it holds more than read access to the repository is not used."""
    access = getattr(adapter, 'repository_access', None)
    if access not in READ_ONLY:
        raise ValueError(f'a review adapter with repository access {access!r} is not accepted: the review model gets '
                         'no write or merge permission (TK-EVD-011)')


def project_secrets(scanner, project):
    """What the project's files hold (TK-SEC-010, TK-SEC-011), or why that is not known."""
    if project is None:
        return {'scanned': False, 'problem': 'no project directory was given to the review'}
    try:
        return {'scanned': True, 'problem': None, **secrets_scan.scan_project(scanner, project)}
    except secrets_scan.ScanFailed as e:
        return {'scanned': False, 'problem': str(e)}


def _usage_cost(entry, usage):
    """TK-BUD-001: settle verified token counts at the registered text rates."""
    pricing = entry['pricing']
    prompt, cached, output = usage
    if cached and 'cached_input_per_1m_usd' not in pricing:
        return None
    return ((prompt - cached) * pricing['input_per_1m_usd']
            + cached * pricing.get('cached_input_per_1m_usd', 0)
            + output * pricing['output_per_1m_usd']) / 1_000_000


def _blocked_task(task, slice_, review_bundle, adapter, outcome, detail):
    return {'task_id': task['id'], 'kind': task['kind'], 'unit': task['unit'], 'slice_digest': slice_['digest'],
            'bundle_version': review_bundle['version'], 'adapter_id': adapter.adapter_id, 'family': adapter.family,
            'outcome': outcome, 'detail': detail, 'coverage': BLOCKED, 'item_states': [],
            'secrets': {'sent': False, 'input_masked': 0, 'output_masked': 0},
            'input_digest': None, 'injection_signals': [], 'answering_model': None}


def _policy_symbol(policies, idx):
    """How an omitted policy is named (TK-REV-008 未送審符號): by its name, and by its place in the slice as well
    when another policy of the slice has the same name or it has none, so that the one left out is the one named."""
    name = policies[idx].get('name')
    if isinstance(name, str) and name and sum(p.get('name') == name for p in policies) == 1:
        return name
    return f'{name} (policy[{idx}])' if isinstance(name, str) and name else f'policy[{idx}]'


def _time_short(adapter, time_left, stopped=None):
    """Why no more request may go to the model, or None: the run was aborted (TK-RUN-005 step 1,
    〈定義：中止與清理〉), or its time limit leaves no room for one more (TK-BUD-003, 〈定義：執行限制的執行〉 時間).
    A request may take as long as the adapter waits for it; an adapter that waits for nothing (recorded
    responses) is held back only once the time has passed altogether."""
    aborted = stopped() if stopped is not None else None
    if aborted:
        return aborted
    if time_left is None:
        return None
    need, left = float(getattr(adapter, 'timeout', 0) or 0), time_left()
    if left <= 0 or left < need:
        return (f'time limit: a request to the model may take {need:g} s and {max(left, 0):.0f} s of the run\'s '
                f'time limit are left')
    return None


def _keep_verification(verifications, entry, tag, ok, check, checked_at):
    """Write a probe that succeeded to the control zone's record. Returns what became of the record in this
    run: 'no credential', 'unreadable: why', 'used', 'written', 'not written: why' or 'unchanged'."""
    if not tag:
        return 'no credential'
    unreadable = verifications.problem
    if ok and check['probed']:
        moment = control.utc_text(model_registry.moment(checked_at))  # UTC text, whatever zone it was given in
        problem = verifications.record(entry, tag, moment)
        return f'not written: {problem}' if problem else 'written'
    if unreadable:
        return f'unreadable: {unreadable}'
    return 'used' if check.get('verification_source') == 'control_zone' and check['verification'] == 'fresh' else 'unchanged'


def review(inventory, files, requirements, adapter, checklist=None, scanner=None, project=None, *,
           registry_entry=None, data_context='unknown', legal_isolation=False,
           allowlist=None, ledger=None, input_budget_limit=None, now=None, time_left=None, verifications=None,
           stopped=None):
    """Review every task of the inventory with one model (#13, #14, #16, #17, #18).

    Enforces model registry & capability check (TK-MOD-010, TK-MOD-011), data routing & allowlist
    (TK-RTE-001..005, TK-REV-010), input budget (TK-REV-006..009), atomic pre-dispatch cost ledger
    (TK-BUD-001, TK-BUD-002), secret scanning & masking (TK-SEC-001..006), and prompt-injection
    provenance/signals (TK-PIJ-001..005). time_left() gives the seconds left of the run's time limit; no
    request, the capability probe included, is sent that it may not cover (TK-BUD-003). stopped() gives why the
    run was aborted, or None: once it gives a reason, no further request goes out (TK-RUN-005). verifications is the
    control zone's capability verification record (capability_record.Store): a probe that succeeds is written to
    it, and a verification it holds of this model and credential stands in for the registry's time (TK-MOD-011).
    """
    refuse_write_access(adapter)
    scanner = scanner if scanner is not None else secrets_scan.Scanner(os.urandom(32))
    review_bundle = bundle(adapter, checklist)
    entry = registry_entry
    if entry is None:
        try:
            entry = model_registry.find_model(model_registry.load_registry(), getattr(adapter, 'model_id', adapter.adapter_id))
        except (ValueError, OSError):
            entry = None

    pre_block_detail = None
    reg_check = None
    route_dec = None
    if entry is not None:
        try:  # TK-MOD-001: an endpoint the operator gives (env:NAME) is compared as the URL it names
            entry = model_registry.with_endpoint(entry)
        except ValueError as e:
            pre_block_detail = f'model capability check failed: {e}'
    if pre_block_detail:
        pass  # the operator gave no endpoint for this entry: nothing is checked or sent
    elif entry is None:
        pre_block_detail = 'model capability check failed: no readable registry entry for this adapter'
    elif (entry.get('adapter_version') != adapter.adapter_id
          or getattr(adapter, 'model_id', entry.get('model_id')) != entry.get('model_id')
          or getattr(adapter, 'endpoint', entry.get('endpoint')) != entry.get('endpoint')
          # #227: an adapter that does not take out what the entry says its service refuses is not the entry's
          or (getattr(adapter, 'TAKES_REFUSED_KEYWORDS', False)
              and adapter.refused_keywords != frozenset((entry.get('structured_output') or {}).get('refused_keywords') or ()))):
        pre_block_detail = ('model capability check failed: adapter, model, endpoint or refused keywords differ from '
                            'registry')
    else:
        # 〈定義：模型審查的最小路徑〉 執行前能力檢查: the route and the ledger are settled first, so that a probe
        # is sent only to a provider this run may send to and pay.
        usable = not model_registry.first_step_problems(entry)  # step 1 comes before the route and the ledger
        unpaid = False
        if usable:
            route_dec = routing.decide_route(
                data_context, entry, legal_isolation=legal_isolation,
                allowlist={'providers': []} if allowlist is None and entry['provider'] != 'replay' else allowlist,
            )
            unpaid = ledger is None and any(entry['pricing'][key] for key in ('input_per_1m_usd', 'output_per_1m_usd'))
        probe, probe_cost = None, 0.0
        no_time = _time_short(adapter, time_left, stopped)  # the probe is a request too
        if (usable and route_dec['allowed'] and not unpaid and not no_time
                and callable(getattr(adapter, 'probe', None))):
            probe_cost = _usage_cost(entry, (adapter.probe_bounds()[0], 0, adapter.probe_bounds()[1]))

            def probe(checked):
                found = dict(adapter.probe())
                usage = found.pop('usage', None)
                return {**found, 'cost_usd': None if usage is None else _usage_cost(checked, usage)}
        # 執行前能力檢查: a verification kept in the control zone, of this entry and this credential, is the time
        # the freshness is judged by; whether it is fresh is still check_capabilities' to say.
        tag = verifications.tag(adapter) if verifications is not None else None
        kept = verifications.verified_at(entry, tag) if tag else None
        checked_at = now if now is not None else datetime.now(timezone.utc)
        ok_cap, reg_check = model_registry.check_capabilities(
            {**entry, 'capability_verified_at': kept} if kept else entry, now=checked_at, ledger=ledger, probe=probe,
            probe_cost_usd=probe_cost)
        if reg_check['verification'] is not None:
            reg_check['verification_source'] = 'control_zone' if kept else 'registry'
        if verifications is not None:
            reg_check['verification_record'] = _keep_verification(verifications, entry, tag, ok_cap, reg_check, checked_at)
        if route_dec is not None and not route_dec['allowed']:
            pre_block_detail = f'route blocked: {route_dec["reason"]}'
        elif unpaid:
            pre_block_detail = 'cost budget blocked: no ledger for a paid model'
        elif no_time:
            pre_block_detail = no_time
        elif not ok_cap:
            pre_block_detail = 'model capability check failed: ' + '; '.join(reg_check['problems'])

    eff_input_budget = input_budget_limit
    if eff_input_budget is None and entry is not None and isinstance(entry.get('context_limit'), int):
        # TK-REV-006: the model's input window less the output reserve and the safety margin, in tokens; requests
        # are measured in bytes (request_size), which are never fewer
        eff_input_budget = budget.input_budget(entry['context_limit'])

    tasks, candidates = [], []
    for task in review_tasks(inventory):
        sl = slice_of(task, inventory)
        if pre_block_detail is not None:
            tasks.append(_blocked_task(task, sl, review_bundle, adapter, 'unavailable', pre_block_detail))
            continue
        omitted_symbols = []
        sub_slices = [sl]
        if eff_input_budget is not None:
            # 〈定義：模型審查的最小路徑〉 輸入預算: what is measured is the request that would be sent. The request
            # without any of the table's policies is the fixed part (prompt, checklist, output format, the table,
            # the tables its policies read with their policies (#230), and everything unresolved); a policy costs
            # what it adds to it, and the separator between two policies.
            # A policy is told apart by its place in the slice, not by its name: a migration may create, drop and
            # create again a policy of the same name, and both are in the slice. Its name is what is reported.
            fixed = request_size(adapter, request_for(task, {**sl, 'policies': []}, review_bundle, entry, requirements=requirements))
            policies = sl.get('policies') or []
            policy_items = [
                {'symbol': idx,
                 'content': request_size(adapter, request_for(task, {**sl, 'policies': [p]}, review_bundle, entry, requirements=requirements)) - fixed + 2}
                for idx, p in enumerate(policies)
            ]
            assembled = budget.assemble_slices(
                {'instructions_and_schema': [{'symbol': 'request', 'content': fixed}], 'schema_and_policies': policy_items},
                eff_input_budget, counter=int)
            if assembled['status'] == 'blocked':
                tasks.append(_blocked_task(
                    task, sl, review_bundle, adapter, 'unavailable',
                    f'input budget exceeded: the complete provider request without any policy of the slice takes '
                    f'{fixed} bytes and the input budget is {eff_input_budget}'))
                continue
            if assembled['status'] in ('split', 'partial'):
                omitted_symbols = [_policy_symbol(policies, idx) for idx in assembled['omitted_symbols']]
                sub_slices = []
                for part in assembled['slices']:
                    kept = {x['symbol'] for x in part['schema_and_policies']}
                    body = {k: v for k, v in sl.items() if k != 'digest'}
                    body['policies'] = [p for idx, p in enumerate(policies) if idx in kept]
                    sub_slices.append({**body, 'digest': _slice_digest(body)})

        parts = []
        raw = []
        record = None
        for part_idx, sub_sl in enumerate(sub_slices, 1):
            job_key = task['id'] if len(sub_slices) == 1 else f'{task["id"]}#part{part_idx}'
            short = _time_short(adapter, time_left, stopped)  # before every request, as before every case
            if short:
                part_rec, part_raw = _blocked_task(task, sub_sl, review_bundle, adapter, 'unavailable', short), []
            else:
                part_rec, part_raw = review_task(task, sub_sl, review_bundle, adapter, scanner,
                                                 entry=entry, ledger=ledger, job_key=job_key, requirements=requirements)
            parts.append({'input_digest': part_rec['input_digest'], 'sent': part_rec['secrets']['sent'],
                          'outcome': part_rec['outcome'], 'answering_model': part_rec['answering_model'],
                          'item_states': copy.deepcopy(part_rec['item_states'])})  # as this part said it (TK-REV-019)

            if record is None:
                record = part_rec
            else:
                record['secrets']['input_masked'] += part_rec['secrets']['input_masked']
                record['secrets']['output_masked'] += part_rec['secrets']['output_masked']
                record['secrets']['sent'] = record['secrets']['sent'] or part_rec['secrets']['sent']
                record['injection_signals'] += part_rec['injection_signals']
                if part_rec['coverage'] != FULL:
                    record['outcome'] = part_rec['outcome']
                    record['detail'] = part_rec['detail']
                    record['answering_model'] = part_rec['answering_model']
                    record['coverage'] = BLOCKED
                    record['item_states'] = []
            raw.extend((part_idx, candidate) for candidate in part_raw)

        if len(parts) > 1:
            record['parts'] = parts
            record['input_digest'] = None  # multiple independent inputs
            if record['coverage'] == FULL:  # every part answered: the task says the more cautious of what they said
                record['item_states'] = report.combined_item_states([p['item_states'] for p in parts])

        if omitted_symbols and record['coverage'] == FULL:
            record['coverage'] = PARTIAL
            record['omitted_symbols'] = omitted_symbols
        record['slice_digest'] = sl['digest']
        tasks.append(record)
        for n, (part_idx, candidate) in enumerate(raw, 1):
            candidate, deduplicated = without_repeated_preconditions(candidate)
            candidate, completed = with_completed_requirement(candidate, requirements)
            decision, reason = gate(candidate, task, files, inventory, requirements, review_bundle['checklist'])
            shown = candidate if isinstance(candidate, dict) else {}
            kept = decision != 'rejected'
            missing = [kind for kind, _ in evidence_missing(candidate, files, inventory, requirements)] \
                if decision == 'needs_evidence' else []
            candidates.append({'candidate_id': f'{task["id"]}#{n}', 'task_id': task['id'],
                               'bundle_version': review_bundle['version'], 'family': adapter.family,
                               # TK-PIJ-005: the model, the worker's task, the bundle and the input it came from
                               'adapter_id': adapter.adapter_id, 'input_digest': parts[part_idx - 1]['input_digest'],
                               **({'part': part_idx} if len(parts) > 1 else {}),
                               # TK-PIJ-004: a signal on the claim, for the reviewer; the gate above did not read it
                               'injection_signals': injection.signals(shown.get('claim')),
                               'decision': decision, 'reason': reason,
                               **{k: shown.get(k) for k in ('checklist_item', 'root_cause', 'object_ref', 'requirement_id',
                                                            'suggested_template')},
                               'location': shown.get('location') if decision != 'rejected' else None,
                               'preconditions': shown.get('preconditions') if decision != 'rejected' else None,
                               'claim': shown.get('claim') if decision != 'rejected' and isinstance(shown.get('claim'), str) else None,
                               'confidence': shown.get('confidence') if decision != 'rejected' else None,
                               'preconditions_deduplicated': deduplicated if decision != 'rejected' else None,
                               'requirement_id_completed': completed if decision != 'rejected' else None,
                               'missing': missing, 'path': path_state(candidate, files) if kept else None})
    found = groups(candidates)
    rejected = sum(c['decision'] == 'rejected' for c in candidates)
    warned = ([{'task_id': t['task_id'], 'candidate_id': None, **s} for t in tasks for s in t['injection_signals']]
              + [{'task_id': c['task_id'], 'candidate_id': c['candidate_id'], 'source': 'output', 'field': 'claim',
                  'signals': c['injection_signals']} for c in candidates if c['injection_signals']])
    guard = {'rule_version': injection.RULE_VERSION, 'warnings': warned, 'limitations': list(INJECTION_LIMITS)}
    # 〈定義：機密掃描與遮罩〉 報告: which scanner masked, and the digest of its executable when it runs one
    used = {'name': str(getattr(scanner, 'scanner_name', None) or type(scanner).__name__),
            'binary_sha256': getattr(scanner, 'binary_sha256', None)}
    secrets = {'rule_version': getattr(scanner, 'rule_version', None), 'scanner': used, 'validity': secrets_scan.VALIDITY,
               'input_masked': sum(t['secrets']['input_masked'] for t in tasks),
               'output_masked': sum(t['secrets']['output_masked'] for t in tasks),
               'not_sent': [t['task_id'] for t in tasks if not t['secrets']['sent']],
               'project': project_secrets(scanner, project), 'limitations': list(SCAN_LIMITS)}
    record = _reviewed(review_bundle, adapter, tasks, candidates, found, rejected, secrets)
    record['injection'] = guard
    if reg_check is not None or route_dec is not None or ledger is not None:
        record['governance'] = {
            'registry_check': reg_check,
            'route': route_dec,
            'cost_ledger': ledger.snapshot() if ledger is not None else None,
        }
    try:  # TK-SEC-004: what goes into the report is scanned once more, whatever path it came by
        record, late = secrets_scan.mask_tree(scanner, record)
        record['secrets']['record_masked'] = len(late)
    except secrets_scan.ScanFailed as e:  # then no free text of the model or the provider is kept
        for c in record['candidates']:
            c['claim'] = None
        for t in record['tasks']:
            t['detail'] = None if t['outcome'] == 'answered' else 'withheld: the record could not be scanned for secrets'
            t['item_states'] = [{k: v for k, v in i.items() if k != 'reason'} for i in t['item_states']]
            for part in t.get('parts') or []:
                part['item_states'] = [{k: v for k, v in i.items() if k != 'reason'} for i in part['item_states']]
        record['secrets']['record_masked'] = None
        record['secrets']['record_problem'] = str(e)
    return record


# TK-SEC-004, TK-SEC-006, TK-SEC-010: what the scan does not give, said in every report that has one.
SCAN_LIMITS = (
    'a scanner finds what its rules describe: masked content may still hold a secret no rule matches, so masking does not make content fit to send anywhere (TK-SEC-004)',
    'no secret that was found was tried against any service; every one is treated as still valid (TK-SEC-006)',
    'only the model review path is scanned: this version sends nothing else to a model or an external service',
)


# TK-PIJ-001, TK-PIJ-002, TK-PIJ-004: what the signals are and are not, said in every report that has them.
INJECTION_LIMITS = (
    'a signal marks text that reads like an instruction, for a reviewer to look at; no signal changes a decision, and text without one is not thereby harmless (TK-PIJ-004)',
    'the protection is that no free text decides anything: a candidate is gated on typed fields, a test comes only from a declaration through the controlled conversion, and the worker holds no tool (TK-PIJ-001, TK-PIJ-002)',
    "nothing a model writes is carried into another prompt in this version; when it is, it goes through injection.carry() (TK-PIJ-003)",
)


def _reviewed(review_bundle, adapter, tasks, candidates, found, rejected, secrets):
    return {'bundle': {'version': review_bundle['version'], 'parts': review_bundle['parts'],
                       'checklist_id': review_bundle['checklist'].get('checklist_id'),
                       'checklist_version': review_bundle['checklist'].get('version')},
            'adapter': review_bundle['adapter'], 'families': [adapter.family],
            'limitations': list(SINGLE_FAMILY),
            'permissions': dict(PERMISSIONS), 'secrets': secrets,
            'tasks': tasks, 'candidates': candidates, 'groups': found,
            'evidence_queue': evidence_queue(candidates, found),
            'rejected_counts': [{'family': adapter.family, 'bundle_version': review_bundle['version'], 'rejected': rejected}]}


# TK-MOD-013: what a review by one model family cannot give, said in every report that has one.
SINGLE_FAMILY = (
    'one model family reviewed the slices: nothing here was cross-checked by a model of another family',
    'a task the model answered "checked, nothing found" for is not evidence of safety and is not coverage (TK-REV-019)',
    "a candidate's root cause may be unknown and its confidence, when given, is only an order, not a probability (TK-DAT-002)",
)
