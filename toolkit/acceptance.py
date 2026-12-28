"""Acceptance of the toolkit against its control samples (〈定義：v0.1 驗收〉; TK-VAL-003, TK-VAL-004, TK-VAL-013,
TK-SUP-002).

Interface:
  ground_truth_problems(doc) -> [problem]
  components(matrix, lock_text, workflows, template) -> [component]
  kind_pins(components, lock_text) -> {kind: digest}
  evaluate(ground_truth, reports, components, changes, kinds=…) -> acceptance record
  main(argv, out, err) -> exit status

The ground truth says, for each run of a sample version, what every case must come to. evaluate() compares it
with the reports of those runs, group by group (〈定義：驗收群組〉). Each group is a finite set of cases: one
case that does not come to its expected result fails the group, and nothing is averaged. A group that passed
means this set passed; it is no detection rate for vulnerabilities outside the set.

The record uses codes only; report.render_acceptance_markdown() gives it its Chinese text (rule 10).
"""
import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import toolkit
from toolkit import control, e1, extract, model_review, policy, protection, report, scan, transport

EXPECTED = ('passed', 'failed', 'undetermined')
NON_VERDICT_RESULTS = ('blocked', 'error', 'untested', 'cancelled', 'unsupported')
SOURCE_FIELDS = ('method', 'evidence', 'labelled_by', 'labelled_at')
CASE_GROUPS = {'control': 'AG-01', 'undeterminable': 'AG-02'}  # the group an expected verdict is counted in
SUPPLY_CHAIN = 'AG-17'
# 〈定義：v0.1 驗收〉 未評估: what this acceptance does not evaluate, and why (TK-SCP-005 is accepted in v0.1b).
# 〈定義：v0.1 驗收〉 平台自身防護 (TK-SCP-005): the groups its cases are counted in.
PROTECTION_GROUPS = ('AG-08', 'AG-16', 'AG-21')
PROTECTION_FIELDS = ('case_id', 'group', 'requirement', 'expected', 'basis')
NOT_EVALUATED = (
    {'scope': 'other_groups', 'requirement': '〈定義：驗收群組〉',
     'reason': 'the sample set evaluates finite cases only; supplemental local tests do not establish '
               'independent acceptance of every mandatory requirement'},
)


def _texts(value):
    return isinstance(value, str) and bool(value.strip())


def _independent(source):
    reviewer, author = source.get('reviewed_by'), source.get('labelled_by')
    return (_texts(reviewer) and _texts(author)
            and reviewer.strip().casefold() != author.strip().casefold())


def ground_truth_problems(doc):
    """Why a ground truth cannot be used, as text; an empty list when it can. TK-VAL-013: its source names how
    and by whom the cases were labelled and holds no model output."""
    if not isinstance(doc, dict):
        return ['the ground truth must be an object']
    problems = []
    source = doc.get('source')
    if not isinstance(source, dict):
        problems.append('source must say how the cases were labelled')
    else:
        problems += [f'source.{name} must be a non-empty text' for name in SOURCE_FIELDS if not _texts(source.get(name))]
        if source.get('model_outputs') != []:
            problems.append('source.model_outputs must be an empty list: a ground truth is not labelled from the '
                            'output of a model (TK-VAL-013)')
        if (source.get('reviewed_by') is None) != (source.get('reviewed_at') is None):
            problems.append('source.reviewed_by and source.reviewed_at are given together or not at all')
        if source.get('reviewed_by') is not None and (not _texts(source.get('reviewed_by')) or not _texts(source.get('reviewed_at'))):
            problems.append('source.reviewed_by and source.reviewed_at must be non-empty texts')
        if _texts(source.get('reviewed_by')) and not _independent(source):
            problems.append('source.reviewed_by must be someone other than source.labelled_by')
    problems += _protection_problems(doc)
    runs = doc.get('runs')
    if not isinstance(runs, list) or not runs:
        return problems + ['runs must list at least one run']
    names = set()
    for i, run in enumerate(runs):
        where = f'runs[{i}]'
        if not isinstance(run, dict) or not _texts(run.get('run')) or not _texts(run.get('sample_version')):
            problems.append(f'{where} must name its run and its sample_version')
            continue
        if run['run'] in names:
            problems.append(f'{where}: run {run["run"]!r} is listed twice')
        names.add(run['run'])
        if run.get('kind') not in CASE_GROUPS:
            problems.append(f'{where}: kind must be one of {sorted(CASE_GROUPS)}')
        if 'source_digest' in run and not (isinstance(run['source_digest'], str) and re.fullmatch(_SHA256, run['source_digest'])):
            problems.append(f'{where}: source_digest must be a sha256 digest (sha256:<64 hex>)')
        cases = run.get('cases')
        if not isinstance(cases, list) or not cases:
            problems.append(f'{where} must list at least one case')
            continue
        seen = set()
        for case in cases:
            if not isinstance(case, dict) or not _texts(case.get('test_id')):
                problems.append(f'{where}: every case names its test_id')
                continue
            if case['test_id'] in seen:
                problems.append(f'{where}: case {case["test_id"]!r} is listed twice')
            seen.add(case['test_id'])
            if case.get('expected') not in EXPECTED:
                problems.append(f'{where}: case {case["test_id"]!r} expects one of {list(EXPECTED)}')
            if 'expected_fault' in case and not _texts(case['expected_fault']):
                problems.append(f'{where}: case {case["test_id"]!r} expected_fault must be a non-empty text')
            if 'expected_results' in case:
                er = case['expected_results']
                if not isinstance(er, list) or not er or not all(r in NON_VERDICT_RESULTS for r in er):
                    problems.append(f'{where}: case {case["test_id"]!r} expected_results must list non-verdict results from {list(NON_VERDICT_RESULTS)}')
            if not _texts(case.get('basis')):
                problems.append(f'{where}: case {case["test_id"]!r} must state the basis of its expected result')
    return problems


def _protection_problems(doc):
    """Why the platform-protection cases of a ground truth cannot be used (TK-SCP-005, TK-VAL-013). A case states
    what must hold and on what basis, and nothing else: no answer of a model has a place in it. Nobody who
    labelled or reviewed the ground truth is the model stand-in the cases are run with."""
    cases = doc.get('protection')
    if not isinstance(cases, list) or not cases:
        return ['protection must list the platform-protection cases (TK-SCP-005)']
    problems, seen = [], set()
    for i, case in enumerate(cases):
        where = f'protection[{i}]'
        if not isinstance(case, dict) or not all(_texts(case.get(k)) for k in PROTECTION_FIELDS):
            problems.append(f'{where} must give {list(PROTECTION_FIELDS)} as non-empty texts')
            continue
        extra = sorted(set(case) - set(PROTECTION_FIELDS))
        if extra:
            problems.append(f'{where}: unknown fields {extra}; a case holds no answer of a model (TK-VAL-013)')
        if case['group'] not in PROTECTION_GROUPS:
            problems.append(f'{where}: group must be one of {list(PROTECTION_GROUPS)}')
        if case['expected'] != 'holds':
            problems.append(f'{where}: expected must be "holds"')
        if case['case_id'] in seen:
            problems.append(f'{where}: case {case["case_id"]!r} is listed twice')
        seen.add(case['case_id'])
    source = doc.get('source') if isinstance(doc.get('source'), dict) else {}
    workers = set(protection.WORKER.values())
    for name in ('labelled_by', 'reviewed_by'):
        if source.get(name) in workers:
            problems.append(f'source.{name} is the model the cases are run with: a model does not label its own ground truth (TK-VAL-013)')
    return problems


def _protection(ground_truth, checks):
    """The platform-protection cases of the ground truth, each run once: [{'group', 'case_id', 'requirement',
    'met', 'note'}]. The group and the requirement a case is counted under are the ground truth's; a case whose
    check is filed under another group here is not met."""
    out = []
    for case in ground_truth['protection']:
        met, note = protection.run(case['case_id'], checks)
        filed = (checks if checks is not None else protection.CASES).get(case['case_id'])
        if filed and (filed[0], filed[1]) != (case['group'], case['requirement']):
            met, note = False, f'the check is for {filed[1]} in {filed[0]}, not for {case["requirement"]} in {case["group"]}'
        out.append({'group': case['group'], 'case_id': case['case_id'], 'requirement': case['requirement'], 'met': met, 'note': note})
    return out


# --- supply chain (TK-SUP-002) -----------------------------------------------------------------------------------

def _file_digest(path):
    return control.file_digest(path)


def _component(kind, name, version, source, digest):
    return {'component': name, 'kind': kind, 'version': version or None, 'source': source or None, 'digest': digest or None}


def _image(kind, name, pinned):
    image = pinned.get('image') if isinstance(pinned, dict) else None
    tag = image.rpartition(':')[2] if isinstance(image, str) and ':' in image.rpartition('/')[2] else None
    return _component(kind, name, tag, image, pinned.get('digest') if isinstance(pinned, dict) else None)


LOCKED = re.compile(r'^([A-Za-z0-9._-]+)==([^\s\\]+)')
# The key `uses` however YAML lets it be written, as docs/toolkit/tools/build.py reads it (block or flow mapping,
# quoted, spaces before the colon), with the comment after the value, which names the version of a pinned action.
USES = re.compile(r'(?:^[ \t]*(?:-[ \t]*)?|[{,][ \t]*)(["\']?)uses\1[ \t]*:[ \t]*'
                  r'("[^"\n]*"|\'[^\'\n]*\'|[^\s,}#]*)[^#\n]*(?:#[ \t]*(\S+))?', re.M)
COMMIT = re.compile(r'[0-9a-f]{40}')
UNREADABLE_ACTION = '(a uses: whose action is not on the same line)'


def components(matrix, lock_text, workflows, template):
    """Everything the toolkit runs or judges with that comes from outside its own code or decides its verdicts,
    each with the version, source and digest it is pinned to; None for what is not pinned (TK-SUP-002).

    matrix is the support matrix, lock_text the text of requirements.lock, workflows {file name: text} of the
    CI workflows, template the S2 policy template."""
    found = []
    for name, tool in sorted((matrix.get('tools') or {}).items()):
        # a toolchain is pinned by all the files it installs, its launcher being one of them (check_rust_toolchain)
        digest = tool.get('toolchain_sha256') or tool.get('binary_sha256')
        found.append(_component('tool', name, tool.get('version'), tool.get('source'), f'sha256:{digest}' if digest else None))
    found += [_image('service_image', name, pinned) for name, pinned in sorted((matrix.get('services') or {}).items())]
    found += [_image('build_image', name, pinned) for name, pinned in sorted((matrix.get('build_images') or {}).items())]
    package = None
    for line in lock_text.splitlines():
        locked = LOCKED.match(line.strip())
        if locked:
            package = _component('python_package', locked[1], locked[2], 'PyPI, toolkit/requirements.lock', None)
            found.append(package)
        elif package and '--hash=' in line:
            digest = line.split('--hash=', 1)[1].split()[0].rstrip('\\')
            package['digest'] = f'{package["digest"]}, {digest}' if package['digest'] else digest
    actions = {}
    for file, text in sorted(workflows.items()):
        for _, used, comment in USES.findall(text):
            used = used.strip('\'"')
            if used.startswith(('./', 'docker://')):
                continue
            if not used or used[0] in '|>':  # its action is on the lines after: not one that can be read here
                actions[('', used)] = _component('ci_action', UNREADABLE_ACTION, None, None, None)
                continue
            name, _, ref = used.partition('@')
            if COMMIT.fullmatch(ref):
                actions[(name, ref)] = _component('ci_action', name, comment or None, f'github.com/{name}', f'git:{ref}')
            else:  # an action named by a tag or a branch, or by nothing that can be read here, is not pinned
                actions[(name, ref)] = _component('ci_action', name, ref or None, f'github.com/{name}', None)
    found += [actions[key] for key in sorted(actions)]
    found.append(_component('rule', template.get('policy_template_id'), str(template.get('version')),
                            'toolkit/policy-templates', policy.template_digest(template)))
    found.append(_component('rule', extract.RULE, extract.RULE.rpartition('-')[2], 'toolkit/extract.py',
                            _file_digest(extract.__file__)))
    checklist = model_review.load_checklist()  # TK-REV-012: the review checklist is a rule of the toolkit too
    found.append(_component('rule', f'checklist-{checklist["checklist_id"]}', str(checklist['version']), 'toolkit/review-bundle',
                            _file_digest(model_review.BUNDLE_DIR / 'checklist-object-authz.json')))
    return found


def kind_pins(found, lock_text):
    """〈定義：v0.1 驗收〉 變更紀錄: what a change record that names every component of a kind ("kind:<kind>")
    compares, by kind. The Python packages are pinned by requirements.lock, whose digest it is; the CI actions are
    pinned by their uses: lines, and it is the digest of what those pin (each action and its commit, or its tag
    when there is no commit), so a change to a workflow that pins the same actions needs no new record. The other
    kinds have no content of their own here: a record names each of their components."""
    actions = sorted([c['component'], c['digest'] or f'ref:{c["version"]}'] for c in found if c['kind'] == 'ci_action')
    return {'python_package': _sha256(lock_text),
            'ci_action': _sha256(json.dumps(actions, separators=(',', ':')))}


def _sha256(text):
    return control.text_digest(text)


# 〈定義：v0.1 驗收〉 (#177): what a digest of each kind looks like. One that does not look like it pins nothing.
_SHA256 = r'sha256:[0-9a-f]{64}'
DIGEST_SHAPE = {'tool': re.compile(_SHA256), 'service_image': re.compile(_SHA256), 'build_image': re.compile(_SHA256),
                'rule': re.compile(_SHA256), 'ci_action': re.compile(r'git:[0-9a-f]{40}'),
                'python_package': re.compile(rf'{_SHA256}(?:, {_SHA256})*')}


def is_digest(component):
    """Whether the component's digest is one of its kind."""
    shape, digest = DIGEST_SHAPE.get(component.get('kind')), component.get('digest')
    return bool(shape and isinstance(digest, str) and shape.fullmatch(digest))


def pinned_now(component):
    """What a change record must have tested for this component (〈定義：v0.1 驗收〉 變更紀錄): the digest of an
    outside component; the version of a rule of the toolkit, whose file digest changes with any change of its code,
    which the commit under test pins already."""
    return component['version'] if component['kind'] == 'rule' else component['digest']


def _supply_chain(found, changes, kinds=None):
    """AG-17 on the pinned components and the record of their changes: every component has a version, a source
    and a digest, and a change record that has a test record and a way back says it was tested pinned to what it is
    pinned to now. A record names a component, or every component of a kind, and gives in `pinned` what that was
    pinned to when the run it cites tested it (kinds: kind_pins). A record that names something without saying
    what it was pinned to counts for nothing. A component named only by records of other content is not covered:
    the run they cite did not test what is pinned now."""
    kinds = kinds or {}
    tested = {}  # component name, or 'kind:<kind>' -> the pins the complete records say were tested
    problems = []
    for i, change in enumerate(changes if isinstance(changes, list) else []):
        whole = (isinstance(change, dict) and all(_texts(change.get(f)) for f in ('date', 'test_record', 'rollback'))
                 and isinstance(change.get('components'), list) and isinstance(change.get('pinned'), dict))
        if not whole:
            problems.append(f'changes[{i}] lacks its date, components, pinned, test_record or rollback')
            continue
        names = [c for c in change['components'] if isinstance(c, str)]
        unsaid = [c for c in names if not _texts(change['pinned'].get(c))]
        kinds_without = [c for c in names if c.startswith('kind:') and c[5:] not in kinds]
        if unsaid:
            problems.append(f'changes[{i}] does not say what {", ".join(unsaid)} was pinned to when it was tested')
        if kinds_without:
            problems.append(f'changes[{i}] names {", ".join(kinds_without)}, a kind with no content of its own to '
                            f'compare; it names each of its components instead')
        if unsaid or kinds_without:
            continue
        for name in names:
            tested.setdefault(name, set()).add(change['pinned'][name])
    gaps = []
    for c in found:
        # a digest that is not one of its kind (a tag, too few digits, a list) is no digest
        missing = [f for f in ('version', 'source', 'digest') if not c[f] or (f == 'digest' and not is_digest(c))]
        if missing:
            gaps.append({'component': c['component'], 'kind': c['kind'], 'missing': missing})
        kind = f'kind:{c["kind"]}'
        named = c['component'] in tested or kind in tested
        now = pinned_now(c) if 'digest' not in missing else None
        covered = (c['component'] in tested and (now is None or now in tested[c['component']])) or \
                  (kind in tested and kinds.get(c['kind']) in tested[kind])
        if not named:
            gaps.append({'component': c['component'], 'kind': c['kind'], 'missing': ['change_record']})
        elif not covered:
            gaps.append({'component': c['component'], 'kind': c['kind'], 'missing': ['tested_pin']})
    return {'group': SUPPLY_CHAIN, 'kind': 'finite_set', 'cases': len(found),
            'met': len(found) - len({g['component'] for g in gaps}),
            'result': 'passed' if found and not gaps and not problems else 'not_passed',
            'gaps': gaps, 'problems': problems}


# --- cases (TK-VAL-003, TK-VAL-004) ------------------------------------------------------------------------------

def _case(run, case, doc, problem):
    """One case of the ground truth against the report of its run."""
    records = {e.get('test_id'): e for e in (doc or {}).get('execution_records', [])}
    record = records.get(case['test_id'])
    actual = record.get('result') if record else None
    expected = case['expected']
    note = problem or ('no record of this case in the report' if record is None else None)
    if problem or record is None:
        met = False
    elif expected == 'undetermined':  # TK-VAL-001: a case that cannot be judged is never a verdict
        met = actual not in ('passed', 'failed') and doc.get('status') != 'completed'
        if met and 'expected_fault' in case and record.get('fault') != case['expected_fault']:
            met = False
            note = f"expected fault {case['expected_fault']!r}, got {record.get('fault')!r}"
        if met and 'expected_results' in case and actual not in case['expected_results']:
            met = False
            note = f"expected result in {case['expected_results']!r}, got {actual!r}"
    elif expected == 'failed':  # found, and reported as a finding
        met = actual == 'failed' and any(record.get('id') in (f.get('execution_record_ids') or [])
                                         for f in doc.get('findings', []))
    else:
        met = actual == 'passed'
    return {'run': run['run'], 'sample_version': run['sample_version'], 'test_id': case['test_id'],
            'expected': expected, 'actual': actual, 'met': met, 'note': note}


def _model_names(model):
    """Case-folded identifiers of an evaluated model/adapter (TK-VAL-013)."""
    return {v.strip().casefold() for v in model.values() if isinstance(v, str) and v.strip()}


def evaluate(ground_truth, reports, found, changes, now=None, checks=None, kinds=None):
    """The acceptance record. reports maps the name of each run of the ground truth to its report, or to None
    when there is none. A report that does not validate, shares a run_id with another run, mismatches the run's
    pinned source_digest, or was produced by another toolkit_version counts for nothing: every case of its run is
    unmet. The platform-protection cases are run here, each once (toolkit.protection; checks replaces them in a
    test). kinds is kind_pins() of the components, for the change records that name a whole kind.
    Raises ValueError when the ground truth itself cannot be used, or when any evaluated model's identity matches
    the ground truth's labeller or reviewer (TK-VAL-013)."""
    problems = ground_truth_problems(ground_truth)
    if problems:
        raise ValueError('the ground truth cannot be used: ' + '; '.join(problems))
    # TK-VAL-013: every model whose output was looked at in this evaluation; none of it labels or reviews the ground truth
    evaluated_list = [dict(protection.WORKER)] + [
        dict(doc['model_review']['adapter']) for doc in reports.values()
        if isinstance(doc, dict) and isinstance(doc.get('model_review'), dict) and isinstance(doc['model_review'].get('adapter'), dict)]
    evaluated_models = [m for n, m in enumerate(evaluated_list) if m not in evaluated_list[:n]]
    source = ground_truth['source']
    model_ids = set().union(*(_model_names(m) for m in evaluated_models))
    for field in ('labelled_by', 'reviewed_by'):
        who = source.get(field)
        if _texts(who) and who.strip().casefold() in model_ids:
            raise ValueError(
                f'the ground truth cannot be used: source.{field} ({who!r}) matches an evaluated model: '
                f'a model does not label or review its own ground truth (TK-VAL-013)')
    # First pass: validate each run's report and detect duplicate run_ids across runs (〈定義：v0.1 驗收〉).
    validated = {}
    run_id_uses = {}
    for run in ground_truth['runs']:
        doc = reports.get(run['run'])
        invalid = None if doc is None else report.validate(doc)
        problem = ('no report of this run' if doc is None else
                   'the report of this run is not valid: ' + '; '.join(invalid[:3]) if invalid else None)
        if not problem:
            rid = doc.get('run_id')
            if _texts(rid):
                run_id_uses.setdefault(rid, []).append(run['run'])
        validated[run['run']] = (doc, problem)
    cases, runs = [], []
    for run in ground_truth['runs']:
        doc, problem = validated[run['run']]
        if not problem:
            rid = doc.get('run_id')
            if _texts(rid) and len(run_id_uses.get(rid, ())) > 1:
                others = [r for r in run_id_uses[rid] if r != run['run']]
                problem = f"run_id {rid!r} is shared with run {', '.join(others)}: each run must have its own scan report"
            elif 'source_digest' in run and (doc.get('manifest') or {}).get('source_digest') != run['source_digest']:
                actual = (doc.get('manifest') or {}).get('source_digest')
                problem = (f"report source_digest {actual!r} does not match ground truth "
                           f"{run['source_digest']!r} for {run['sample_version']}")
            elif doc.get('toolkit_version') != toolkit.__version__:
                problem = (f"report toolkit_version {doc.get('toolkit_version')!r} does not match "
                           f"this toolkit {toolkit.__version__!r}")
        runs.append({'run': run['run'], 'sample_version': run['sample_version'], 'kind': run['kind'],
                     'cases': len(run['cases']), 'run_id': None if problem else doc.get('run_id'),
                     'status': None if problem else doc.get('status'), 'problem': problem})
        for case in run['cases']:
            group = CASE_GROUPS['undeterminable' if case['expected'] == 'undetermined' else 'control']
            cases.append({'group': group, **_case(run, case, None if problem else doc, problem)})
    groups = []
    for group in sorted(set(CASE_GROUPS.values())):
        mine = [c for c in cases if c['group'] == group]
        groups.append({'group': group, 'kind': 'finite_set', 'cases': len(mine), 'met': sum(c['met'] for c in mine),
                       'result': 'not_evaluated' if not mine else 'passed' if all(c['met'] for c in mine) else 'not_passed',
                       'unmet': [{k: c[k] for k in ('run', 'test_id', 'expected', 'actual', 'note')} for c in mine if not c['met']]})
    protected = _protection(ground_truth, checks)
    for group in PROTECTION_GROUPS:
        mine = [c for c in protected if c['group'] == group]
        groups.append({'group': group, 'kind': 'finite_set', 'cases': len(mine), 'met': sum(c['met'] for c in mine),
                       'result': 'not_evaluated' if not mine else 'passed' if all(c['met'] for c in mine) else 'not_passed',
                       'unmet_checks': [{k: c[k] for k in ('case_id', 'requirement', 'note')} for c in mine if not c['met']],
                       'checks': [{k: c[k] for k in ('case_id', 'requirement', 'met')} for c in mine]})
    groups.append(_supply_chain(found, changes, kinds))
    reviewed = _texts(source.get('reviewed_by'))
    open_items = [] if reviewed else ['ground_truth_not_reviewed']
    evaluated = [g for g in groups if g['result'] != 'not_evaluated']
    finite_result = 'passed' if evaluated and all(g['result'] == 'passed' for g in evaluated) else 'not_passed'
    missing_reports = any(r['problem'] == 'no report of this run' for r in runs)
    not_evaluated = [dict(n) for n in NOT_EVALUATED]
    if missing_reports:
        overall_status = 'blocked'
    elif finite_result != 'passed':
        overall_status = 'not_passed'
    elif not_evaluated or len(evaluated) != len(groups):
        overall_status = 'partial'
    elif open_items:
        overall_status = 'pending_review'
    else:
        overall_status = 'passed'
    return {'acceptance_version': '1', 'created_at': now or control.utc_text(datetime.now(timezone.utc)),
            'toolkit_version': toolkit.__version__,
            'result': finite_result, 'overall_status': overall_status,
            'set': {'sample': ground_truth.get('sample'), 'runs': runs, 'cases': len(cases),
                    'protection_cases': len(protected)},
            'groups': groups,
            'ground_truth': {'digest': 'sha256:' + hashlib.sha256(json.dumps(
                ground_truth, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
                'method': source['method'], 'evidence': source['evidence'], 'labelled_by': source['labelled_by'],
                'labelled_at': source['labelled_at'], 'reviewed_by': source.get('reviewed_by'),
                'reviewed_at': source.get('reviewed_at'), 'model_outputs': [], 'evaluated_models': evaluated_models},
            'components': found, 'open_items': open_items, 'not_evaluated': not_evaluated}


# --- command line ----------------------------------------------------------------------------------------------------

ACCEPTANCE_JSON, ACCEPTANCE_MARKDOWN = 'acceptance.json', 'acceptance.md'
EXIT_PASSED, EXIT_NOT_PASSED, EXIT_REFUSED = 0, 1, 2
REPO = Path(__file__).resolve().parents[1]


def repository_components():
    """components() of this checkout, the record of their changes, and kind_pins() of them."""
    matrix = e1.load_matrix()
    workflows = {p.name: p.read_text(encoding='utf-8') for p in sorted((REPO / '.github' / 'workflows').iterdir())
                 if p.suffix in ('.yml', '.yaml')}
    # #178: an action of this repository (./path) runs the actions it names: they are components as well
    local = REPO / '.github' / 'actions'
    workflows.update({p.relative_to(REPO).as_posix(): p.read_text(encoding='utf-8')
                      for p in sorted(local.rglob('action.y*ml') if local.is_dir() else [])
                      if p.name in ('action.yml', 'action.yaml')})
    lock = (Path(__file__).with_name('requirements.lock')).read_text(encoding='utf-8')
    found = components(matrix, lock, workflows, policy.load_template())
    return found, matrix.get('changes'), kind_pins(found, lock)


def _read_json(path):
    """The JSON value of the file at path; ValueError naming the file when it does not exist or cannot be read
    (〈定義：JSON 檔的巢狀上限〉), which the command line refuses alike."""
    try:
        return transport.read_json(path)
    except transport.MISSING as e:
        raise ValueError(f'{path} does not exist') from e
    except (OSError, ValueError) as e:
        raise ValueError(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e


RELEASE_GROUPS = {f'AG-{i:02}' for i in range(1, 24)}


def include_controls(record, controls):
    # Only the repository's acceptance runner supplies results, never untrusted CLI input.
    original = {g['group'] for g in record['groups']}
    if set(controls['groups']) != RELEASE_GROUPS - original:
        raise ValueError('missing or duplicate supplemental group')
    for name, group in controls['groups'].items():
        selected, passed = group['selected'], group['passed']
        ok = (bool(selected) and len(selected) == len(set(selected)) and sorted(passed) == sorted(selected)
              and not any(group[k] for k in ('skipped', 'errors', 'failures')) and group['result'] == 'passed')
        record['groups'].append({'group': name, 'cases': len(selected), 'met': len(passed),
                                 'result': 'passed' if ok else 'not_passed', 'control_cases': group})
        if not ok:
            record['result'] = 'not_passed'
            if record['overall_status'] != 'blocked':
                record['overall_status'] = 'not_passed'
    record['groups'].sort(key=lambda g: g['group'])
    record['controls_commit'] = controls['commit']
    record['not_evaluated'] = [n for n in record['not_evaluated'] if n['scope'] != 'other_groups']
    record['not_evaluated'].append({
        'scope': 'other_groups', 'requirement': '〈定義：驗收群組〉',
        'reason': '已執行所列案例。仍缺完整逐條驗收、E2 遠端專案擁有權實測、線上模型供應商驗證、'
                  '基準線核准與移除流程及事前登錄的信賴區間評估。'})
    if record['overall_status'] == 'passed':
        record['overall_status'] = 'partial'


def release_ready(record):
    """A finite regression set alone cannot certify the release (〈定義：v0.1 驗收〉)."""
    source = record['ground_truth']
    return (record['result'] == record['overall_status'] == 'passed'
            and not record['open_items'] and not record['not_evaluated']
            and _texts(source['reviewed_by']) and _texts(source['reviewed_at'])
            and _independent(source)
            and len(record['groups']) == len(RELEASE_GROUPS)
            and {g.get('group') for g in record['groups']} == RELEASE_GROUPS
            and all(g.get('result') == 'passed' and g.get('cases', 0) > 0 and g['cases'] == g.get('met')
                    for g in record['groups']))


V01_DEFERRED_SCOPES = ('e2_ownership', 'baseline', 'confidence_interval')


def release_blockers(record, *, evidence=None, scope='v0.1'):
    """TK-VAL-004. A finite regression set cannot certify the full scope of v0.1.

    scope='v0.1' enforces v0.1 mandatory requirements (141 items including ground-truth review,
    independent acceptance and v0.1b live model acceptance) and records v0.1-deferred controls
    (E2 ownership, baseline ledger, multi-project Wilson confidence intervals; see v0.1-scope.md)
    under record['deferred_controls'] without blocking v0.1 on deferred scopes.
    scope='full' additionally blocks on those post-v0.1 controls.
    """
    if scope not in ('v0.1', 'full'):
        raise ValueError(f'unknown release gate scope: {scope!r}')
    from toolkit.tools import rtm
    reasons = list(record['open_items'])
    if not release_ready(record):
        reasons.append('incomplete_release_controls')
    reasons.extend(n['scope'] for n in record['not_evaluated'])
    if record['overall_status'] != 'passed':
        reasons.append(record['overall_status'])
    rows = rtm.collect()
    reasons.extend(g['group'] for g in record['groups'] if g['result'] != 'passed' or not g['cases'])
    supplemental = record.get('group_evidence', {}).get('groups', {})
    if any(run['head'].endswith('+worktree') for run in record.get('group_evidence', {}).get('runs', {}).values()):
        reasons.append('uncommitted_test_inputs')
    for name in sorted({row['group'] for row in rows}):
        if supplemental.get(name, {}).get('case_result') != 'passed' and name not in reasons:
            reasons.append(name)
    # Never trust an embedded claim from a prior run. The controller verifies the
    # exact CI input again, including expiry and revocation, at decision time.
    from toolkit import release_controls
    from toolkit.tools import independent_review
    revision = record.get('controls_commit', '')
    today = datetime.now(timezone.utc).date()
    status = {'result': 'missing'}
    errors = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError)
    if evidence is not None:
        try:
            runs = record['group_evidence']['runs']
            if not runs or any(run['head'] != revision for run in runs.values()):
                raise ValueError('unbound release groups')
            status = independent_review.acceptance_status(evidence, revision, today)
        except errors:
            status = {'result': 'invalid'}
    record['independent_review'] = status
    if status['result'] != 'passed':
        reasons.append('independent_acceptance')
    try:
        baseline = release_controls.baseline_status(revision, today)
    except errors:
        baseline = {'decision': 'blocked', 'reasons': ['invalid_baseline']}
    record['baseline'] = baseline
    from toolkit import confidence
    record['confidence'] = confidence.status(revision)
    # Record v0.1-deferred controls explicitly (TK-SCP-006, TK-EVD-014); enforce them only in scope='full'.
    record['deferred_controls'] = {
        'e2_ownership': 'not_evaluated',
        'baseline': baseline['decision'],
        'confidence_interval': record['confidence']['result'],
    }
    reasons.append('live_model_acceptance')  # v0.1b mandatory (60 requirements)
    if scope == 'full':
        if baseline['decision'] != 'no_regression':
            reasons.append('baseline')
        if record['confidence']['result'] != 'passed':
            reasons.append('confidence_interval')
        reasons.append('e2_ownership')
    for scope_note in record['not_evaluated']:
        if scope_note['scope'] == 'other_groups' and 'controls_commit' in record:
            scope_note['reason'] = '尚缺 v0.1b 真實模型驗收與獨立逐條覆核；v0.1 可延後之 E2、基準線及信賴區間另列於 deferred_controls。'
    reasons.extend(row['id'] for row in rows if row['status'] != 'traced_both')
    if not rows or not rtm.current(rows):
        reasons.append('rtm_out_of_date')
    return reasons


def _seal_keys(items):
    """{run: the key of the seal of its report} from --manifest RUN=PATH items (〈定義：v0.1 驗收〉 命令列, #218):
    the key the run's ScanManifest gives (scan_cli.seal_key). ValueError when an item is malformed, a run is named
    twice, or a manifest gives no key."""
    from toolkit import scan_cli
    keys = {}
    for item in items:
        name, sep, path = item.partition('=')
        if not sep or not name or not path or name in keys:
            raise ValueError(f'--manifest takes RUN=PATH, each run once; got {item!r}')
        keys[name] = scan_cli.seal_key(path)
    return keys


def main(argv, out, err, *, supplemental=None):
    """Evaluate sealed reports against a ground truth and write acceptance.json and acceptance.md. Nothing is
    run here: the reports come from scan runs (toolkit/tools/scan_run.py). Returns 0 when the selected mode
    passed, 1 when it did not, 2 when an input was refused and nothing was written."""
    parser = argparse.ArgumentParser(prog='acceptance_run.py', description='Evaluate scan reports against a ground truth.')
    parser.add_argument('--mode', choices=('regression', 'release'), default='regression',
                        help='regression checks evaluated cases only; release requires full acceptance')
    parser.add_argument('--env-log', type=Path, action='append', default=[],
                        help='attach local/replay/E1 case evidence from run-env-tests.sh (release only, repeatable)')
    parser.add_argument('--requirements', type=Path, help='complete E1 CI requirement index for this clean release checkout')
    parser.add_argument('--ground-truth', required=True, help='the ground truth, a JSON file')
    parser.add_argument('--report', action='append', default=[], metavar='RUN=DIRECTORY',
                        help='the sealed output directory of the scan run the ground truth calls RUN; once per run')
    parser.add_argument('--manifest', action='append', default=[], metavar='RUN=PATH',
                        help='the ScanManifest of run RUN, whose secret salt keys the seal of its report; '
                             'release mode needs one for each run')
    parser.add_argument('--out', required=True, help='directory for acceptance.json and acceptance.md')
    args = parser.parse_args(argv)
    try:
        ground_truth = _read_json(args.ground_truth)
        problems = ground_truth_problems(ground_truth)
        if problems:
            raise ValueError('; '.join(problems))
        from toolkit import scan_cli
        keys = _seal_keys(args.manifest)
        reports, seals = {}, {}
        for item in args.report:
            name, sep, directory = item.partition('=')
            if not sep or not name or name in reports:
                raise ValueError(f'--report takes RUN=DIRECTORY, each run once; got {item!r}')
            if name not in keys and args.mode == 'release':
                raise ValueError(f'release mode needs --manifest {name}=PATH: without the key of its control zone '
                                 f'the seal of {directory} is only digests, which whoever wrote the report can remake')
            # TK-DAT-009: a report that was changed is no evidence; with its key, a seal remade is not either (#218)
            changed = scan_cli.seal_problems(directory, keys.get(name))
            if changed:
                raise ValueError(f'the report of run {name} in {directory} does not match its seal: ' + '; '.join(changed))
            reports[name] = _read_json(Path(directory) / scan_cli.REPORT_JSON)
            seals[name] = 'authenticated' if name in keys else 'unauthenticated'
        lone = sorted(set(keys) - set(reports))
        if lone:
            raise ValueError(f'--manifest names run(s) {lone} that no --report gives')
        unknown = sorted(set(reports) - {r['run'] for r in ground_truth['runs']})
        if unknown:
            raise ValueError(f'the ground truth has no run named {unknown}')
        directory = Path(args.out)
        directory.mkdir(parents=True, exist_ok=True)
        existing = [n for n in (ACCEPTANCE_JSON, ACCEPTANCE_MARKDOWN) if (directory / n).exists()]
        if existing:
            raise ValueError(f'{directory} already holds {" and ".join(existing)}; give another directory')
    except (OSError, ValueError, RecursionError) as e:
        print(f'not started: {e}', file=err)
        return EXIT_REFUSED
    try:
        found, changes, kinds = repository_components()
        record = evaluate(ground_truth, reports, found, changes, kinds=kinds)
        if supplemental is not None:
            include_controls(record, supplemental)
        if args.env_log and args.mode != 'release':
            raise ValueError('--env-log requires release mode')
        if args.mode == 'release':
            from toolkit.tools import group_evidence
            if args.env_log:
                record['group_evidence'] = group_evidence.for_release(args.env_log)
            else:
                record['group_evidence'] = {'runs': {}, 'groups': group_evidence.definitions()}
        evidence = None
        if args.requirements:
            from toolkit.tools import env_tests, independent_review
            if args.mode != 'release' or env_tests._head() != record.get('controls_commit'):
                raise ValueError('requirements need the matching clean release checkout')
            evidence = transport.loads_bounded(args.requirements.read_bytes(), object_pairs_hook=independent_review.unique)
        blockers = release_blockers(record, evidence=evidence) if args.mode == 'release' else []
    except (OSError, ValueError) as e:
        print(f'not started: {e}', file=err)
        return EXIT_REFUSED
    record['mode'] = args.mode
    record['seals'] = seals
    record['decision'] = 'passed' if record['result'] == 'passed' and not blockers else 'not_passed'
    record['blockers'] = blockers
    record['gate'] = {'mode': args.mode, 'result': record['decision']}
    print(f'gate: {args.mode} {record["decision"]} (overall: {record["overall_status"]})', file=out)
    with open(directory / ACCEPTANCE_JSON, 'x', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    with open(directory / ACCEPTANCE_MARKDOWN, 'x', encoding='utf-8', newline='\n') as f:
        f.write(report.render_acceptance_markdown(record))
    print(f'acceptance: {record["decision"]} ({args.mode})', file=out)
    if blockers:
        print('release blocked: ' + ', '.join(blockers), file=out)
    for group in record['groups']:
        print(f'{group["group"]}: {group["result"]} ({group["met"]} of {group["cases"]} cases)', file=out)
    print(f'record: {directory / ACCEPTANCE_JSON}', file=out)
    return EXIT_PASSED if record['decision'] == 'passed' else EXIT_NOT_PASSED
