"""Acceptance of the toolkit against its control samples (〈定義：v0.1 驗收〉; TK-VAL-003, TK-VAL-004, TK-VAL-013,
TK-SUP-002).

Interface:
  ground_truth_problems(doc) -> [problem]
  components(matrix, lock_text, workflows, template) -> [component]
  evaluate(ground_truth, reports, components, changes) -> acceptance record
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
from datetime import datetime, timezone
from pathlib import Path

import toolkit
from toolkit import e1, extract, model_review, policy, report, scan

EXPECTED = ('passed', 'failed', 'undetermined')
SOURCE_FIELDS = ('method', 'evidence', 'labelled_by', 'labelled_at')
CASE_GROUPS = {'control': 'AG-01', 'undeterminable': 'AG-02'}  # the group an expected verdict is counted in
SUPPLY_CHAIN = 'AG-17'
# 〈定義：v0.1 驗收〉 未評估: what this acceptance does not evaluate, and why (TK-SCP-005 is accepted in v0.1b).
NOT_EVALUATED = (
    {'scope': 'platform_protection', 'requirement': 'TK-SCP-005',
     'reason': 'agent tool permissions, secret handling and prompt-injection protection are accepted in v0.1b: '
               'this version calls no model and has none of them to test'},
    {'scope': 'other_groups', 'requirement': '〈定義：驗收群組〉',
     'reason': 'the groups other than AG-01, AG-02 and AG-17 have no case in this acceptance set; their '
               "requirements are checked by the toolkit's test suite, which this record does not summarise"},
)


def _texts(value):
    return isinstance(value, str) and bool(value.strip())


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
        if _texts(source.get('reviewed_by')) and source.get('reviewed_by') == source.get('labelled_by'):
            problems.append('source.reviewed_by must be someone other than source.labelled_by')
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
            if not _texts(case.get('basis')):
                problems.append(f'{where}: case {case["test_id"]!r} must state the basis of its expected result')
    return problems


# --- supply chain (TK-SUP-002) -----------------------------------------------------------------------------------

def _file_digest(path):
    return 'sha256:' + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _component(kind, name, version, source, digest):
    return {'component': name, 'kind': kind, 'version': version or None, 'source': source or None, 'digest': digest or None}


def _image(kind, name, pinned):
    image = pinned.get('image') if isinstance(pinned, dict) else None
    tag = image.rpartition(':')[2] if isinstance(image, str) and ':' in image.rpartition('/')[2] else None
    return _component(kind, name, tag, image, pinned.get('digest') if isinstance(pinned, dict) else None)


LOCKED = re.compile(r'^([A-Za-z0-9._-]+)==([^\s\\]+)')
ACTION = re.compile(r'uses:\s*([\w./-]+)@([0-9a-f]{40})\s*(?:#\s*(\S+))?')


def components(matrix, lock_text, workflows, template):
    """Everything the toolkit runs or judges with that comes from outside its own code or decides its verdicts,
    each with the version, source and digest it is pinned to; None for what is not pinned (TK-SUP-002).

    matrix is the support matrix, lock_text the text of requirements.lock, workflows {file name: text} of the
    CI workflows, template the S2 policy template."""
    found = []
    for name, tool in sorted((matrix.get('tools') or {}).items()):
        digest = tool.get('binary_sha256')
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
    for text in workflows.values():
        for name, commit, version in ACTION.findall(text):
            actions[(name, commit)] = _component('ci_action', name, version, f'github.com/{name}', f'git:{commit}')
    for file, text in sorted(workflows.items()):  # an action named by a tag or a branch is not pinned
        for name, ref in re.findall(r'uses:\s*([\w./-]+)@(\S+)', text):
            if not re.fullmatch(r'[0-9a-f]{40}', ref):
                actions[(name, ref)] = _component('ci_action', name, ref, f'github.com/{name}', None)
    found += [actions[key] for key in sorted(actions)]
    found.append(_component('rule', template.get('policy_template_id'), str(template.get('version')),
                            'toolkit/policy-templates', policy.template_digest(template)))
    found.append(_component('rule', extract.RULE, extract.RULE.rpartition('-')[2], 'toolkit/extract.py',
                            _file_digest(extract.__file__)))
    checklist = model_review.load_checklist()  # TK-REV-012: the review checklist is a rule of the toolkit too
    found.append(_component('rule', f'checklist-{checklist["checklist_id"]}', str(checklist['version']), 'toolkit/review-bundle',
                            _file_digest(model_review.BUNDLE_DIR / 'checklist-object-authz.json')))
    return found


def _supply_chain(found, changes):
    """AG-17 on the pinned components and the record of their changes: every component has a version, a source
    and a digest, and is named by a change record that has a test record and a way back."""
    recorded = set()  # component names, or 'kind:<kind>' for every component of a kind
    problems = []
    for i, change in enumerate(changes if isinstance(changes, list) else []):
        whole = (isinstance(change, dict) and all(_texts(change.get(f)) for f in ('date', 'test_record', 'rollback'))
                 and isinstance(change.get('components'), list))
        if whole:
            recorded |= {c for c in change['components'] if isinstance(c, str)}
        else:
            problems.append(f'changes[{i}] lacks its date, components, test_record or rollback')
    gaps = []
    for c in found:
        missing = [f for f in ('version', 'source', 'digest') if not c[f]]
        if missing:
            gaps.append({'component': c['component'], 'kind': c['kind'], 'missing': missing})
        if c['component'] not in recorded and f'kind:{c["kind"]}' not in recorded:
            gaps.append({'component': c['component'], 'kind': c['kind'], 'missing': ['change_record']})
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
    if problem or record is None:
        met = False
    elif expected == 'undetermined':  # TK-VAL-001: a case that cannot be judged is never a verdict
        met = actual not in ('passed', 'failed') and doc.get('status') != 'completed'
    elif expected == 'failed':  # found, and reported as a finding
        met = actual == 'failed' and any(record.get('id') in (f.get('execution_record_ids') or [])
                                         for f in doc.get('findings', []))
    else:
        met = actual == 'passed'
    return {'run': run['run'], 'sample_version': run['sample_version'], 'test_id': case['test_id'],
            'expected': expected, 'actual': actual, 'met': met,
            'note': problem or ('no record of this case in the report' if record is None else None)}


def evaluate(ground_truth, reports, found, changes, now=None):
    """The acceptance record. reports maps the name of each run of the ground truth to its report, or to None
    when there is none. A report that does not validate counts for nothing: every case of its run is unmet.
    Raises ValueError when the ground truth itself cannot be used."""
    problems = ground_truth_problems(ground_truth)
    if problems:
        raise ValueError('the ground truth cannot be used: ' + '; '.join(problems))
    cases, runs = [], []
    for run in ground_truth['runs']:
        doc = reports.get(run['run'])
        invalid = None if doc is None else report.validate(doc)
        problem = ('no report of this run' if doc is None else
                   'the report of this run is not valid: ' + '; '.join(invalid[:3]) if invalid else None)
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
    groups.append(_supply_chain(found, changes))
    source = ground_truth['source']
    reviewed = _texts(source.get('reviewed_by'))
    open_items = [] if reviewed else ['ground_truth_not_reviewed']
    evaluated = [g for g in groups if g['result'] != 'not_evaluated']
    return {'acceptance_version': '1', 'created_at': now or datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'toolkit_version': toolkit.__version__,
            'result': 'passed' if evaluated and all(g['result'] == 'passed' for g in evaluated) else 'not_passed',
            'set': {'sample': ground_truth.get('sample'), 'runs': runs, 'cases': len(cases)},
            'groups': groups,
            'ground_truth': {'digest': 'sha256:' + hashlib.sha256(json.dumps(
                ground_truth, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
                'method': source['method'], 'evidence': source['evidence'], 'labelled_by': source['labelled_by'],
                'labelled_at': source['labelled_at'], 'reviewed_by': source.get('reviewed_by'),
                'reviewed_at': source.get('reviewed_at'), 'model_outputs': []},
            'components': found, 'open_items': open_items, 'not_evaluated': [dict(n) for n in NOT_EVALUATED]}


# --- command line ----------------------------------------------------------------------------------------------------

ACCEPTANCE_JSON, ACCEPTANCE_MARKDOWN = 'acceptance.json', 'acceptance.md'
EXIT_PASSED, EXIT_NOT_PASSED, EXIT_REFUSED = 0, 1, 2
REPO = Path(__file__).resolve().parents[1]


def repository_components():
    """components() of this checkout, with the record of their changes."""
    matrix = e1.load_matrix()
    workflows = {p.name: p.read_text(encoding='utf-8') for p in sorted((REPO / '.github' / 'workflows').glob('*.yml'))}
    lock = (Path(__file__).with_name('requirements.lock')).read_text(encoding='utf-8')
    return components(matrix, lock, workflows, policy.load_template()), matrix.get('changes')


def main(argv, out, err):
    """Evaluate sealed reports against a ground truth and write acceptance.json and acceptance.md. Nothing is
    run here: the reports come from scan runs (toolkit/tools/scan_run.py). Returns 0 when every evaluated
    group passed, 1 when one did not, 2 when an input was refused and nothing was written."""
    parser = argparse.ArgumentParser(prog='acceptance_run.py', description='Evaluate scan reports against a ground truth.')
    parser.add_argument('--ground-truth', required=True, help='the ground truth, a JSON file')
    parser.add_argument('--report', action='append', default=[], metavar='RUN=DIRECTORY',
                        help='the sealed output directory of the scan run the ground truth calls RUN; once per run')
    parser.add_argument('--out', required=True, help='directory for acceptance.json and acceptance.md')
    args = parser.parse_args(argv)
    try:
        ground_truth = json.loads(Path(args.ground_truth).read_text(encoding='utf-8'))
        problems = ground_truth_problems(ground_truth)
        if problems:
            raise ValueError('; '.join(problems))
        reports = {}
        for item in args.report:
            name, sep, directory = item.partition('=')
            if not sep or not name or name in reports:
                raise ValueError(f'--report takes RUN=DIRECTORY, each run once; got {item!r}')
            changed = scan.seal_problems(directory)  # TK-DAT-009: a report that was changed is no evidence
            if changed:
                raise ValueError(f'the report of run {name} in {directory} does not match its seal: ' + '; '.join(changed))
            reports[name] = json.loads((Path(directory) / scan.REPORT_JSON).read_text(encoding='utf-8'))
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
    found, changes = repository_components()
    record = evaluate(ground_truth, {r['run']: reports.get(r['run']) for r in ground_truth['runs']}, found, changes)
    with open(directory / ACCEPTANCE_JSON, 'x', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    with open(directory / ACCEPTANCE_MARKDOWN, 'x', encoding='utf-8', newline='\n') as f:
        f.write(report.render_acceptance_markdown(record))
    print(f'acceptance: {record["result"]}', file=out)
    for group in record['groups']:
        print(f'{group["group"]}: {group["result"]} ({group["met"]} of {group["cases"]} cases)', file=out)
    print(f'record: {directory / ACCEPTANCE_JSON}', file=out)
    return EXIT_PASSED if record['result'] == 'passed' else EXIT_NOT_PASSED
