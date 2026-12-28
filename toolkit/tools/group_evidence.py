"""Index local, replay and E1 cases by acceptance group. Never grants release approval.

    .venv/bin/python -I toolkit/tools/group_evidence.py scratch/logs/NAME.log ... > groups.json
"""
import ast
import hashlib
import io
import json
import tokenize
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(REPO))

from toolkit import transport
from toolkit.tools import env_tests, rtm

CATALOG = REPO / 'toolkit/tests/group-cases.txt'
GROUPS = REPO / 'docs/toolkit/tools/groups.json'


def definitions():
    groups = {g['id']: {**g, 'requirements': {}, 'cases': []}
              for g in transport.read_json(GROUPS)['groups']}
    for row in rtm.parse_v01_requirements():
        groups[row['group']]['requirements'][row['id']] = row['v01']
    seen = set()
    for line in CATALOG.read_text(encoding='utf-8').splitlines():
        if not line or line.startswith('#'):
            continue
        group, role, test = line.split()
        if test in seen or '.test_live_' in test:
            raise ValueError(f'duplicate or live test: {test}')
        seen.add(test)
        groups[group]['cases'].append({'test': 'toolkit.tests.' + test, 'component': role})
    return groups


def requirement_index(results):
    """Link executed methods and their class annotations without inferring conformance."""
    index = {row['id']: {'group': row['group'], 'scope': row['v01'], 'tests': {},
                         'acceptance': 'not_evaluated'} for row in rtm.collect()}
    for path in sorted((REPO / 'toolkit/tests').glob('test_*.py')):
        source = path.read_text(encoding='utf-8')
        comments = {tok.start[0]: tok.string for tok in tokenize.generate_tokens(io.StringIO(source).readline)
                    if tok.type == tokenize.COMMENT and 'TK-' in tok.string}
        for cls in ast.parse(source).body:
            if not isinstance(cls, ast.ClassDef):
                continue
            shared = set(rtm.TK_RE.findall(ast.get_docstring(cls) or ''))
            for method in cls.body:
                if not isinstance(method, ast.FunctionDef) or not method.name.startswith('test_'):
                    continue
                test = f'toolkit.tests.{path.stem}.{cls.name}.{method.name}'
                if test not in results or '.test_live_' in test:
                    continue
                direct = set(rtm.TK_RE.findall(ast.get_docstring(method) or ''))
                # Include adjacent test annotations and inline comments, never arbitrary string literals.
                start = min([method.lineno] + [d.lineno for d in method.decorator_list])
                while start - 1 in comments:
                    start -= 1
                for line, comment in comments.items():
                    if start <= line <= method.end_lineno:
                        direct.update(rtm.TK_RE.findall(comment))
                for key in (shared | direct) & index.keys():
                    index[key]['tests'][test] = {'reference': 'method' if key in direct else 'class',
                                                 'results': results[test]}
    for row in index.values():
        cases = row['tests'].values()
        row['case_result'] = ('not_evaluated' if not cases else 'passed' if
                              all(set(c['results'].values()) == {'ok'} for c in cases) else 'incomplete')
    return index


def method_coverage(index):
    return bool(index) and all(
        row['case_result'] == 'passed' and any(test['reference'] == 'method' and test['results']
            and set(test['results'].values()) == {'ok'} for test in row['tests'].values())
        for row in index.values())


def collect(paths, *, full=False):
    groups = definitions()
    runs, results, heads = {}, {}, set()
    for path in paths:
        raw = path.read_bytes()
        run = env_tests.parse_log(raw.decode('utf-8'))
        if (not run.finished or run.exit != 0 or run.failures or run.problem or run.done != run.total
                or run.ran != run.total or run.name in runs):
            raise ValueError(f'incomplete, failed or repeated run: {path}')
        if full and (run.name != 'ci' or run.args or run.head.endswith('+worktree')
                     or run.total != env_tests.count_tests([])):
            raise ValueError('full evidence requires an unfiltered CI run from a clean revision')
        heads.add(run.head)
        runs[run.name] = {'sha256': hashlib.sha256(raw).hexdigest(), 'head': run.head,
                          'started': run.started.isoformat(), 'ended': run.ended.isoformat()}
        for label, result in run.results.items():
            test = label.partition(' (')[2].removesuffix(')')
            results.setdefault(test, {})[run.name] = result
    if len(heads) != 1 or 'unknown' in heads:
        raise ValueError('one known checkout revision required')
    if full and results.keys() != env_tests.full_test_ids():
        raise ValueError('CI log differs from discovered test catalog')
    for group in groups.values():
        for case in group['cases']:
            case['results'] = results.get(case['test'], {})
        if not group['cases']:
            group['case_result'] = 'not_evaluated'
        elif all(set(c['results'].values()) == {'ok'} for c in group['cases']):
            group['case_result'] = 'passed'
        else:
            group['case_result'] = 'incomplete'
    return {'scope': 'local_replay_e1', 'runs': runs, 'groups': groups,
            'requirements': requirement_index(results),
            'catalog_sha256': hashlib.sha256(CATALOG.read_bytes()).hexdigest()}


def for_release(paths, *, full=False):
    evidence = collect(paths, full=full)
    head = env_tests._head()
    if full:
        evidence['revision'] = evidence['runs']['ci']['head']
    if any(run['head'] != head for run in evidence['runs'].values()):
        raise ValueError('environment evidence is from another revision')
    return evidence


def complete(record):
    return all(g['case_result'] == 'passed' for g in record['groups'].values()
               if g['requirements'] or g['cases']) and any(g['requirements'] for g in record['groups'].values())


if __name__ == '__main__':
    try:
        full = sys.argv[1:2] == ['--full']
        if full and len(sys.argv) != 3:
            raise ValueError('--full requires one CI log')
        record = for_release([Path(sys.argv[2])], full=True) if full else collect([Path(arg) for arg in sys.argv[1:]])
    except (OSError, KeyError, ValueError) as error:
        sys.exit(f'cannot index evidence: {error}')
    print(json.dumps(record, ensure_ascii=False, indent=2))
    if full and not method_coverage(record['requirements']):
        sys.exit('some requirements lack successful method-level cases')
    sys.exit(0 if complete(record) else 1)
