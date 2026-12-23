"""Index local, replay and E1 cases by acceptance group. Never grants release approval.

    .venv/bin/python -I toolkit/tools/group_evidence.py scratch/logs/NAME.log ... > groups.json
"""
import hashlib
import json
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


def collect(paths):
    groups = definitions()
    runs, results, heads = {}, {}, set()
    for path in paths:
        raw = path.read_bytes()
        run = env_tests.parse_log(raw.decode('utf-8'))
        if (not run.finished or run.exit != 0 or run.failures or run.problem or run.done != run.total
                or run.ran != run.total or run.name in runs):
            raise ValueError(f'incomplete, failed or repeated run: {path}')
        heads.add(run.head)
        runs[run.name] = {'sha256': hashlib.sha256(raw).hexdigest(), 'head': run.head,
                          'started': run.started.isoformat(), 'ended': run.ended.isoformat()}
        for label, result in run.results.items():
            test = label.partition(' (')[2].removesuffix(')')
            results.setdefault(test, {})[run.name] = result
    if len(heads) != 1 or 'unknown' in heads:
        raise ValueError('one known checkout revision required')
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
            'catalog_sha256': hashlib.sha256(CATALOG.read_bytes()).hexdigest()}


def for_release(paths):
    evidence = collect(paths)
    head = env_tests._head()
    if any(run['head'] != head for run in evidence['runs'].values()):
        raise ValueError('environment evidence is from another revision')
    return evidence


def complete(record):
    return all(g['case_result'] == 'passed' for g in record['groups'].values()
               if g['requirements'] or g['cases']) and any(g['requirements'] for g in record['groups'].values())


if __name__ == '__main__':
    try:
        record = collect([Path(arg) for arg in sys.argv[1:]])
    except (OSError, KeyError, ValueError) as error:
        sys.exit(f'cannot index evidence: {error}')
    print(json.dumps(record, ensure_ascii=False, indent=2))
    sys.exit(0 if complete(record) else 1)
