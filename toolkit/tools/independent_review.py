"""Controller-side review of fixed Debian builds and individual acceptance evidence.

The checkout cannot supply trusted identities. Only the controller provisions
the author and reviewer registry, signed decisions and public keys.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from toolkit import transport
from toolkit.tools import env_tests, group_evidence, rtm

CONTROL = Path('/etc/multiagentzeta/reviews')
LOCK = ROOT / 'toolkit/rebuild'
CRITICAL = {
    'linux-libc-dev': ('CVE-2026-143060', 'sid', 'linux', '7.3.11-1', '7.3.7-1'),
    **{name: ('CVE-2023-45853', 'trixie', 'zlib', '1:1.3.dfsg+really1.3.1-1+deb13u1', '1:1.3.dfsg-2')
       for name in ('zlib1g', 'zlib1g-dev')},
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError('duplicate review field')
    return dict(pairs)


def validate_reasons(decisions):
    """TK-VAL-004. Reject placeholders, command paste and copied reasons without echoing their contents."""
    if not isinstance(decisions, dict) or not decisions:
        raise ValueError('empty decisions')
    seen = set()
    for item in decisions.values():
        fields = []
        for field in ('reason', 'limitations'):
            text = item[field]
            if not isinstance(text, str):
                raise ValueError('review text required')
            normalized = ' '.join(unicodedata.normalize('NFKC', text).casefold().split())
            compact = ''.join(c for c in normalized if c.isalnum())
            if (compact in ('', '人工覆核', '覆核', '已覆核', '通過', 'ok', 'passed', 'fixed', 'todo', 'reviewed')
                    or re.search(r'(?:^|[!$;&|]\s*)\s*(?:git\s+push|gh\s+pr\s+create)\b', normalized)):
                raise ValueError('missing review evidence or pasted command')
            fields.append(compact)
        if fields[0] in seen or fields[0] == fields[1]:
            raise ValueError('repeated review rationale')
        seen.add(fields[0])


def trusted_path(path):
    """TK-HRV-006. Reject redirected or writable control inputs on the deployed host."""
    if CONTROL == Path('/etc/multiagentzeta/reviews'):
        path.relative_to(CONTROL)
        for part in [path, *path.parents]:
            info = part.lstat()
            expected = stat.S_ISREG if part == path else stat.S_ISDIR
            if info.st_uid != 0 or info.st_mode & 0o022 or not expected(info.st_mode):
                raise ValueError('unsafe review storage')
    return path


def verified(role, subject, today, *, directory=None):
    """TK-HRV-006. Verify exact bytes with a role-specific SSH signature namespace."""
    path = (directory or CONTROL) / (role + '.json')
    try:
        raw = trusted_path(path).read_bytes()
    except transport.MISSING:
        return None
    decision = transport.loads_bounded(raw, object_pairs_hook=unique)
    registry = transport.loads_bounded(trusted_path(CONTROL / 'registry.json').read_bytes(), object_pairs_hook=unique)
    reviewer = decision['reviewer']
    authors = registry['authors'].get(subject)
    if (not authors or not isinstance(authors, list) or any(type(i) is not int or i <= 0 for i in authors)
            or type(reviewer) is not int or reviewer <= 0 or reviewer in authors
            or decision['subject'] != subject or decision['role'] != role
            or set(decision) != {'subject', 'role', 'reviewer', 'issued', 'expires', 'decisions'}):
        raise ValueError('invalid independent review scope')
    issued, expires = (dt.date.fromisoformat(decision[k]) for k in ('issued', 'expires'))
    if not issued <= today < expires <= issued + dt.timedelta(days=30):
        raise ValueError('invalid review term')
    identity = registry['reviewers'][str(reviewer)]
    key = identity['key']
    if (not isinstance(identity['roles'], list) or role not in identity['roles']
            or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}', key)
            or sum(i['key'] == key for i in registry['reviewers'].values()) != 1):
        raise ValueError('unauthorized review key')
    signature = trusted_path(Path(str(path) + '.sig')).read_bytes()
    with tempfile.TemporaryDirectory() as directory:
        detached = Path(directory) / 'decision.sig'
        detached.write_bytes(signature)
        signers = Path(directory) / 'signers'
        signers.write_text(f'{reviewer} {key}\n', encoding='ascii')
        subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', str(signers), '-I', str(reviewer),
                        '-n', 'MultiAgentZeta-' + role, '-s', str(detached)],
                       input=raw, check=True, capture_output=True, timeout=10)
    revoked = registry.get('revoked', [])
    if (not isinstance(revoked, list) or any(not re.fullmatch('[a-f0-9]{64}', value) for value in revoked)
            or digest(decision) in revoked):
        raise ValueError('revoked decision or invalid revocation list')
    if role in ('distribution', 'acceptance'):
        validate_reasons(decision['decisions'])
    return decision


def compiler_subject():
    return digest({name: hashlib.sha256((LOCK / name).read_bytes()).hexdigest()
                   for name in ('applicability.json', 'builder.json', 'rest.sh', 'minimize.sh')})


def approved_hit(verified_rows, severity, issue, package, version):
    if severity == 'CRITICAL' and verified_rows:
        return verified_rows.get((issue, package, version))
    return None


def fixed_packages(builder, today):
    """Only these exact resolved source builds can be independently classified."""
    subject = compiler_subject()
    decision = verified('distribution', subject, today)
    if decision is None:
        return {}
    lock = transport.read_json(LOCK / 'builder.json')
    reviews = transport.read_json(LOCK / 'applicability.json')
    if (builder['gaps'] or builder['evidence'] != lock['files'] or builder['output_sha256'] != lock['rest']
            or reviews['compiler'] != lock['compiler'] or reviews['evidence'] != lock['files']
            or set(decision['decisions']) != CRITICAL.keys()):
        raise ValueError('stale compiler evidence')
    approved = {}
    for name, (issue, suite, source, version, fixed) in CRITICAL.items():
        row, = [r for r in reviews['reviews'] if r['package'] == name and r['id'] == issue]
        hit, = [f for f in builder['findings'] if f['package'] == name and f['id'] == issue]
        verdict = decision['decisions'][name]
        if (set(verdict) != {'id', 'reason', 'limitations', 'result'}
                or (row['distribution'], row['source'], row['version'], row['fixed'], row['tracker_status'])
                != (suite, source, version, fixed, 'resolved') or hit['applicability'] != row
                or hit['version'] != version or hit['severity'] != 'CRITICAL'
                or verdict['id'] != issue or not isinstance(verdict['reason'], str) or not verdict['reason'].strip()
                or verdict['result'] not in ('fixed', 'blocked')):
            raise ValueError('invalid distribution decision')
        if verdict['result'] == 'fixed':
            approved[(issue, name, version)] = dict(subject=subject, reviewer=decision['reviewer'],
                                                   expires=decision['expires'], decision=digest(decision))
    return approved


def requirements(evidence, revision, today, *, draft_only=False):
    """TK-VAL-004. Bind each decision to a criterion and a specific successful CI method."""
    if (not re.fullmatch('[0-9a-f]{40}', revision) or set(evidence['runs']) != {'ci'}
            or evidence['runs']['ci']['head'] != revision
            or not re.fullmatch('[0-9a-f]{64}', evidence['runs']['ci']['sha256'])
            or evidence['revision'] != revision or evidence['scope'] != 'local_replay_e1'):
        raise ValueError('wrong acceptance run')
    spec = (ROOT / 'docs/toolkit/spec.md').read_text(encoding='utf-8')
    blocks = {block.split()[0]: block.split('\n### ', 1)[0].strip()
              for block in spec.split('\n#### ')[1:] if block.startswith('TK-')}
    catalog = {row['id']: row for row in rtm.collect()}
    if len(catalog) != 141 or catalog.keys() != evidence['requirements'].keys():
        raise ValueError('incomplete requirement set')
    expected = group_evidence.definitions()
    for group in expected.values():
        for case in group['cases']:
            case['results'] = {'ci': 'ok'}
        group['case_result'] = 'passed' if group['cases'] else 'not_evaluated'
    if (evidence['catalog_sha256'] != hashlib.sha256(group_evidence.CATALOG.read_bytes()).hexdigest()
            or evidence['groups'] != expected or not group_evidence.complete(evidence)):
        raise ValueError('group evidence does not match the successful CI catalog')
    results = {name: {'ci': 'ok'} for name in env_tests.full_test_ids()}
    if group_evidence.requirement_index(results) != evidence['requirements']:
        raise ValueError('test references do not match this checkout')
    subject = digest([revision, evidence, spec, catalog])
    review = None if draft_only else verified('acceptance', subject, today)
    decisions = review['decisions'] if review else {}
    if not isinstance(decisions, dict) or decisions.keys() - catalog.keys():
        raise ValueError('unknown acceptance requirement')
    rows = {}
    for key, req in catalog.items():
        case = evidence['requirements'][key]
        methods = sorted(name for name, test in case['tests'].items()
                         if test['reference'] == 'method' and test['results'] == {'ci': 'ok'}
                         and '.test_live_' not in name)
        if ('**驗收**' not in blocks[key] or case['group'] != req['group'] or case['scope'] != req['v01'] or not methods
                or req['status'] != 'traced_both' or case['case_result'] != 'passed'
                or any(test['results'] != {'ci': 'ok'} for test in case['tests'].values())):
            raise ValueError(f'incomplete regression evidence for {key}')
        row = dict(title=req['title'], scope=req['v01'], group=req['group'], methods=methods,
                   criterion=blocks[key], implementation=req['impl'], acceptance='not_evaluated')
        if key in decisions:
            item = decisions[key]
            if (set(item) != {'method', 'reason', 'limitations', 'result'} or item['method'] not in methods or item['result'] not in ('passed', 'failed', 'not_evaluated')
                    or not isinstance(item['reason'], str) or not item['reason'].strip()):
                raise ValueError(f'invalid decision for {key}')
            row.update(acceptance=item['result'], method=item['method'], reason=item['reason'],
                       limitations=item['limitations'])
        rows[key] = row
    return dict(subject=subject, revision=revision, requirements=rows, scope='local_replay_e1',
                reviewer=review['reviewer'] if review else None,
                receipt=receipt(review) if review else None,
                withheld=['E2', 'ground_truth_review', 'live_model_acceptance'])


def receipt(review):
    return dict(reviewer=review['reviewer'], subject=review['subject'], decision=digest(review),
                issued=review['issued'], expires=review['expires'], role=review['role'])


def acceptance_status(evidence, revision, today):
    """TK-VAL-004. Re-evaluate the signed input on every gate invocation."""
    report = requirements(evidence, revision, today)
    results = {key: row['acceptance'] for key, row in report['requirements'].items()}
    passed = report['receipt'] is not None and set(results.values()) == {'passed'}
    return dict(result='passed' if passed else 'blocked', receipt=report['receipt'],
                subject=report['subject'], results=results)


def drafts(report):
    """No author, decision or signature is inferred from regression results."""
    for role in ('distribution', 'acceptance'):
        if role == 'distribution':
            subject = compiler_subject()
            rows = {name: {'id': data[0]} for name, data in CRITICAL.items()}
        else:
            subject = report['subject']
            rows = {key: {'method': None} for key in report['requirements']}
        for row in rows.values():
            row.update(reason='', limitations='', result=None)
        yield role, dict(role=role, reviewer=None, issued=None, expires=None, subject=subject, decisions=rows)


def approve_baseline(ledger, entry, *, revision, author, major, exceptions, today, directory=None):
    """TK-GAT-005. The controller supplies the authenticated proposer and severity."""
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('invalid baseline revision')
    subject = digest([revision, entry, author, major])
    review = verified('baseline', subject, today, directory=directory)
    if (not review or review['decisions'] != {entry['fingerprint']: 'approve'}
            or dt.date.fromisoformat(entry['expires']) > dt.date.fromisoformat(review['expires'])):
        raise ValueError('missing baseline approval')
    issued = dt.date.fromisoformat(review['issued'])
    ledger.approve(entry, author=author, reviewer=review['reviewer'], today=issued, major=major,
                   exceptions=exceptions)
    return receipt(review)


if __name__ == '__main__':
    try:
        draft_only = sys.argv[1:2] == ['--draft-only']
        if draft_only:
            sys.argv.pop(1)
        if len(sys.argv) != 3:
            sys.exit('usage: independent_review.py [--draft-only] requirements.json FULL_COMMIT')
        head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, timeout=10).decode().strip()
        if sys.argv[2] != head:
            sys.exit('check out the exact CI revision first')
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, timeout=10):
            sys.exit('clean checkout required')
        raw = Path(sys.argv[1]).read_bytes()
        report = requirements(transport.loads_bounded(raw, object_pairs_hook=unique), head, dt.datetime.now(dt.UTC).date(),
                              draft_only=draft_only)
        report['distribution_subject'] = compiler_subject()
        report['drafts'] = dict(drafts(report))
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (ValueError, OSError, TypeError, AttributeError, KeyError, RecursionError, subprocess.SubprocessError) as error:
        sys.exit(f'cannot prepare independent review: {type(error).__name__}')
