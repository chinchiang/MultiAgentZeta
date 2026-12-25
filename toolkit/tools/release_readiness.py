"""Read-only CI reconciliation on the trusted controller (TK-VAL-004, TK-SUP-002).

Run from a reviewed checkout with gh read access. Output is a fresh directory.
Exit 0 ready, 1 blocked, 2 refused. Never writes to GitHub or installs decisions.
"""
import argparse
from collections import Counter
import datetime as dt
import hashlib
from pathlib import Path
import sys
import tempfile
import zipfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from toolkit import acceptance, e1, transport
from toolkit.tools import compiler_review
from toolkit.tools import ci_evidence as ci, independent_review as review, supply_chain as sc, supply_chain_evidence as sbom


def disposition(target, finding):
    key = finding['id']
    package = finding['package']
    category = {'HSEC-2023-0007': 'ghc_numeric', 'CVE-2026-146838': 'glibc_locale',
                'CVE-2026-120664': 'openssl_validation'}.get(key)
    if target.startswith('postgrest-compiler@') and package == 'linux-libc-dev':
        category = 'kernel_headers'
    if finding.get('fixed'):
        action = 'check_vendor_fix_and_rebuild'
    else:
        action = 'track_vendor'
    if category == 'kernel_headers':
        action = 'verify_host_kernel_separately'
    if 'verified_fixed' in finding:
        action = 'verified_fixed'
    return dict(target=target, **{k: finding[k] for k in ('id', 'package', 'version', 'severity')},
                category=category or 'package', action=action, fixed=finding.get('fixed'),
                archives=finding.get('assessment', {}).get('archives', []),
                applicability=finding.get('applicability'), receipt=finding.get('verified_fixed'),
                blocking=action != 'verified_fixed' and finding['severity'] not in ('LOW', 'MEDIUM'))


def evaluate_supply(directory, now):
    audit = ci.read(directory / 'audit/audit.json')
    builder, = [c for c in audit['checks'] if c['target'].startswith('postgrest-compiler@')]
    problems = []
    lock = ci.read(review.LOCK / 'builder.json')
    if not compiler_review.matches_build(builder, lock):
        problems.append('compiler_evidence_mismatch')
    for db in (audit['database'], ci.read(directory / 'trivy-db.json')):
        if (db['Version'] != 2 or not dt.datetime.fromisoformat(db['UpdatedAt']) <= now
                < dt.datetime.fromisoformat(db['NextUpdate'])):
            problems.append('stale_advisory_database')
    if audit['gaps'] or any(c.get('gaps') for c in audit['checks']):
        problems.append('inventory_gap')
    fixed = {}
    try:
        fixed = review.fixed_packages(builder, now.date())
    except sc.ERRORS:
        problems.append('distribution_review_invalid')
    # A remote annotation is never a controller receipt. Recompute on both paths.
    for check in audit['checks']:
        for finding in check['findings']:
            finding.pop('exception', None)
    if sc.decide(audit['checks'], {}, compiler=builder, fixed=fixed) != 'passed':
        problems.append('direct_advisories')
    rows = [disposition(c['target'], f) for c in audit['checks'] for f in c['findings']]
    summary_path = directory / 'advisory-summary.json'
    summary_path.unlink()
    try:
        sbom.check(directory, True)
    except sc.ERRORS:
        problems.append('sbom_advisories')
    summary = ci.read(summary_path)
    expected = {name for section in ('services', 'build_images') for name in e1.load_matrix()[section]}
    if summary.keys() != expected | {'source'}:
        problems.append('sbom_coverage')
    linked = [r for r in summary.get('rest', {}).get('verified_fixed', [])]
    if {r['package'] for r in linked} != {name for _, name, _ in fixed if name == 'zlib1g-dev'}:
        problems.append('distribution_disagreement')
    return dict(findings=rows, sbom=summary, blockers=sorted(set(problems)),
                raw_counts=dict(Counter(r['severity'] for r in rows)),
                remaining=dict(Counter(r['severity'] for r in rows if r['blocking'])),
                classified=dict(Counter(r['category'] for r in rows if r['blocking'])),
                database=audit['database'], core=builder['pre_optimization'])


def attach_tracker(supply, path):
    # TK-SUP-002. External observations never replace verified_fixed or raw findings.
    tracker, raw = transport.read_json_file(path)
    compiler_review.vendor_comparisons(supply['findings'], tracker, ci.read(review.LOCK / 'builder.json'))
    supply['tracker'] = dict(sha256=hashlib.sha256(raw).hexdigest(), kernel_headers=dict(Counter(
        row['vendor']['comparison'] for row in supply['findings']
        if row['category'] == 'kernel_headers' and row['blocking'])))


def evaluate(directory, snapshot, *, scope='v0.1'):
    revision = snapshot['revision']
    record, evidence, audit = ci.bind(directory, revision)
    packet = ci.read(directory / 'requirements/independent-review.json')
    now = dt.datetime.now(dt.UTC)
    expected = review.requirements(evidence, revision, now.date(), draft_only=True)
    expected.update(distribution_subject=review.compiler_subject(), drafts=dict(review.drafts(expected)))
    ci.require(packet == expected, 'wrong acceptance packet')
    for role, draft in expected['drafts'].items():
        ci.require(ci.read(directory / 'requirements' / (role + '.draft.json')) == draft, 'wrong draft')
    reasons = acceptance.release_blockers(record, evidence=evidence, scope=scope)
    supply = evaluate_supply(audit, now)
    reasons.extend(supply['blockers'])
    if not snapshot['reviewed']:
        reasons.append('github_review')
    if not snapshot['mergeable']:
        reasons.append('merge_blocked')
    for name, run in snapshot['runs'].items():
        if run['result'] != 'success':
            reasons.append('ci_' + name)
    if record['result'] != 'passed':
        reasons.append('release_cases')
    # Controller review can resolve the independent decision only. It cannot
    # rewrite a failed GitHub job, missing external controls or candidate gate.
    deferred = list(acceptance.V01_DEFERRED_SCOPES) if scope == 'v0.1' else []
    return dict(status='blocked' if reasons else 'ready', checked_at=now.isoformat(), ci=snapshot,
                independent_review=record['independent_review'], baseline=record['baseline'],
                confidence=record['confidence'], deferred_controls=record['deferred_controls'],
                gate_scope=scope, blockers=sorted(set(reasons)), remaining=supply['remaining'],
                scope='local_replay_e1', deferred=deferred,
                groups=record['groups'], acceptance_set=record['set']), supply


def write_reports(out, report, supply):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, value in [('release-readiness', report), ('release-blockers', dict(
            revision=report['ci']['revision'], blockers=report['blockers'], deferred=report['deferred'])),
            ('advisory-dispositions', supply)]:
        sc.write(out / (filename + '.json'), value)
    lines = ['# MultiAgentZeta 發布準備檢查', '', '提交 ' + report['ci']['revision'],
             '狀態 ' + report['status'], '檢查時間 ' + report['checked_at'], '',
             '## 控制區判定', '', '- 逐條覆核 ' + report['independent_review']['result'],
             '- 基準線 ' + report['baseline']['decision'],
             '- Wilson 95% ' + report.get('confidence', {}).get('result', 'missing'), '', '## 直接稽核仍受阻的公告', '',
             '靜態庫與編譯器有重疊，SBOM 另列於 JSON，未相加。', '']
    lines.extend(f'- {key} {report["remaining"].get(key, 0)}' for key in ('CRITICAL', 'HIGH', 'UNKNOWN'))
    if 'tracker' in supply:
        counts = supply['tracker']['kernel_headers']
        lines.extend(['', '## 核心標頭版本比對', '', '主機核心尚未核實。版本比對不解除發布阻擋。', '',
                      f"- 達到參考修補版本 {counts.get('at_or_above', 0)}",
                      f"- 低於參考修補版本 {counts.get('below', 0)}",
                      f"- 無可比對版本 {counts.get('unverified', 0)}"])
    lines.extend(['', '## 發布阻擋', ''])
    lines.extend('- ' + name for name in report['blockers'] if name.isascii() and name.replace('_', '').replace('-', '').isalnum())
    (out / 'release-readiness.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pr', required=True, type=int)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--scope', choices=('v0.1', 'full'), default='v0.1',
                        help='v0.1 enforces mandatory v0.1 controls only; full also blocks on post-v0.1 controls')
    parser.add_argument('--debian-tracker', type=Path, help='Debian tracker JSON for diagnostic version comparisons')
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = ci.collect(args.pr, Path(tmp))
            report, supply = evaluate(Path(tmp), snapshot, scope=args.scope)
        if args.debian_tracker:
            attach_tracker(supply, args.debian_tracker)
        write_reports(args.out, report, supply)
    except (*sc.ERRORS, zipfile.BadZipFile) as error:
        print('Controller refused incomplete or stale evidence:', type(error).__name__, file=sys.stderr)
        return 2
    print('Release:', report['status'], 'blockers:', len(report['blockers']))
    return int(report['status'] != 'ready')


if __name__ == '__main__':
    sys.exit(main())
