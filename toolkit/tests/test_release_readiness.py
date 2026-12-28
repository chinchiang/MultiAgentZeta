"""Read-only controller checks must work even when the release jobs are blocked."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from toolkit.tools import ci_evidence as ci, release_readiness as readiness


class Readiness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_only_verified_regular_artifact_bytes_are_written(self):
        for name in ['requirements.json', '../other.json', 'a/b/c', '/outside', 'audit/audit.json']:
            data = io.BytesIO()
            with zipfile.ZipFile(data, 'w') as z:
                z.writestr(name, b'data')
            raw = data.getvalue()
            item = dict(size_in_bytes=len(raw), digest='sha256:' + hashlib.sha256(raw).hexdigest(), expired=False)
            for changes in [dict(expired=True), dict(size_in_bytes=0), dict(digest='other')]:
                with self.assertRaises(ValueError):
                    ci.archive(raw, dict(item, **changes), self.root)
            if name in ('requirements.json', 'audit/audit.json'):
                ci.archive(raw, item, self.root)
                self.assertEqual((self.root / name).read_bytes(), b'data')
                with self.assertRaises(FileExistsError):
                    ci.archive(raw, item, self.root)
            else:
                with self.assertRaises(ValueError):
                    ci.archive(raw, item, self.root)

    def test_never_fall_back_to_prior_success_or_other_base(self):
        ctx = dict(pr=208, head='a'*40, base='b'*40)
        source = dict(id=ci.candidate.IDENTITY)
        ref = dict(number=208, head=dict(sha=ctx['head'], repo=source),
                   base=dict(sha=ctx['base'], repo=source, ref='main'))
        run = dict(id=1, run_attempt=1, head_sha=ctx['head'], event='pull_request', status='completed',
                   conclusion='success', path='.github/workflows/env-tests.yml', pull_requests=[ref])
        later = dict(run, id=2, run_attempt=2, conclusion='failure')
        listing = dict(total_count=2, workflow_runs=[later, run])
        with patch.object(ci.candidate, 'api', return_value=listing):
            self.assertEqual(ci.latest(ctx, 'env-tests'), dict(id=2, attempt=2, result='failure'))
            for change in [dict(status='queued'), dict(path='other'), dict(head_sha='other'), dict(conclusion='cancelled')]:
                listing['workflow_runs'][0] = dict(later, **change)
                with self.assertRaises(ValueError):
                    ci.latest(ctx, 'env-tests')
            with self.assertRaises(ValueError):
                ci.latest(dict(ctx, base='new'), 'env-tests')

    def test_duplicate_digest_entry_is_refused(self):
        path = self.root / 'evidence.sha256'
        line = 'a'*64 + '  audit/audit.json\n'
        path.write_text(line)
        self.assertEqual(ci.manifest(path), {'audit/audit.json': 'a'*64})
        path.write_text(line * 2)
        with self.assertRaises(ValueError):
            ci.manifest(path)

    def test_header_review_does_not_clear_unknown_and_reports_are_write_once(self):
        finding = dict(id='CVE-example', package='linux-libc-dev', severity='UNKNOWN', version='1')
        row = readiness.disposition('postgrest-compiler@sha256:example', finding)
        self.assertTrue(row['blocking'])
        self.assertEqual(row['category'], 'kernel_headers')
        dest = self.root / 'report'
        report = dict(status='blocked', ci=dict(revision='a'*40), checked_at='test',
                      blockers=['independent_acceptance'], deferred=['e2_ownership'],
                      independent_review={'result': 'missing'}, baseline={'decision': 'blocked'}, remaining={'UNKNOWN': 1})
        readiness.write_reports(dest, report, dict(findings=[row]))
        self.assertEqual(ci.read(dest/'release-readiness.json'), report)
        self.assertEqual(ci.read(dest/'release-blockers.json')['blockers'], report['blockers'])
        self.assertEqual(ci.read(dest/'advisory-dispositions.json')['findings'], [row])
        self.assertIn('UNKNOWN 1', (dest/'release-readiness.md').read_text())
        with self.assertRaises(FileExistsError):
            readiness.write_reports(dest, report, {})

    def test_diagnostics_require_successful_prerequisites(self):
        run = dict(id=1, attempt=2, result='failure')
        jobs = [dict(name='env-tests', conclusion='success'), dict(name='release-acceptance', conclusion='failure')]
        with patch.object(ci.candidate, 'JOBS', {'env-tests': {'env-tests', 'release-acceptance'}}), \
                patch.object(ci, 'latest', return_value=run), \
                patch.object(ci.candidate, 'api', return_value=dict(total_count=2, jobs=jobs)):
            self.assertEqual(ci.verified_runs({})['env-tests']['jobs']['release-acceptance'], 'failure')
            jobs[0]['conclusion'] = 'skipped'
            with self.assertRaises(ValueError):
                ci.verified_runs({})

    def test_failed_audit_is_diagnostic_and_failed_e1_is_refused(self):
        run = dict(id=1, attempt=2, result='failure')
        fixture = Path(__file__).parent / 'fixtures/ci/run-view-50508468523-jobs.json'
        jobs = [dict(name='audit', conclusion='failure')]
        with patch.object(ci.candidate, 'JOBS', {'supply-chain': {'audit'}}), \
                patch.object(ci, 'latest', return_value=run), \
                patch.object(ci.candidate, 'api', return_value=dict(total_count=1, jobs=jobs)):
            self.assertEqual(ci.verified_runs({})['supply-chain']['jobs']['audit'], 'failure')
            ci.candidate.JOBS = {'env-tests': {'env-tests'}}
            jobs[0] = ci.read(fixture)['jobs'][0]
            with self.assertRaises(ValueError):
                ci.verified_runs({})

    def test_pr_snapshot_requires_same_repo_and_exact_refs(self):
        pr = dict(headRefOid='a'*40, baseRefOid='b'*40, state='OPEN', baseRefName='main',
                  isCrossRepository=False, reviewDecision='APPROVED', mergeStateStatus='CLEAN', isDraft=False)
        pull = dict(head=dict(sha='a'*40), base=dict(sha='b'*40), merge_commit_sha='c'*40)
        with patch.object(ci.candidate, 'gh', return_value=pr), patch.object(ci.candidate, 'api', return_value=pull):
            self.assertTrue(ci.snapshot(208)['reviewed'])
            for key, value in [('isCrossRepository', True), ('headRefOid', 'd'*40), ('baseRefName', 'other')]:
                before = pr[key]
                pr[key] = value
                with self.assertRaises(ValueError):
                    ci.snapshot(208)
                pr[key] = before
