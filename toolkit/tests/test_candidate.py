"""Pre-merge signing boundaries and evidence binding."""
import hashlib
from http.client import IncompleteRead
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from toolkit.tools import candidate as gate
from toolkit.tools import supply_chain as sc

HEAD, BASE = 'a' * 40, 'b' * 40


class Candidate(unittest.TestCase):
    def test_signer_cannot_execute_candidate_or_checkout(self):
        text = (sc.ROOT / '.github/workflows/candidate.yml').read_text()
        self.assertNotIn('pull_request', text)
        before, rest = text.split('  sign:')
        signer, after = rest.split('  verify:')
        for block in (before, signer, after):
            self.assertIn("github.ref == 'refs/heads/main' && github.ref_protected", block)
        self.assertNotIn('ubuntu-24.04', text)
        self.assertIn('concurrency:', text)
        self.assertNotIn(': write', before + after)
        self.assertNotIn('run:', signer)
        self.assertNotIn('checkout', signer)
        self.assertIn(gate.TYPE, signer)
        self.assertIn('needs: [prepare, sign]', after)

    def test_exact_archive_and_member(self):
        for name in ['maz-secrets', '../maz-secrets']:
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as archive:
                archive.writestr(name, b'content')
            raw = stream.getvalue()
            record = dict(size=len(raw), archiveDigest='sha256:' + hashlib.sha256(raw).hexdigest())
            if name == 'maz-secrets':
                self.assertEqual(gate.binary(raw, record), b'content')
            else:
                with self.assertRaises(ValueError):
                    gate.binary(raw, record)
            with self.assertRaises(ValueError):
                gate.binary(raw, dict(record, archiveDigest='sha256:' + '0' * 64))

    @patch.object(gate, 'gh')
    def test_stale_head_and_missing_approval(self, gh):
        pr = dict(headRefOid=HEAD, baseRefOid=BASE, baseRefName='main', isCrossRepository=False, isDraft=False,
                  state='OPEN', reviewDecision='APPROVED', mergeStateStatus='CLEAN')
        gh.return_value = pr
        gate.check_pr('207', HEAD, BASE)
        for change in [dict(reviewDecision='REVIEW_REQUIRED'), dict(isCrossRepository=True),
                       dict(headRefOid=BASE), dict(mergeStateStatus='BLOCKED')]:
            gh.return_value = dict(pr, **change)
            with self.assertRaises(ValueError):
                gate.check_pr('207', HEAD, BASE)

    @patch.dict(os.environ, GITHUB_RUN_ID='88', GITHUB_RUN_ATTEMPT='1')
    @patch.object(gate, 'check_pr')
    @patch.object(gate, 'api')
    def test_required_jobs_on_current_attempt(self, api, check):
        repo = dict(id=gate.IDENTITY)
        pr = dict(number=207, head=dict(sha=HEAD, repo=repo), base=dict(sha=BASE, ref='main', repo=repo))
        jobs = [dict(name=name, conclusion='success') for names in gate.JOBS.values() for name in names]
        artifact = dict(name='maz-secrets-linux-amd64-7-2', id=9, expired=False, size_in_bytes=32,
                        digest='sha256:' + '0' * 64)

        def response(path):
            if 'artifacts' in path:
                return dict(total_count=1, artifacts=[artifact])
            if 'jobs' in path:
                self.assertIn('/attempts/2/', path)
                return dict(total_count=len(jobs), jobs=jobs)
            workflow = path.split('/')[2]
            run = dict(id=7, run_attempt=2, pull_requests=[pr], head_sha=HEAD, event='pull_request',
                       path='.github/workflows/' + workflow, conclusion='success')
            return dict(total_count=1, workflow_runs=[run])

        api.side_effect = response
        self.assertEqual(gate.evidence('207', HEAD, BASE)['artifact'], 9)
        jobs[-1]['conclusion'] = 'skipped'
        with self.assertRaises(ValueError):
            gate.evidence('207', HEAD, BASE)
        jobs[-1]['conclusion'] = 'success'
        artifact['name'] = 'maz-secrets-linux-amd64-7-1'
        with self.assertRaises(ValueError):
            gate.evidence('207', HEAD, BASE)


    @patch.dict(os.environ, GITHUB_RUN_ID='88', GITHUB_RUN_ATTEMPT='1')
    @patch.object(gate, 'check_pr')
    @patch.object(gate, 'api')
    def test_the_job_that_builds_the_signed_binary_must_have_succeeded(self, api, check):
        """#211: the signed maz-secrets comes from the supply-chain run's build-maz-secrets job; a run where that job
        did not succeed gives no candidate, though audit did. The names are the workflows' own, written out here."""
        repo = dict(id=gate.IDENTITY)
        pr = dict(number=207, head=dict(sha=HEAD, repo=repo), base=dict(sha=BASE, ref='main', repo=repo))
        names = {'docs-check.yml': ['check (3.12)', 'check (3.13)', 'check (3.14)'],
                 'env-tests.yml': ['env-tests', 'release-acceptance'],
                 'supply-chain.yml': ['build-maz-secrets', 'audit']}
        jobs = {workflow: [dict(name=n, conclusion='success') for n in listed] for workflow, listed in names.items()}
        artifact = dict(name='maz-secrets-linux-amd64-7-2', id=9, expired=False, size_in_bytes=32,
                        digest='sha256:' + '0' * 64)
        runs = {}

        def response(path):
            if 'artifacts' in path:
                return dict(total_count=1, artifacts=[artifact])
            if 'jobs' in path:
                listed = jobs[runs[path.split('/')[2]]]
                return dict(total_count=len(listed), jobs=listed)
            workflow = path.split('/')[2]
            rid = 7 + len(runs)
            runs[str(rid)] = workflow
            run = dict(id=rid, run_attempt=2, pull_requests=[pr], head_sha=HEAD, event='pull_request',
                       path='.github/workflows/' + workflow, conclusion='success')
            return dict(total_count=1, workflow_runs=[run])

        api.side_effect = response
        artifact['name'] = 'maz-secrets-linux-amd64-9-2'  # the supply-chain run is the third one asked for
        self.assertEqual(gate.evidence('207', HEAD, BASE)['artifact'], 9)
        for conclusion in ('skipped', 'failure', None):
            runs.clear()
            jobs['supply-chain.yml'][0]['conclusion'] = conclusion
            with self.subTest(conclusion=conclusion), self.assertRaises(ValueError):
                gate.evidence('207', HEAD, BASE)
        runs.clear()
        jobs['supply-chain.yml'] = [dict(name='audit', conclusion='success')]  # no build job at all
        with self.assertRaises(ValueError):
            gate.evidence('207', HEAD, BASE)


class Sources(unittest.TestCase):
    def test_optional_sdk_in_inventory(self):
        found = sc.acceptance.repository_components()[0] + sc.bedrock_packages()
        bom = sc.inventory(found, [dict(name='maz-secrets', version='1')], Path(__file__))
        item = next(x for x in bom['components'] if x['name'] == 'boto3')
        self.assertIn(dict(name='maz:dependency', value='optional'), item['properties'])

    def test_source_retries_incomplete_reads_but_never_checksum_mismatch(self):
        digest = hashlib.sha256(b'complete').hexdigest()
        for last, error, attempts in [(b'complete', None, 3), (b'wrong', ValueError, 1), (None, IncompleteRead, 3)]:
            with self.subTest(last=last), tempfile.TemporaryDirectory() as folder:
                cache = Path(folder)
                replies = [io.BytesIO(b'part') for _ in range(attempts)]
                for response in replies:
                    response.length = 8
                if last:
                    replies[-1] = io.BytesIO(last)
                with patch('urllib.request.urlopen', side_effect=replies) as request, patch('time.sleep'):
                    if error:
                        with self.assertRaises(error):
                            sc.rebuild.fetch(cache, 'https://example.invalid/', digest)
                        self.assertEqual(list(cache.iterdir()), [])
                    else:
                        self.assertEqual(sc.rebuild.fetch(cache, 'https://example.invalid/', digest), last)
                        self.assertEqual((cache / digest).read_bytes(), last)
                    self.assertEqual(request.call_count, attempts)

    def test_source_cache_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            digest = sc.sha(Path(__file__))
            (cache / digest).symlink_to(Path(__file__))
            with self.assertRaises(ValueError):
                sc.rebuild.fetch(cache, '', digest)
