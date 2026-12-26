"""Independent decisions are never inferred from test success or self-asserted reviewer IDs."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from toolkit import release_controls, transport
from toolkit.tools import independent_review as review, supply_chain


class Reviews(unittest.TestCase):
    today = dt.date(2026, 12, 24)
    revision = 'a' * 40

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        control = patch.object(review, 'CONTROL', self.root)
        control.start()
        self.addCleanup(control.stop)
        self.key = self.root / 'test'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', self.key], check=True)
        key = ' '.join(self.key.with_suffix('.pub').read_text().split()[:2])
        self.registry = dict(authors={}, reviewers={'2': dict(key=key, roles=['distribution', 'baseline', 'acceptance'])})
        self.save_registry()

    def save_registry(self):
        (self.root / 'registry.json').write_text(json.dumps(self.registry))

    def sign(self, role, subject, decisions):
        self.registry['authors'][subject] = [1]
        self.save_registry()
        doc = dict(subject=subject, role=role, decisions=decisions, issued=str(self.today),
                   expires='2026-12-29', reviewer=2)
        path = self.root / (role + '.json')
        path.write_text(json.dumps(doc))
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', self.key, '-n', 'MultiAgentZeta-' + role,
                        path], check=True)
        return path

    def test_fail_closed_on_changed_content_author_role_or_expiry(self):
        self.assertIsNone(review.verified('distribution', 'x', self.today))
        path = self.sign('distribution', 'x', {})
        for subject, day in [('y', self.today), ('x', dt.date(2026, 12, 29))]:
            with self.assertRaises(ValueError):
                review.verified('distribution', subject, day)
        for authors, roles in [([2], ['distribution']), ([1], ['baseline'])]:
            self.registry['authors']['x'] = authors
            self.registry['reviewers']['2']['roles'] = roles
            self.save_registry()
            with self.assertRaises(ValueError):
                review.verified('distribution', 'x', self.today)
        self.registry['reviewers']['2']['roles'] = ['distribution']
        self.save_registry()
        path.write_text(path.read_text() + ' ')
        with self.assertRaises(subprocess.CalledProcessError):
            review.verified('distribution', 'x', self.today)

    def test_only_exact_compiler_rows_are_classified(self):
        lock = transport.read_json(review.LOCK / 'builder.json')
        rows = transport.read_json(review.LOCK / 'applicability.json')['reviews']
        choices = {name: dict(id=data[0], result='fixed', reason='checked '+name, limitations='builder only') for name, data in review.CRITICAL.items()}
        findings = [dict(package=r['package'], id=r['id'], version=r['version'], applicability=r, severity='CRITICAL')
                    for r in rows if r['package'] in choices and choices[r['package']]['id'] == r['id']]
        compiler = dict(target='compiler', gaps=[], evidence=lock['files'], output_sha256=lock['rest'], findings=findings)
        self.assertEqual(review.fixed_packages(compiler, self.today), {})
        self.sign('distribution', review.compiler_subject(), choices)
        fixed = review.fixed_packages(compiler, self.today)
        self.assertEqual(len(fixed), 3)
        self.assertEqual(supply_chain.decide([compiler], {}, compiler=compiler, fixed=fixed), 'passed')
        self.assertEqual(supply_chain.decide([compiler], {}), 'blocked')
        self.assertEqual(supply_chain.decide([dict(compiler)], {}, compiler=compiler, fixed=fixed), 'blocked')
        findings[0]['version'] = 'other'
        with self.assertRaises(ValueError):
            review.fixed_packages(compiler, self.today)

    def test_baseline_decision_bound_to_entry_author_severity_and_revision(self):
        ledger = release_controls.BaselineLedger('test', {2}, 7)
        entry = dict(fingerprint='a', state='confirmed', owner='test', reason='scheduled', control='isolated',
                     scope='test', created=str(self.today), expires='2026-12-28')
        args = dict(revision=self.revision, author=1, major=False, today=self.today, exceptions={})
        with self.assertRaises(ValueError):
            review.approve_baseline(ledger, entry, **args)
        self.sign('baseline', review.digest([self.revision, entry, 1, False]), {'a': 'approve'})
        with self.assertRaises(ValueError):
            review.approve_baseline(ledger, dict(entry, control='other'), **args)
        review.approve_baseline(ledger, entry, **args)
        self.assertEqual(ledger.evaluate(self.today, {'a'}, set(), set(), set(), set())['baseline_count'], 1)

    def test_one_signed_requirement_cannot_pass_the_rest(self):
        rows = review.group_evidence.requirement_index({name: {'ci': 'ok'} for name in review.env_tests.full_test_ids()})
        groups = review.group_evidence.definitions()
        for group in groups.values():
            group['case_result'] = 'passed' if group['cases'] else 'not_evaluated'
            for case in group['cases']:
                case['results'] = {'ci': 'ok'}
        evidence = dict(groups=groups, catalog_sha256=hashlib.sha256(review.group_evidence.CATALOG.read_bytes()).hexdigest(),
                        scope='local_replay_e1', revision=self.revision,
                        runs=dict(ci=dict(head=self.revision, sha256='f' * 64)), requirements=rows)
        report = review.requirements(evidence, self.revision, self.today)
        key = next(iter(rows))
        method = report['requirements'][key]['methods'][0]
        self.sign('acceptance', report['subject'], {key: dict(result='failed', method=method, reason='gap', limitations='replay only')})
        result = review.requirements(evidence, self.revision, self.today)['requirements']
        self.assertEqual(result[key]['acceptance'], 'failed')
        self.assertEqual(sum(row['acceptance'] == 'not_evaluated' for row in result.values()), 140)
        for invalid in [dict(revision='a' * 39 + 'b'), dict(groups={}), dict(catalog_sha256='0' * 64)]:
            with self.assertRaises(ValueError):
                review.requirements(dict(evidence, **invalid), self.revision, self.today)
        missing = rows[key]['tests'].pop(method)
        with self.assertRaisesRegex(ValueError, 'test references'):
            review.requirements(evidence, self.revision, self.today)
        rows[key]['tests'][method] = missing
        rows[key]['tests']['invented'] = dict(reference='method', results={'ci': 'ok'})
        with self.assertRaisesRegex(ValueError, 'test references'):
            review.requirements(evidence, self.revision, self.today)
        del rows[key]
        with self.assertRaises(ValueError):
            review.requirements(evidence, self.revision, self.today)

    def test_revoke_even_before_expiry_and_reject_bad_reasons(self):
        row = dict(reason='核對版本與來源', limitations='限編譯容器')
        path = self.sign('distribution', 'subject', {'example': row})
        doc = transport.read_json(path)
        self.registry['revoked'] = [review.digest(doc)]
        self.save_registry()
        with self.assertRaisesRegex(ValueError, 'revoked'):
            review.verified('distribution', 'subject', self.today)
        for reason in ['人工覆核', '覆核。', '！ git push example', 'gh pr create', ' ']:
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                review.validate_reasons({'example': dict(row, reason=reason)})
        with self.assertRaises(ValueError):
            review.validate_reasons({'first': row, 'second': dict(row, reason='核對版本 與來源。')})
        self.assertTrue(review.validate_reasons({'first': row}) is None)

    def test_complete_signed_ci_only_resolves_the_independent_gate(self):
        from toolkit import acceptance
        rows = review.group_evidence.requirement_index({name: {'ci': 'ok'} for name in review.env_tests.full_test_ids()})
        groups = review.group_evidence.definitions()
        for group in groups.values():
            group['case_result'] = 'passed' if group['cases'] else 'not_evaluated'
            for case in group['cases']:
                case['results'] = {'ci': 'ok'}
        evidence = dict(groups=groups, catalog_sha256=hashlib.sha256(review.group_evidence.CATALOG.read_bytes()).hexdigest(),
                        scope='local_replay_e1', revision=self.revision,
                        runs=dict(ci=dict(head=self.revision, sha256='f' * 64)), requirements=rows)
        report = review.requirements(evidence, self.revision, self.today)
        drafts = dict(review.drafts(report))
        decisions = drafts['acceptance']['decisions']
        self.assertEqual(len(drafts['distribution']['decisions']), 3)
        for key, row in decisions.items():
            self.assertIsNone(row['result'])
            row.update(reason='synthetic coverage for ' + key, limitations='local only',
                       method=report['requirements'][key]['methods'][0], result='passed')
        path = self.sign('acceptance', report['subject'], decisions)
        record = dict(result='passed', overall_status='partial', open_items=[], groups=[],
                      ground_truth={}, controls_commit=self.revision, not_evaluated=[], group_evidence=evidence)
        with patch.object(acceptance, 'datetime') as clock:
            clock.now.return_value.date.return_value = self.today
            reasons = acceptance.release_blockers(record, evidence=evidence)
            self.assertNotIn('independent_acceptance', reasons)
            self.assertEqual(record['baseline']['decision'], 'blocked')
            self.assertTrue({'live_model_acceptance', 'partial'} <= set(reasons))
            for deferred in ('e2_ownership', 'baseline', 'confidence_interval'):
                self.assertNotIn(deferred, reasons)
                self.assertIn(deferred, record['deferred_controls'])
            full_reasons = acceptance.release_blockers(record, evidence=evidence, scope='full')
            self.assertTrue({'e2_ownership', 'baseline', 'confidence_interval', 'live_model_acceptance'} <= set(full_reasons))
            self.assertEqual(record['independent_review']['receipt']['decision'], review.digest(transport.read_json(path)))
            clock.now.return_value.date.return_value = dt.date(2026, 12, 29)
            self.assertIn('independent_acceptance', acceptance.release_blockers(record, evidence=evidence))
            self.assertEqual(record['independent_review']['result'], 'invalid')
            renewed = review.requirements(evidence, self.revision, dt.date(2026, 12, 29), draft_only=True)
            self.assertIsNone(renewed['receipt'])
            self.assertTrue(all(r['acceptance'] == 'not_evaluated' for r in renewed['requirements'].values()))
            self.assertIn('independent_acceptance', acceptance.release_blockers(record))

    def test_baseline_controller_checks_revision_repair_and_recurrence(self):
        entry = dict(fingerprint='x', state='confirmed', owner='test', reason='scheduled', control='isolated',
                     scope='test', created=str(self.today), expires='2026-12-28')
        subject = review.digest([self.revision, entry, 1, False])
        path = self.sign('baseline', subject, {'x': 'approve'})
        folder = self.root / 'baselines' / subject
        folder.mkdir(parents=True)
        for file in [path, path.with_suffix('.json.sig')]:
            file.rename(folder / file.name)
        observed = dict(scope='test', revision=self.revision, approvers=[2], max_days=7,
                        proposals=[dict(entry=entry, author=1, revision=self.revision, major=False)],
                        confirmed=['x'], required_gaps=[], previous=['test'], current=['test'], explained=[],
                        fixed={'x': self.revision}, passed={})
        def status():
            (self.root / 'baseline-observations.json').write_text(json.dumps(observed))
            return release_controls.baseline_status(self.revision, self.today)
        self.assertEqual(status()['baseline_count'], 1)
        observed['passed']['x'] = self.revision
        self.assertEqual(status()['reasons'], ['recurrence'])
        observed['confirmed'] = []
        self.assertEqual(status()['decision'], 'no_regression')
        saved = observed.copy()
        observed.update(proposals=[], fixed={}, passed={})
        self.assertEqual(status()['decision'], 'no_regression')
        observed.update(saved)
        observed['revision'] = 'f' * 40
        observed['confirmed'] = ['x']
        (self.root / 'baseline-observations.json').write_text(json.dumps(observed))
        later = release_controls.baseline_status(observed['revision'], self.today)
        self.assertEqual(later['reasons'], ['recurrence'])
        observed['proposals'] = []
        (self.root / 'baseline-observations.json').write_text(json.dumps(observed))
        archived = release_controls.baseline_status(observed['revision'], self.today)
        self.assertEqual(archived['reasons'], ['recurrence'])
        self.assertEqual(archived['events'][0]['action'], 'prior_repair')
        with self.assertRaises(ValueError):
            status()
