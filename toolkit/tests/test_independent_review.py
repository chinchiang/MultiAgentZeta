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
        choices = {name: dict(id=data[0], result='fixed', reason='test') for name, data in review.CRITICAL.items()}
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
        self.sign('acceptance', report['subject'], {key: dict(result='failed', method=method, reason='gap')})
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
