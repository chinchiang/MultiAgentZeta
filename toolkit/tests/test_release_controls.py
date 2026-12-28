"""TK-ENV-010 and TK-GAT-006. Synthetic observations only."""
from datetime import timedelta
import unittest

from toolkit.release_controls import OwnershipChallenge, baseline_comparison
from toolkit.tests.test_authorization import NOW, record


class Ownership(unittest.TestCase):
    def setUp(self):
        self.grant = record(environment='E2', targets=['test-project'])
        self.target = dict(project='test-project', run='one', hosts=['test.invalid', 'alias.invalid'],
                           region='local', test=True)

    def challenge(self):
        return OwnershipChallenge(self.target, self.grant, NOW, timedelta(minutes=1))

    def observation(self, challenge):
        return dict(project='test-project', run='one', region='local', test=True,
                    bindings={'test.invalid': 'test-project', 'alias.invalid': 'test-project'},
                    admin_only=True, method='GET', redirected=False, nonce=challenge.nonce)

    def test_admin_readback_is_single_use(self):
        probe = self.challenge()
        args = self.target, self.grant, set(), self.observation(probe), NOW
        self.assertTrue(probe.verify(*args))
        self.assertFalse(probe.verify(*args))
        self.assertFalse(self.challenge().verify(*args))

    def test_scope_denylist_and_expiry(self):
        for target, grant, denied, now in [
                (dict(self.target, run='two'), self.grant, set(), NOW),
                (self.target, dict(self.grant, operations=[]), set(), NOW),
                (self.target, self.grant, {'test-project'}, NOW),
                (self.target, self.grant, set(), NOW + timedelta(minutes=1))]:
            probe = self.challenge()
            self.assertFalse(probe.verify(target, grant, denied, self.observation(probe), now))

    def test_no_redirect_public_write_or_partial_domain_proof(self):
        for changes in [dict(admin_only=False), dict(method='POST'), dict(redirected=True), dict(test=False),
                        dict(region='other'), dict(project='production'), dict(nonce='old'),
                        dict(bindings={'test.invalid': 'test-project'}),
                        dict(bindings={'test.invalid': 'test-project', 'alias.invalid': 'other'})]:
            probe = self.challenge()
            observed = dict(self.observation(probe), **changes)
            self.assertFalse(probe.verify(self.target, self.grant, set(), observed, NOW))
            self.assertFalse(probe.verify(self.target, self.grant, set(), self.observation(probe), NOW))


class Baseline(unittest.TestCase):
    def check(self, reason=None, **values):
        today = NOW.date()
        inputs = dict(approved={'known': today + timedelta(days=1)}, confirmed={'known'}, required_gaps=set(),
                      repaired=set(), previous={'endpoint'}, current={'endpoint'}, explained=set(), today=today)
        result = baseline_comparison(**dict(inputs, **values))
        self.assertEqual(result, dict(decision='blocked' if reason else 'no_regression',
                                      reasons=[reason] if reason else [], baseline_count=1))

    def test_new_finding(self):
        self.check('new_finding', confirmed={'new'})

    def test_recurrence(self):
        self.check('recurrence', confirmed={'old'}, repaired={'old'})

    def test_new_required_gap(self):
        self.check('new_required_gap', required_gaps={'blocked'})

    def test_expiry(self):
        self.check('expired', approved={'known': NOW.date()})

    def test_coverage_loss(self):
        self.check('unexplained_coverage_loss', current={'replacement'})

    def test_no_regression_is_relative(self):
        self.check()
        self.check(current=set(), explained={'endpoint'})


class BaselineEvents(unittest.TestCase):
    def setUp(self):
        from toolkit.release_controls import BaselineLedger
        self.ledger = BaselineLedger('test', {1, 2}, 7)
        self.entry = dict(fingerprint='x', state='confirmed', owner='team', reason='scheduled',
                          control='isolated', scope='test', created='2026-11-05', expires='2026-11-10')
        self.args = dict(author=1, reviewer=2, major=False, today=NOW.date(), exceptions={})

    def test_approval_requires_complete_scoped_record_and_another_human(self):
        for key in self.entry:
            invalid = self.entry.copy()
            del invalid[key]
            with self.assertRaises(ValueError):
                self.ledger.approve(invalid, **self.args)
        for values in [dict(reviewer=1), dict(reviewer=3), dict(reviewer=True), dict(major=True),
                       dict(major=True, exceptions={('test', 'x'): NOW.date()})]:
            with self.assertRaises(ValueError):
                self.ledger.approve(self.entry, **dict(self.args, **values))
        for values in [dict(expires='2026-11-30'), dict(scope='other'), dict(state='other')]:
            with self.assertRaises(ValueError):
                self.ledger.approve(dict(self.entry, **values), **self.args)
        self.ledger.approve(self.entry, **dict(self.args, major=True,
                            exceptions={('test', 'x'): NOW.date() + timedelta(days=6)}))

    def test_only_repaired_and_retested_same_commit_is_removed_and_recurrence_blocks(self):
        def result():
            return self.ledger.evaluate(NOW.date(), {'x'}, set(), set(), set(), set())
        self.ledger.approve(self.entry, **self.args)
        head = 'a' * 40
        self.ledger.reconcile({'x': head}, {'x': 'b' * 40}, head)
        self.assertTrue(result()['growth_warning'])
        self.assertEqual(result()['decision'], 'no_regression')
        self.ledger.reconcile({'x': head}, {'x': head}, head)
        self.assertEqual(result()['baseline_count'], 0)
        self.assertEqual(result()['reasons'], ['recurrence'])
        self.assertEqual(result()['events'][-1]['revision'], head)
        with self.assertRaises(ValueError):
            self.ledger.approve(self.entry, **self.args)

    def test_expired_approval_and_changed_state_do_not_cover_a_finding(self):
        self.ledger.approve(dict(self.entry, state='blocked'), **self.args)
        result = self.ledger.evaluate(NOW.date() + timedelta(days=5), {'x'}, set(), set(), set(), set())
        self.assertEqual(result['decision'], 'blocked')
        self.assertEqual(set(result['reasons']), {'expired', 'baseline_state_changed'})
