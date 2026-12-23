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
