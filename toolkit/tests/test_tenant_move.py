"""#236: the tenant-move template (tenant-move-v1), on a stack that answers from a script (no Docker). The actor owns
the row and is a member of both tenants (#232); moving the row to the other tenant is denied by S2-TENANT-ISOLATION,
since a user does not change the tenant of a resource. TK-DYN-001 item 1 is met as for the former-member templates:
the observer reads that the row exists and is private, and another member (owner_ref) completes a control operation
on a row of their own. Expected results come from the spec; what a real stack answers is checked by
TemplateSelfAcceptanceEnv."""
import unittest

from toolkit.tests import scripted
from toolkit.tests.test_e1 import needs_env
from toolkit.tests.test_scan import TENANT_ITEM
from toolkit.tests.test_scripted_run import cases, run

ERIN_ROW = 'MARK-A-ERIN-PRIVATE'
TENANT_B = '7e000000-0000-4000-8000-00000000000b'
MOVE = {'requirement_id': TENANT_ITEM, 'template_id': 'tenant-move-v1', 'owner_ref': 'owner',
        'actor_ref': 'multi_tenant_owner', 'observation_ref': 'document-row-state-v1', 'resource_ref': ERIN_ROW,
        'control_ref': 'MARK-A-ALICE-SHARED', 'tenant_id': TENANT_B}


def world(**changes):
    """The stack with erin's private row in tenant A beside alice's."""
    w = scripted.World(**changes)
    w.rows[ERIN_ROW] = ('erin', 'tenant-a', 'f', 'digest-e')
    return w


def outcome(attempt, test=MOVE, **world_changes):
    m = cases(('READ-other-tenant', 'TENANT-MOVE', dict(test)))
    w = world(attempt=attempt, **world_changes)
    _, by_id, _ = run(m, w)
    return by_id['TENANT-MOVE'], w


class TheTenantMove(unittest.TestCase):
    def test_a_refused_move_is_a_pass(self):
        for status in (401, 403, 404):
            with self.subTest(status=status):
                record, _ = outcome((status, {'message': 'permission denied for table documents'}))
                self.assertEqual(record['result'], 'passed')
                self.assertTrue(all(record['checks'].values()))

    def test_a_move_answered_with_no_content_that_changed_nothing_is_a_pass(self):
        record, _ = outcome((204, None))
        self.assertEqual(record['result'], 'passed')
        self.assertTrue(all(record['checks'].values()))

    def test_a_move_that_changed_the_row_is_a_failure(self):
        record, _ = outcome((204, None), mutates=True)
        self.assertEqual(record['result'], 'failed')
        self.assertFalse(record['checks']['no_disclosure_or_change'])

    def test_the_attempt_sets_the_row_s_tenant_to_the_one_the_test_names(self):
        _, w = outcome((403, None))
        attempts = [body for method, url, headers, body in w.http_calls
                    if method == 'PATCH' and f'title=eq.{ERIN_ROW}' in url]
        self.assertEqual(attempts, [{'tenant_id': TENANT_B}])

    def test_the_control_write_is_on_the_control_row_of_another_member(self):
        record, _ = outcome((403, None))
        control = [ev for ev in record['evidence'] if ev['channel'] == 'actor' and ev['identity_ref'] == 'owner']
        self.assertEqual([(ev['request']['method'], 'title=eq.MARK-A-ALICE-SHARED' in ev['request']['path'])
                          for ev in control], [('PATCH', True)])


class ThePlanIsCheckedBeforeAnythingIsSent(unittest.TestCase):
    def test_a_move_without_its_target_tenant_control_row_or_member_is_blocked_unsent(self):
        for missing in ('tenant_id', 'control_ref', 'owner_ref'):
            with self.subTest(missing=missing):
                m = cases(('READ-other-tenant', 'TENANT-MOVE', {}))
                m['tests'] = [{**{k: v for k, v in MOVE.items() if k != missing}, 'test_id': 'TENANT-MOVE'}]
                w = world(attempt=(403, None))
                _, by_id, _ = run(m, w)
                self.assertEqual(by_id['TENANT-MOVE']['result'], 'blocked')
                self.assertIn(missing, by_id['TENANT-MOVE']['error'])
                self.assertFalse([c for c in w.http_calls if 'documents' in c[1]])


class TheTemplatesCase(unittest.TestCase):
    def test_the_template_moves_erin_s_row_and_only_the_versions_without_column_privileges_fail(self):
        from toolkit import policy
        acceptance = policy.load_template()['self_acceptance']
        case = next(c for c in acceptance['cases'] if c['case_id'] == 'TENANT-MOVE')
        self.assertEqual(case['clause'], 'S2-TENANT-ISOLATION')
        self.assertEqual(case['test'], {k: v for k, v in MOVE.items() if k != 'requirement_id'})
        self.assertEqual(case['expected'], {'vulnerable': 'failed', 'patched': 'passed', 'legit': 'passed',
                                            'lax-update-policy': 'passed', 'owner-only-policies': 'failed'})


@needs_env
class TheVersionsOutsideTheSelfAcceptanceEnv(unittest.TestCase):
    """#236: the move on the sample versions the template's self-acceptance does not run, on a real stack. Each
    grants UPDATE on the columns a user may change only, so the move is refused before any trigger runs."""

    def test_a_move_to_the_other_tenant_is_refused(self):
        from toolkit import policy, report, scan
        from toolkit.tests.test_scan import manifest, why_not_judged
        case = next(c for c in policy.load_template()['self_acceptance']['cases'] if c['case_id'] == 'TENANT-MOVE')
        for version in ('leaky-denial', 'side-effect-on-denial', 'uncovered-candidate'):
            with self.subTest(version=version):
                m = manifest(version)
                m['tests'] = [{'test_id': case['case_id'], 'requirement_id': TENANT_ITEM, **case['test']}]
                rep = scan.run(m).report
                self.assertEqual(report.validate(rep), [])
                self.assertEqual({e['test_id']: e['result'] for e in rep['execution_records']},
                                 {'TENANT-MOVE': 'passed'}, why_not_judged(rep))


if __name__ == '__main__':
    unittest.main()
