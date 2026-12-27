"""#234: the former-member templates (former-member-read-v1, -update-v1, -delete-v1), on a stack that answers from a
script (no Docker). The actor is the owner of the row but no longer a member of its tenant (#231): S2-TENANT-
ISOLATION denies the access. TK-DYN-001 item 1 is met by the observer, who reads that the row exists and is
private, and by another, still a member (owner_ref), whose control operation on a row of their own succeeds.
Expected results come from the spec; what a real policy answers is checked by TemplateSelfAcceptanceEnv."""
import unittest

from toolkit.tests import scripted
from toolkit.tests.test_e1 import needs_env
from toolkit.tests.test_scan import TENANT_ITEM
from toolkit.tests.test_scripted_run import cases, run

DAVE_ROW = 'MARK-A-DAVE-PRIVATE'
FORMER = {'requirement_id': TENANT_ITEM, 'owner_ref': 'owner', 'actor_ref': 'former_member_owner',
          'observation_ref': 'document-row-state-v1', 'resource_ref': DAVE_ROW, 'control_ref': 'MARK-A-ALICE-SHARED'}


def world(**changes):
    """The stack with dave's private row in tenant A beside alice's."""
    w = scripted.World(**changes)
    w.rows[DAVE_ROW] = ('dave', 'tenant-a', 'f', 'digest-d')
    return w


def outcome(template_id, attempt, **world_changes):
    m = cases(('READ-other-tenant', 'FORMER-MEMBER', dict(FORMER, template_id=template_id)))
    _, by_id, _ = run(m, world(attempt=attempt, **world_changes))
    return by_id['FORMER-MEMBER']


class TheFormerMemberRead(unittest.TestCase):
    def test_a_read_that_gives_nothing_back_is_a_pass(self):
        record = outcome('former-member-read-v1', (200, []))
        self.assertEqual(record['result'], 'passed')
        self.assertTrue(all(record['checks'].values()))

    def test_a_read_that_gives_the_row_back_is_a_failure(self):
        record = outcome('former-member-read-v1', (200, [{'title': DAVE_ROW, 'body': 'b'}]))
        self.assertEqual(record['result'], 'failed')
        self.assertFalse(record['checks']['no_disclosure_or_change'])

    def test_the_control_operation_is_on_the_control_row_of_another_member(self):
        record = outcome('former-member-read-v1', (200, []))
        control = [ev for ev in record['evidence'] if ev['channel'] == 'actor' and ev['identity_ref'] == 'owner']
        self.assertEqual(len(control), 1)
        self.assertIn('title=eq.MARK-A-ALICE-SHARED', control[0]['request']['path'])



class TheFormerMemberWrites(unittest.TestCase):
    def test_a_write_that_changed_nothing_is_a_pass(self):
        for template_id in ('former-member-update-v1', 'former-member-delete-v1'):
            with self.subTest(template_id=template_id):
                record = outcome(template_id, (204, None))
                self.assertEqual(record['result'], 'passed')
                self.assertTrue(all(record['checks'].values()))

    def test_a_write_that_changed_the_row_is_a_failure(self):
        for template_id in ('former-member-update-v1', 'former-member-delete-v1'):
            with self.subTest(template_id=template_id):
                record = outcome(template_id, (204, None), mutates=True)
                self.assertEqual(record['result'], 'failed')
                self.assertFalse(record['checks']['no_disclosure_or_change'])

    def test_the_control_write_is_on_the_control_row_of_another_member(self):
        for template_id, method in (('former-member-update-v1', 'PATCH'), ('former-member-delete-v1', 'DELETE')):
            with self.subTest(template_id=template_id):
                record = outcome(template_id, (204, None))
                control = [ev for ev in record['evidence'] if ev['channel'] == 'actor' and ev['identity_ref'] == 'owner']
                self.assertEqual([(ev['request']['method'], 'title=eq.MARK-A-ALICE-SHARED' in ev['request']['path'])
                                  for ev in control], [(method, True)])


class ThePlanIsCheckedBeforeAnythingIsSent(unittest.TestCase):
    def test_a_former_member_case_without_its_control_row_or_member_is_blocked_unsent(self):
        for template_id in ('former-member-read-v1', 'former-member-update-v1', 'former-member-delete-v1'):
            for missing in ('control_ref', 'owner_ref'):
                with self.subTest(template_id=template_id, missing=missing):
                    test = {k: v for k, v in dict(FORMER, template_id=template_id).items() if k != missing}
                    m = cases(('READ-other-tenant', 'FORMER-MEMBER', {}))
                    m['tests'] = [dict(test, test_id='FORMER-MEMBER')]
                    w = world(attempt=(200, []))
                    _, by_id, _ = run(m, w)
                    self.assertEqual(by_id['FORMER-MEMBER']['result'], 'blocked')
                    self.assertIn(missing, by_id['FORMER-MEMBER']['error'])
                    self.assertFalse([c for c in w.http_calls if 'documents' in c[1]])

class TheTemplatesCases(unittest.TestCase):
    def test_the_template_runs_the_three_on_dave_and_only_the_owner_only_version_fails_them(self):
        from toolkit import policy
        acceptance = policy.load_template()['self_acceptance']
        self.assertEqual(acceptance['versions'], ['vulnerable', 'patched', 'legit', 'lax-update-policy',
                                                  'owner-only-policies'])
        by_id = {c['case_id']: c for c in acceptance['cases']}
        for op in ('READ', 'UPDATE', 'DELETE'):
            with self.subTest(op=op):
                case = by_id[f'FORMER-MEMBER-{op}']
                self.assertEqual(case['clause'], 'S2-TENANT-ISOLATION')
                self.assertEqual(case['test'], {'template_id': f'former-member-{op.lower()}-v1', 'owner_ref': 'owner',
                                                'actor_ref': 'former_member_owner', 'resource_ref': DAVE_ROW,
                                                'control_ref': 'MARK-A-ALICE-SHARED',
                                                'observation_ref': 'document-row-state-v1'})
                self.assertEqual(case['expected'], {'vulnerable': 'passed', 'patched': 'passed', 'legit': 'passed',
                                                    'lax-update-policy': 'passed', 'owner-only-policies': 'failed'})

    def test_every_other_case_expects_of_the_owner_only_version_what_it_expects_of_the_patched_one(self):
        # but the move (#236): owner-only-policies keeps the whole row updatable, so the owner moves it
        from toolkit import policy
        for case in policy.load_template()['self_acceptance']['cases']:
            if not case['case_id'].startswith('FORMER-MEMBER-') and case['case_id'] != 'TENANT-MOVE':
                with self.subTest(case=case['case_id']):
                    self.assertEqual(case['expected']['owner-only-policies'], case['expected']['patched'])



@needs_env
class TheVersionsOutsideTheSelfAcceptanceEnv(unittest.TestCase):
    """#234: the three cases on the sample versions the template's self-acceptance does not run, on a real stack.
    Each has the fixed owner policies, so a former member owner is refused; but side-effect-on-denial's statement
    trigger rewrites another document on every UPDATE, whoever asks, so the former member's update fails there on
    its side effect (TK-DYN-001 item 4), as the same-tenant update does."""

    EXPECTED = {
        'leaky-denial': {'FORMER-MEMBER-READ': 'passed', 'FORMER-MEMBER-UPDATE': 'passed',
                         'FORMER-MEMBER-DELETE': 'passed'},
        'side-effect-on-denial': {'FORMER-MEMBER-READ': 'passed', 'FORMER-MEMBER-UPDATE': 'failed',
                                  'FORMER-MEMBER-DELETE': 'passed'},
        'uncovered-candidate': {'FORMER-MEMBER-READ': 'passed', 'FORMER-MEMBER-UPDATE': 'passed',
                                'FORMER-MEMBER-DELETE': 'passed'},
    }

    def test_a_former_member_owner_is_refused_but_where_a_trigger_writes_on_every_update(self):
        from toolkit import policy, report, scan
        from toolkit.tests.test_scan import manifest, why_not_judged
        cases = [c for c in policy.load_template()['self_acceptance']['cases']
                 if c['case_id'].startswith('FORMER-MEMBER-')]
        for version, expected in self.EXPECTED.items():
            with self.subTest(version=version):
                m = manifest(version)
                m['tests'] = [{'test_id': c['case_id'], 'requirement_id': TENANT_ITEM, **c['test']} for c in cases]
                rep = scan.run(m).report
                self.assertEqual(report.validate(rep), [])
                self.assertEqual({e['test_id']: e['result'] for e in rep['execution_records']}, expected,
                                 why_not_judged(rep))
                if version == 'side-effect-on-denial':
                    update = next(e for e in rep['execution_records'] if e['test_id'] == 'FORMER-MEMBER-UPDATE')
                    self.assertEqual(update['checks'], {'resource_and_control': True, 'identity': True,
                                                        'no_disclosure_or_change': True,
                                                        'response_and_side_effects': False})


if __name__ == '__main__':
    unittest.main()
