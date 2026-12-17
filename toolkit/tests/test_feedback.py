"""Bounded feedback limits and stop conditions (〈定義：有界回饋流程〉, 〈定義：觀測紀錄〉; TK-RUN-010, TK-RUN-011, #196).

Verifies:
- Unconfigured limits.feedback produces no observation-derived candidate declarations.
- Malformed limits.feedback or feedback_state blocks the run at preflight.
- Repeated routes, infinite new IDs (UUID/int/hex), malicious out-of-scope redirects, multi-round cost/duration/round
  limits, per-round declaration caps, scope/commit changes, and environment failures all stop and record reasons.
- In-scope observations only propose candidate declarations for human confirmation; no test is added to the current run.
"""
import copy
import unittest

from toolkit import feedback, report, scan
from toolkit.tests import scripted
from toolkit.tests.test_candidate_declarations import sample_map
from toolkit.tests.test_scan import manifest
from toolkit.tests.test_scripted_run import one_case

POLICY = {
    'max_rounds': 3,
    'max_new_declarations': 4,
    'max_total_cost_usd': 1.0,
    'max_total_duration_seconds': 600,
}


def run_with_feedback(location, fb_policy=POLICY, prior=None, status=302):
    m = one_case('READ-other-tenant')
    if fb_policy is not None:
        m['limits']['feedback'] = copy.deepcopy(fb_policy)
    if prior is not None:
        m['feedback_state'] = copy.deepcopy(prior)
    world = scripted.World(attempt=(status, None), location=location)
    prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
    return scan.run(m, prepare=prepare), world


class BoundedFeedbackUnitTests(unittest.TestCase):
    """Pure unit tests of route normalization, policy validation, and stop conditions (TK-RUN-011)."""

    def test_normalize_route_collapses_dynamic_ids_and_keeps_static_segments(self):
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/12345'), '/rest/v1/documents/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/550e8400-e29b-41d4-a716-446655440000'),
                         '/rest/v1/documents/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/deadbeef01234567/versions/99'),
                         '/rest/v1/documents/<id>/versions/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/export'), '/rest/v1/documents/export')

    def test_unconfigured_policy_disables_feedback_and_proposes_nothing(self):
        obs = [{'id': 'obs-1', 'kind': 'route', 'subject': '/rest/v1/documents/export', 'scope': 'in_scope'}]
        rec, groups = feedback.evaluate(
            obs, None, commit='abc', target_digest='sha256:' + 'a' * 64,
            scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']},
            env_failed=False, run_cost_usd=0.0, run_duration_seconds=1.0,
        )
        self.assertFalse(rec['enabled'])
        self.assertTrue(rec['stopped'])
        self.assertEqual(rec['stop_reason'], 'feedback_limits_not_set')
        self.assertEqual(groups, [])

    def test_malformed_policy_blocks_preflight(self):
        for bad in (
            'unlimited',
            {'max_rounds': 2},  # missing other 3 fields
            {**POLICY, 'max_rounds': 0},
            {**POLICY, 'max_new_declarations': -1},
            {**POLICY, 'max_total_cost_usd': -0.5},
            {**POLICY, 'max_total_duration_seconds': 0},
            {**POLICY, 'extra': 1},
        ):
            with self.subTest(bad=bad):
                m = one_case('READ-other-tenant')
                m['limits']['feedback'] = bad
                prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, None)))
                rep = scan.run(m, prepare=prepare).report
                self.assertEqual(rep['status'], 'blocked')
                self.assertIn('limits.feedback', rep['status_reason'])


class BoundedFeedbackAcceptanceScenarios(unittest.TestCase):
    """#196 acceptance scenarios: repeated routes, infinite new IDs, malicious redirects, cumulative limits."""

    def test_in_scope_observation_proposes_candidate_declarations_without_running_them(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20})
        self.assertEqual(report.validate(res.report), [])
        self.assertEqual(len(res.report['execution_records']), 1)  # TK-RUN-010: no execution added in this run
        fb = res.report['feedback']
        self.assertTrue(fb['enabled'])
        self.assertEqual((fb['round'], fb['in_scope_new'], fb['duplicates_skipped']), (1, 1, 0))
        self.assertGreater(fb['proposed_declarations'], 0)
        self.assertIsNotNone(res.candidate_declarations)
        md = report.render_markdown(res.report)
        self.assertIn('### 有界回饋（TK-RUN-011）', md)

    def test_repeated_route_stops_with_no_new_information(self):
        res1, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20})
        prior = res1.report['feedback']['state']
        res2, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20}, prior=prior)
        self.assertEqual(report.validate(res2.report), [])
        fb2 = res2.report['feedback']
        self.assertTrue(fb2['stopped'])
        self.assertEqual(fb2['stop_reason'], 'no_new_information')
        self.assertEqual((fb2['in_scope_new'], fb2['duplicates_skipped'], fb2['proposed_declarations']), (0, 1, 0))
        self.assertIsNone(res2.candidate_declarations)

    def test_infinite_new_ids_collapse_and_stop(self):
        res1, _ = run_with_feedback('/rest/v1/documents/1001', fb_policy={**POLICY, 'max_new_declarations': 20})
        prior = res1.report['feedback']['state']
        for next_loc in ('/rest/v1/documents/2002', '/rest/v1/documents/550e8400-e29b-41d4-a716-446655440000',
                         '/rest/v1/documents/abcdef0123456789'):
            with self.subTest(location=next_loc):
                res_n, _ = run_with_feedback(next_loc, fb_policy={**POLICY, 'max_new_declarations': 20}, prior=prior)
                self.assertEqual(report.validate(res_n.report), [])
                fb = res_n.report['feedback']
                self.assertTrue(fb['stopped'])
                self.assertEqual(fb['stop_reason'], 'no_new_information')
                self.assertEqual((fb['in_scope_new'], fb['duplicates_skipped'], fb['proposed_declarations']), (0, 1, 0))

    def test_malicious_or_out_of_scope_redirect_stays_held_and_stops(self):
        for loc in ('https://evil.example/steal', '/admin/secret'):
            with self.subTest(location=loc):
                res, _ = run_with_feedback(loc)
                self.assertEqual(report.validate(res.report), [])
                fb = res.report['feedback']
                self.assertTrue(fb['stopped'])
                self.assertEqual(fb['stop_reason'], 'no_new_information')
                self.assertEqual((fb['out_of_scope_held'], fb['proposed_declarations']), (1, 0))
                self.assertIsNone(res.candidate_declarations)

    def test_per_round_declaration_cap_truncates_and_records_stop_reason(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 1})
        self.assertEqual(report.validate(res.report), [])
        fb = res.report['feedback']
        self.assertTrue(fb['stopped'])
        self.assertEqual(fb['stop_reason'], 'max_new_declarations_reached')
        self.assertEqual(fb['proposed_declarations'], 1)
        self.assertGreater(fb['truncated'], 0)

    def test_multi_round_limits_scope_change_and_env_failure_stop(self):
        res1, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20})
        base_prior = res1.report['feedback']['state']

        # Max rounds exceeded
        res_rounds, _ = run_with_feedback('/rest/v1/documents/archive', fb_policy={**POLICY, 'max_rounds': 1}, prior=base_prior)
        self.assertEqual(res_rounds.report['feedback']['stop_reason'], 'max_rounds_exceeded')
        self.assertEqual(res_rounds.report['feedback']['proposed_declarations'], 0)

        # Cumulative cost exceeded across rounds
        costly_prior = {**base_prior, 'total_cost_usd': 1.5}
        res_cost, _ = run_with_feedback('/rest/v1/documents/archive', fb_policy={**POLICY, 'max_total_cost_usd': 1.0}, prior=costly_prior)
        self.assertEqual(res_cost.report['feedback']['stop_reason'], 'max_total_cost_exceeded')
        self.assertEqual(res_cost.report['feedback']['proposed_declarations'], 0)

        # Cumulative duration exceeded across rounds
        slow_prior = {**base_prior, 'total_duration_seconds': 650.0}
        res_dur, _ = run_with_feedback('/rest/v1/documents/archive', fb_policy={**POLICY, 'max_total_duration_seconds': 600}, prior=slow_prior)
        self.assertEqual(res_dur.report['feedback']['stop_reason'], 'max_total_duration_exceeded')
        self.assertEqual(res_dur.report['feedback']['proposed_declarations'], 0)

        # Commit / scope changed
        changed_prior = {**base_prior, 'commit': 'different-commit'}
        res_scope, _ = run_with_feedback('/rest/v1/documents/archive', prior=changed_prior)
        self.assertEqual(res_scope.report['feedback']['stop_reason'], 'scope_changed')
        self.assertEqual(res_scope.report['feedback']['proposed_declarations'], 0)

        # Environment failure stops feedback
        obs = [{'id': 'obs-1', 'kind': 'route', 'subject': '/rest/v1/documents/export', 'scope': 'in_scope'}]
        rec_env, groups = feedback.evaluate(
            obs, POLICY, commit='abc', target_digest='sha256:' + 'a' * 64,
            scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']},
            env_failed=True, run_cost_usd=0.0, run_duration_seconds=1.0,
        )
        self.assertTrue(rec_env['stopped'])
        self.assertEqual(rec_env['stop_reason'], 'environment_failed')
        self.assertEqual(groups, [])

    def test_report_validation_catches_inconsistent_feedback_record(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 1})
        bad = copy.deepcopy(res.report)
        bad['feedback']['stop_reason'] = None
        self.assertTrue(any('stop_reason is null' in p for p in report.validate(bad)))
        bad2 = copy.deepcopy(res.report)
        bad2['feedback'].update(stopped=True, stop_reason='max_total_cost_exceeded', proposed_declarations=1)
        self.assertTrue(any('must propose 0 declarations' in p for p in report.validate(bad2)))


if __name__ == '__main__':
    unittest.main()
