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
            obs, None, target=feedback.Target(commit='abc', target_digest='sha256:' + 'a' * 64,
                                  scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']}),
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
                self.assertNotIn('feedback', rep)  # no round to evaluate

    def test_malformed_feedback_state_blocks_preflight(self):
        good = {'round': 1, 'commit': 'abc', 'target_digest': None, 'scope_digest': 'sha256:' + 'a' * 64,
                'total_cost_usd': 0.0, 'total_duration_seconds': 1.0, 'seen_digests': []}
        for name, bad in (('not an object', 'round 1'), ('missing field', {k: v for k, v in good.items() if k != 'round'}),
                          ('extra field', {**good, 'extra': 1}), ('negative round', {**good, 'round': -1}),
                          ('negative cost', {**good, 'total_cost_usd': -1}),
                          ('digest not sha256', {**good, 'seen_digests': ['abc']})):
            with self.subTest(name):
                m = one_case('READ-other-tenant')
                m['limits']['feedback'] = dict(POLICY)
                m['feedback_state'] = bad
                prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, None)))
                rep = scan.run(m, prepare=prepare).report
                self.assertEqual(rep['status'], 'blocked')
                self.assertIn('feedback_state', rep['status_reason'])
                self.assertNotIn('feedback', rep)

    def test_an_observation_with_no_confirmation_item_is_an_unsupported_group_and_is_seen(self):
        obs = [{'id': 'obs-1', 'kind': 'route', 'subject': '/rest/v1/documents/export', 'scope': 'in_scope'}]
        rec, groups = feedback.evaluate(
            obs, POLICY, target=feedback.Target(commit='abc', target_digest='sha256:' + 'a' * 64,
                                  scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']}),
            env_failed=False, run_cost_usd=0.0, run_duration_seconds=1.0, items={})
        self.assertEqual([(g['result'], g['declarations']) for g in groups], [('unsupported', [])])
        self.assertEqual((rec['stopped'], rec['proposed_declarations'], len(rec['state']['seen_digests'])), (False, 0, 1))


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

    def test_using_the_cap_up_exactly_does_not_stop(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 15})
        self.assertEqual(report.validate(res.report), [])
        fb = res.report['feedback']
        self.assertEqual((fb['proposed_declarations'], fb['truncated'], fb['stopped'], fb['stop_reason']), (15, 0, False, None))
        self.assertEqual(len(fb['state']['seen_digests']), 1)

    def test_groups_after_the_cap_is_used_up_are_not_listed(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 8})
        self.assertEqual(report.validate(res.report), [])
        groups = res.candidate_declarations['groups']
        self.assertEqual([(g['result'], len(g['declarations'])) for g in groups], [('listed', 8), ('not_listed', 0), ('not_listed', 0)])
        self.assertTrue(all('cap reached' in g['reason'] for g in groups[1:]))
        self.assertEqual(res.report['feedback']['stop_reason'], 'max_new_declarations_reached')

    def test_an_observation_cut_off_by_the_cap_is_not_seen_and_comes_back_in_the_next_round(self):
        # the per-round cap throttles; it does not drop what it cut off (TK-RUN-011)
        res1, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 1})
        prior = res1.report['feedback']['state']
        self.assertEqual(prior['seen_digests'], [])
        res2, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20},
                                    prior=prior)
        self.assertEqual(report.validate(res2.report), [])
        fb2 = res2.report['feedback']
        self.assertEqual((fb2['in_scope_new'], fb2['duplicates_skipped'], fb2['stopped']), (1, 0, False))
        self.assertGreater(fb2['proposed_declarations'], 1)
        self.assertEqual(len(fb2['state']['seen_digests']), 1)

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
            obs, POLICY, target=feedback.Target(commit='abc', target_digest='sha256:' + 'a' * 64,
                                  scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']}),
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


class AnAcceptedObservationDeclarationInTheNextRun(unittest.TestCase):
    """〈定義：有界回饋流程〉, 〈定義：威脅清單與受控轉換〉 候選來源的宣告: a declaration listed for an observation and
    accepted by a person runs in the next run, and the threat it belongs to says it came from an observation,
    not from a model."""

    def test_the_carried_threat_is_from_an_observation(self):
        import io
        import json
        import tempfile
        from pathlib import Path
        from toolkit import control, declaration_decisions as decisions, scan_cli, threats
        from toolkit.tests.test_declaration_decisions import NOW, PROJECT
        work = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, work)
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = {**POLICY, 'max_new_declarations': 20}
        (work / 'manifest.json').write_text(json.dumps(m), encoding='utf-8')
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        err = io.StringIO()
        self.assertEqual(scan_cli.main(['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report')],
                                       io.StringIO(), err, prepare=prepare, clear=lambda project: 'absent'), 0, err.getvalue())
        proposals = work / 'report' / 'candidate-declarations.json'
        group = next(g for g in json.loads(proposals.read_text(encoding='utf-8'))['groups']
                     if g['rule'] == feedback.RULE and g['declarations'])
        record = work / 'control' / 'declaration-decisions.json'
        chosen = group['declarations'][0]['declaration']['test_id']
        common = ['--proposals', str(proposals), '--record', str(record), '--project', str(PROJECT)]
        out = io.StringIO()
        self.assertEqual(decisions.main(['accept', *common, '--confirmer', 'alice', '--reason', 'worth a test',
                                         '--declaration', chosen, '--new'], out, now=NOW), 0, out.getvalue())
        out = io.StringIO()
        self.assertEqual(decisions.main(['export', *common], out), 0, out.getvalue())
        given = json.loads(out.getvalue())
        m2 = one_case('READ-other-tenant')
        m2['tests'] += given['tests']
        m2.update({k: given[k] for k in ('candidate_declarations', 'declaration_decisions')})
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])), declaration_map=sample_map())
        rep = scan.run(m2, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        found = [t for t in rep['threats'] if t.get('group_id') == group['group_id']]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]['source'], found[0]['state'], found[0]['declarations']),
                         (threats.OBSERVATION, 'scheduled', [chosen]))
        self.assertEqual(found[0]['carried_from']['digest'], control.file_digest(proposals))
        self.assertFalse([t for t in rep['threats'] if t['source'] == 'model'])


if __name__ == '__main__':
    unittest.main()
