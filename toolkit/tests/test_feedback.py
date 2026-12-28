"""Bounded feedback limits and stop conditions (〈定義：有界回饋流程〉, 〈定義：觀測紀錄〉; TK-RUN-010, TK-RUN-011, #196).

Verifies:
- Unconfigured limits.feedback produces no observation-derived candidate declarations.
- Malformed limits.feedback, or a ScanManifest that carries a feedback_state, blocks the run at preflight.
- The state across rounds is the control zone's feedback state record: read before a round, written after it;
  without a usable record the round proposes nothing.
- Repeated routes, infinite new IDs (UUID/int/hex), malicious out-of-scope redirects, multi-round cost/duration/round
  limits, per-round declaration caps, scope/commit changes, and environment failures all stop and record reasons.
- In-scope observations only propose candidate declarations for human confirmation; no test is added to the current run.
"""
import atexit
import copy
import json
import tempfile
import unittest
from pathlib import Path

from toolkit import feedback, feedback_state, report, scan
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


# The records of the whole test process. Not addModuleCleanup: called at import, while discovery imports every
# module, it is run when the first test module finishes, not this one.
_RECORDS = tempfile.TemporaryDirectory()
atexit.register(_RECORDS.cleanup)


def state_record(prior=None):
    """A path for a feedback state record in the control zone (outside the sample), holding prior when given."""
    path = Path(tempfile.mkdtemp(dir=_RECORDS.name)) / 'feedback-state.json'
    if prior is not None:
        path.write_text(json.dumps({'schema': feedback_state.STATE_SCHEMA, 'state': prior}), encoding='utf-8')
    return path


def valid_feedback_report():
    """The example report of tests/fixtures, which holds a feedback record written by hand."""
    return json.loads((Path(__file__).with_name('fixtures') / 'report-valid.json').read_text(encoding='utf-8'))


def run_with_feedback(location, fb_policy=POLICY, prior=None, status=302, record=None):
    """A run whose actor request is redirected to location. Its feedback state record is `record`, or a new one
    holding `prior` (the state an earlier round left; none for a first round)."""
    m = one_case('READ-other-tenant')
    if fb_policy is not None:
        m['limits']['feedback'] = copy.deepcopy(fb_policy)
    world = scripted.World(attempt=(status, None), location=location)
    prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
    return scan.run(m, prepare=prepare, feedback_state=record or state_record(prior)), world


class BoundedFeedbackUnitTests(unittest.TestCase):
    """Pure unit tests of route normalization, policy validation, and stop conditions (TK-RUN-011)."""

    def test_normalize_route_collapses_dynamic_ids_and_keeps_static_segments(self):
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/12345'), '/rest/v1/documents/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/550e8400-e29b-41d4-a716-446655440000'),
                         '/rest/v1/documents/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/deadbeef01234567/versions/99'),
                         '/rest/v1/documents/<id>/versions/<id>')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/export'), '/rest/v1/documents/export')
        self.assertEqual(feedback.normalize_route('/rest/v1/documents/a1b2c3d4'), '/rest/v1/documents/<id>')

    def test_any_change_of_the_scope_is_a_change_of_scope(self):
        # the whole approved scope, not a chosen few of its fields (TK-RUN-011): exclusions too
        scope = {'endpoints': ['/rest/v1/documents'], 'resources': ['documents'], 'allowed_operations': ['GET'],
                 'data_scope': 'synthetic', 'exclusions': []}
        before = feedback.scope_digest(scope)
        for name, changed in (('exclusions', {**scope, 'exclusions': [{'scope': 'rls-views', 'reason': 'x'}]}),
                              ('a field added later', {**scope, 'environments': ['E1']}),
                              ('endpoints', {**scope, 'endpoints': ['/rest/v1/other']})):
            with self.subTest(name):
                self.assertNotEqual(feedback.scope_digest(changed), before)
        self.assertEqual(feedback.scope_digest(dict(reversed(list(scope.items())))), before)  # not the key order

    def test_the_reason_of_an_in_scope_observation_says_what_feedback_does_with_it(self):
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20})
        (obs,) = [o for o in res.report['observations'] if o['scope'] == 'in_scope']
        self.assertIn('bounded feedback may list candidate declarations', obs['reason'])
        self.assertNotIn('no step that plans a test', obs['reason'])
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy=None)
        (obs,) = [o for o in res.report['observations'] if o['scope'] == 'in_scope']
        self.assertIn('limits.feedback is not set', obs['reason'])

    def test_a_word_that_happens_to_be_hex_letters_is_kept(self):
        # a segment of hex letters only is a word, not an identifier: an id has a digit in it
        for word in ('cafebabe', 'deadbeef', 'facade', 'feedbacked'):
            with self.subTest(word=word):
                self.assertEqual(feedback.normalize_route(f'/rest/v1/{word}'), f'/rest/v1/{word}')

    def test_without_limits_there_is_no_round_and_no_feedback_record(self):
        record = state_record()
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy=None, record=record)
        self.assertEqual(report.validate(res.report), [])
        self.assertNotIn('feedback', res.report)
        self.assertIsNone(res.candidate_declarations)
        self.assertFalse(record.exists())  # the record is not touched
        with self.assertRaises(ValueError):
            feedback.evaluate([], None, target=feedback.Target(commit='abc', target_digest=None, scope={}),
                              outcome=feedback.RunOutcome(env_failed=False, cost_usd=0.0, duration_seconds=1.0))
        doc = copy.deepcopy(valid_feedback_report())
        doc['feedback']['stop_reason'] = 'feedback_limits_not_set'  # a reason no report can have
        self.assertNotEqual(report.validate(doc), [])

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

    def test_a_scan_manifest_that_carries_a_feedback_state_is_blocked(self):
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        m['feedback_state'] = {'round': 0}
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, None)))
        rep = scan.run(m, prepare=prepare).report
        self.assertEqual(rep['status'], 'blocked')
        self.assertIn('--feedback-state', rep['status_reason'])
        self.assertNotIn('feedback', rep)

    def test_a_record_that_cannot_be_read_proposes_nothing_and_is_not_written_over(self):
        good = {'round': 1, 'commit': 'abc', 'target_digest': None, 'scope_digest': 'sha256:' + 'a' * 64,
                'total_cost_usd': 0.0, 'total_duration_seconds': 1.0, 'seen_digests': []}
        for name, text in (('not JSON', 'round 1'), ('not the record', json.dumps({'round': 1})),
                           ('missing field', json.dumps({'schema': feedback_state.STATE_SCHEMA,
                                                         'state': {k: v for k, v in good.items() if k != 'round'}})),
                           ('extra field', json.dumps({'schema': feedback_state.STATE_SCHEMA, 'state': {**good, 'extra': 1}})),
                           ('negative cost', json.dumps({'schema': feedback_state.STATE_SCHEMA, 'state': {**good, 'total_cost_usd': -1}})),
                           ('digest not sha256', json.dumps({'schema': feedback_state.STATE_SCHEMA, 'state': {**good, 'seen_digests': ['abc']}})),
                           # deeper than any Python reads the same: unreadable on every stack (transport.loads_bounded)
                           ('nested too deeply', '[' * 100000 + ']' * 100000)):
            with self.subTest(name):
                record = state_record()
                record.write_text(text, encoding='utf-8')
                res, _ = run_with_feedback('/rest/v1/documents/export', record=record)
                self.assertEqual(report.validate(res.report), [])
                fb = res.report['feedback']
                # limits.feedback is set, so feedback is enabled; the round is not counted (0)
                self.assertEqual((fb['stop_reason'], fb['proposed_declarations'], fb['enabled'], fb['round']),
                                 ('feedback_state_unavailable', 0, True, 0))
                self.assertEqual(fb['state_record'], {'read': 'unreadable', 'written': False,
                                                      'reason': 'it could not be read, and is not written over'})
                self.assertIsNone(res.candidate_declarations)
                self.assertEqual(record.read_text(encoding='utf-8'), text)

    def test_a_record_that_is_there_but_cannot_be_reached_is_unreadable_not_a_first_round(self):
        # 〈定義：JSON 檔的巢狀上限〉: there but cannot be opened is unreadable; only a file that does not exist is
        # no earlier round. Path.exists() said False for a record whose directory cannot be searched.
        import os
        if os.geteuid() == 0:
            self.skipTest('root searches a directory without permission, so the failure cannot be produced')
        record = state_record({'round': 1, 'commit': 'abc', 'target_digest': None, 'scope_digest': 'sha256:' + 'a' * 64,
                               'total_cost_usd': 0.0, 'total_duration_seconds': 1.0, 'seen_digests': []})
        os.chmod(record.parent, 0o600)  # readable, not searchable
        try:
            earlier = feedback_state.StateRecord(record, Path(tempfile.mkdtemp())).read()
        finally:
            os.chmod(record.parent, 0o700)
        self.assertEqual(earlier.read, feedback_state.UNREADABLE)
        self.assertIn(str(record), earlier.why)

    def test_a_record_without_read_permission_names_its_path_once(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('root reads a file without read permission, so the failure cannot be produced')
        record = state_record({'round': 1, 'commit': 'abc', 'target_digest': None, 'scope_digest': 'sha256:' + 'a' * 64,
                               'total_cost_usd': 0.0, 'total_duration_seconds': 1.0, 'seen_digests': []})
        os.chmod(record, 0)
        self.addCleanup(os.chmod, record, 0o644)
        earlier = feedback_state.StateRecord(record, Path(tempfile.mkdtemp())).read()
        self.assertEqual(earlier.read, feedback_state.UNREADABLE)
        self.assertIn('Permission denied', earlier.why)
        self.assertEqual(earlier.why.count(str(record)), 1, earlier.why)

    def test_without_a_record_the_round_proposes_nothing(self):
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        res = scan.run(m, prepare=prepare)
        self.assertEqual(report.validate(res.report), [])
        fb = res.report['feedback']
        self.assertEqual((fb['stop_reason'], fb['proposed_declarations']), ('feedback_state_unavailable', 0))
        self.assertEqual(fb['state_record']['read'], 'not_given')
        self.assertIsNone(res.candidate_declarations)

    def test_the_rounds_add_up_in_the_record_without_anybody_carrying_them(self):
        record = state_record()
        res1, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20},
                                    record=record)
        self.assertEqual(res1.report['feedback']['state_record'], {'read': 'absent', 'written': True, 'reason': None})
        written = json.loads(record.read_text(encoding='utf-8'))
        self.assertEqual(written, {'schema': feedback_state.STATE_SCHEMA, 'state': res1.report['feedback']['state']})
        res2, _ = run_with_feedback('/rest/v1/documents/archive', fb_policy={**POLICY, 'max_new_declarations': 20},
                                    record=record)
        fb2 = res2.report['feedback']
        self.assertEqual((fb2['round'], fb2['state_record']['read'], fb2['in_scope_new']), (2, 'read', 1))
        self.assertEqual(len(fb2['state']['seen_digests']), 2)
        res3, _ = run_with_feedback('/rest/v1/documents/other', fb_policy={**POLICY, 'max_rounds': 2}, record=record)
        self.assertEqual(res3.report['feedback']['stop_reason'], 'max_rounds_exceeded')

    def test_after_a_change_of_scope_the_rounds_go_on_from_the_new_scope_and_are_not_reset(self):
        record = state_record({'round': 2, 'commit': 'an-earlier-commit', 'target_digest': None,
                               'scope_digest': 'sha256:' + 'a' * 64, 'total_cost_usd': 0.25,
                               'total_duration_seconds': 30.0, 'seen_digests': []})
        res1, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_rounds': 5}, record=record)
        fb1 = res1.report['feedback']
        self.assertEqual((fb1['stop_reason'], fb1['round'], fb1['proposed_declarations']), ('scope_changed', 3, 0))
        self.assertEqual(fb1['cumulative_cost_usd'], 0.25)
        res2, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_rounds': 5,
                                                                            'max_new_declarations': 20}, record=record)
        fb2 = res2.report['feedback']
        self.assertEqual((fb2['round'], fb2['stopped']), (4, False))  # the new scope, the rounds counted on
        self.assertGreater(fb2['proposed_declarations'], 0)
        self.assertEqual(fb2['cumulative_cost_usd'], 0.25)  # carried on, not reset
        self.assertGreaterEqual(fb2['cumulative_duration_seconds'], 30.0)

    def test_a_record_whose_identity_fields_are_not_of_their_type_cannot_be_read(self):
        good = {'round': 1, 'commit': 'abc', 'target_digest': None, 'scope_digest': 'sha256:' + 'a' * 64,
                'total_cost_usd': 0.0, 'total_duration_seconds': 1.0, 'seen_digests': []}
        self.assertEqual(feedback_state.state_problems(good), [])
        for field, value in (('scope_digest', 42), ('scope_digest', 'not-a-digest'), ('commit', 7),
                             ('target_digest', ['x'])):
            with self.subTest(field=field, value=value):
                record = state_record({**good, field: value})
                before = record.read_text(encoding='utf-8')
                res, _ = run_with_feedback('/rest/v1/documents/export', record=record)
                fb = res.report['feedback']
                self.assertEqual((fb['stop_reason'], fb['state_record']['read']), ('feedback_state_unavailable', 'unreadable'))
                self.assertEqual(record.read_text(encoding='utf-8'), before)

    def test_the_record_is_read_before_the_round_and_a_change_meanwhile_is_not_read(self):
        record = state_record({'round': 4, 'commit': 'test-commit-0001', 'target_digest': None,
                               'scope_digest': 'sha256:' + 'a' * 64, 'total_cost_usd': 0.0,
                               'total_duration_seconds': 0.0, 'seen_digests': []})
        changed = {'round': 40, 'commit': 'x', 'target_digest': None, 'scope_digest': 'sha256:' + 'b' * 64,
                   'total_cost_usd': 0.0, 'total_duration_seconds': 0.0, 'seen_digests': []}

        def prepare_and_change(*args, **kwargs):  # the environment is prepared after preflight, before the cases
            record.write_text(json.dumps({'schema': feedback_state.STATE_SCHEMA, 'state': changed}), encoding='utf-8')
            return inner(*args, **kwargs)
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        inner, _ = scripted.prepare_with(scripted.World(attempt=(302, None), location='/rest/v1/documents/export'),
                                         declaration_map=sample_map())
        rep = scan.run(m, prepare=prepare_and_change, feedback_state=record).report
        self.assertEqual(rep['feedback']['round'], 5)  # from the record as the round began, not as changed

    def test_a_run_with_no_record_named_says_so_even_when_it_is_blocked(self):
        # not 'not_read': nothing was named to read, whether the run was blocked at preflight or after it
        from toolkit import e1
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        for name, prepare, manifest in (
                ('blocked after preflight', lambda project: e1.Blocked('start', 'the stack did not start'), m),
                ('blocked at preflight', scripted.prepare_with(scripted.World(attempt=(403, None)))[0],
                 {**m, 'target': {**m['target'], 'source_digest': 'sha256:' + '0' * 64}})):
            with self.subTest(name):
                rep = scan.run(manifest, prepare=prepare).report
                self.assertEqual(rep['status'], 'blocked')
                self.assertEqual(report.validate(rep), [])
                fb = rep['feedback']
                self.assertEqual((fb['state_record']['read'], fb['stop_reason']),
                                 ('not_given', 'feedback_state_unavailable'))
                self.assertFalse(fb['state_record']['written'])

    def test_a_record_named_and_blocked_after_preflight_says_what_it_read_and_writes_nothing(self):
        from toolkit import e1
        record = state_record()
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        rep = scan.run(m, prepare=lambda project: e1.Blocked('start', 'the stack did not start'),
                       feedback_state=record).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['feedback']['state_record'], {'read': 'absent', 'written': False,
                                                           'reason': 'the run was blocked: it ran no round'})
        self.assertEqual(rep['feedback']['stop_reason'], 'environment_failed')
        self.assertFalse(record.exists())

    def test_a_blocked_run_neither_reads_nor_writes_the_record(self):
        record = state_record({'round': 1, 'commit': 'abc', 'target_digest': None,
                               'scope_digest': 'sha256:' + 'a' * 64, 'total_cost_usd': 0.0,
                               'total_duration_seconds': 1.0, 'seen_digests': []})
        before = record.read_text(encoding='utf-8')
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        m['target']['source_digest'] = 'sha256:' + '0' * 64  # does not match the source: blocked at preflight
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, None)))
        rep = scan.run(m, prepare=prepare, feedback_state=record).report
        self.assertEqual(rep['status'], 'blocked')
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['feedback']['state_record'], {'read': 'not_read', 'written': False,
                                                           'reason': 'the run was blocked: it ran no round'})
        self.assertEqual(rep['feedback']['stop_reason'], 'environment_failed')
        self.assertEqual(record.read_text(encoding='utf-8'), before)

    def evaluate_with(self, made_per_group, cap, room=None):
        """evaluate() for one observation and one confirmation item whose group the rule makes made_per_group
        declarations for."""
        from unittest import mock
        from toolkit import candidate_declarations
        obs = [{'id': 'obs-1', 'kind': 'route', 'subject': '/rest/v1/documents/export', 'scope': 'in_scope'}]
        items = {'S2-OWNER-ONLY@documents': {'item_id': 'S2-OWNER-ONLY@documents', 'status': 'accepted',
                                             'clause_id': 'S2-OWNER-ONLY', 'resource': 'documents'}}
        made = [{'test_id': f'T{i}'} for i in range(made_per_group)]
        with mock.patch.object(candidate_declarations, 'declarations_for', return_value=('listed', None, made)):
            return feedback.evaluate(
                obs, {**POLICY, 'max_new_declarations': cap},
                target=feedback.Target(commit='abc', target_digest='sha256:' + 'a' * 64,
                                       scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']}),
                outcome=feedback.RunOutcome(env_failed=False, cost_usd=0.0, duration_seconds=1.0),
                listing=feedback.Listing(items=items, **({} if room is None else {'room': room})))

    def test_the_per_group_limit_is_not_the_round_cap_and_does_not_hold_the_observation_back(self):
        # 10 made, the group lists 8 (TK-RUN-008) as a group from the model does; the round's cap of 20 is not hit
        rec, groups = self.evaluate_with(10, cap=20)
        self.assertEqual([(len(g['declarations']), g['truncated']) for g in groups], [(8, 2)])
        self.assertEqual((rec['stopped'], rec['stop_reason'], rec['truncated']), (False, None, 0))
        self.assertEqual(len(rec['state']['seen_digests']), 1)  # not proposed again next round

    def test_the_round_cap_cuts_and_holds_the_observation_back(self):
        rec, groups = self.evaluate_with(10, cap=5)
        self.assertEqual([(len(g['declarations']), g['truncated']) for g in groups], [(5, 5)])
        self.assertEqual((rec['stop_reason'], rec['truncated']), ('max_new_declarations_reached', 3))
        self.assertEqual(rec['state']['seen_digests'], [])

    def test_the_room_left_in_the_file_bounds_the_round_too(self):
        # the file holds at most PER_RUN declarations in all (TK-RUN-008): what the model's groups left
        rec, groups = self.evaluate_with(8, cap=20, room=3)
        self.assertEqual([len(g['declarations']) for g in groups], [3])
        self.assertEqual((rec['stop_reason'], rec['truncated']), ('max_new_declarations_reached', 5))
        # the detail says which limit held the round: here the room left in the file, not max_new_declarations
        self.assertIn('at most 3 declarations (max_new_declarations 20, room left in the candidate declarations '
                      'file 3)', rec['stop_detail'])
        rec, groups = self.evaluate_with(8, cap=20, room=0)
        self.assertEqual([(g['result'], len(g['declarations'])) for g in groups], [('not_listed', 0)])

    def test_an_observation_with_no_confirmation_item_is_an_unsupported_group_and_is_seen(self):
        obs = [{'id': 'obs-1', 'kind': 'route', 'subject': '/rest/v1/documents/export', 'scope': 'in_scope'}]
        rec, groups = feedback.evaluate(
            obs, POLICY, target=feedback.Target(commit='abc', target_digest='sha256:' + 'a' * 64,
                                  scope={'endpoints': ['/rest/v1/documents'], 'resources': ['documents']}),
            outcome=feedback.RunOutcome(env_failed=False, cost_usd=0.0, duration_seconds=1.0),
            listing=feedback.Listing(items={}))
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
        self.assertEqual(res.report['feedback']['not_listed_groups'], 2)
        # the Markdown says which limit kept them out: the round's, not the whole run's
        self.assertIn('因單輪上限未列出 2 組', res.markdown)
        self.assertNotIn('因整次執行上限未列出', res.markdown)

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
            outcome=feedback.RunOutcome(env_failed=True, cost_usd=0.0, duration_seconds=1.0),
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

    def two_runs(self, groups_accepted):
        """The first run lists declarations for an observation; a person accepts the first declaration of each of
        the first groups_accepted groups that have one; the second run uses them. (report, groups, chosen)."""
        import io
        from toolkit import declaration_decisions as decisions, scan_cli
        from toolkit.tests.test_declaration_decisions import NOW, PROJECT
        work = Path(tempfile.mkdtemp(dir=_RECORDS.name))
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = {**POLICY, 'max_new_declarations': 20}
        (work / 'manifest.json').write_text(json.dumps(m), encoding='utf-8')
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        err = io.StringIO()
        self.assertEqual(scan_cli.main(['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report'),
                                        '--feedback-state', str(work / 'control' / 'feedback-state.json')],
                                       io.StringIO(), err, prepare=prepare, clear=lambda project: 'absent'), 0, err.getvalue())
        self.assertTrue((work / 'control' / 'feedback-state.json').exists())
        self.proposals = work / 'report' / 'candidate-declarations.json'
        groups = [g for g in json.loads(self.proposals.read_text(encoding='utf-8'))['groups']
                  if g['rule'] == feedback.RULE and g['declarations']][:groups_accepted]
        self.assertEqual(len(groups), groups_accepted)
        chosen = [g['declarations'][0]['declaration']['test_id'] for g in groups]
        common = ['--proposals', str(self.proposals), '--record', str(work / 'control' / 'declaration-decisions.json'),
                  '--project', str(PROJECT), '--manifest', str(work / 'manifest.json')]
        out = io.StringIO()
        self.assertEqual(decisions.main(['accept', *common, '--confirmer', 'alice', '--reason', 'worth a test',
                                         *[x for t in chosen for x in ('--declaration', t)], '--new'], out, now=NOW),
                         0, out.getvalue())
        out = io.StringIO()
        self.assertEqual(decisions.main(['export', *common], out), 0, out.getvalue())
        given = json.loads(out.getvalue())
        m2 = one_case('READ-other-tenant')
        m2['tests'] += given['tests']
        m2.update({k: given[k] for k in ('candidate_declarations', 'declaration_decisions')})
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])), declaration_map=sample_map())
        rep = scan.run(m2, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        return rep, groups, chosen

    def test_the_carried_threat_is_from_an_observation(self):
        from toolkit import control, threats
        rep, (group,), (chosen,) = self.two_runs(1)
        found = [t for t in rep['threats'] if t.get('group_id') == group['group_id']]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]['source'], found[0]['state'], found[0]['declarations']),
                         (threats.OBSERVATION, 'scheduled', [chosen]))
        self.assertEqual(found[0]['carried_from']['digest'], control.file_digest(self.proposals))
        self.assertFalse([t for t in rep['threats'] if t['source'] == 'model'])
        # an observation proposal, not a model's candidate (GLOSSARY: 觀測提案, 候選), in the reason and the Markdown
        self.assertIn('raised by bounded feedback for an in-scope observation of run', found[0]['reason'])
        self.assertIn('an observation proposal, not a result', found[0]['reason'])
        self.assertNotIn('candidate', found[0]['reason'])
        row = next(line for line in report.render_markdown(rep).splitlines() if group['threat_id'] in line)
        self.assertIn('的有界回饋的範圍內觀測提出；為這個觀測提案列出並經人確認的宣告已成為測試', row)
        self.assertIn('（觀測提案）', row)
        self.assertNotIn('模型審查', row)

    def test_each_group_of_one_observation_is_a_threat_of_its_own(self):
        # one observation on a table with several S2 items lists a group for each item; each is its own threat
        rep, groups, chosen = self.two_runs(2)
        self.assertEqual(len({g['threat_id'] for g in groups}), 2)
        found = {t['group_id']: t for t in rep['threats'] if t.get('group_id') in {g['group_id'] for g in groups}}
        self.assertEqual(sorted(found), sorted(g['group_id'] for g in groups))
        self.assertEqual([found[g['group_id']]['declarations'] for g in groups], [[c] for c in chosen])
        self.assertEqual([found[g['group_id']]['threat_id'] for g in groups], [g['threat_id'] for g in groups])


class TheStateRecordOnTheCommandLine(unittest.TestCase):
    """〈定義：有界回饋流程〉 跨輪狀態: --feedback-state names the control zone's record; like every record of the
    control zone it is never inside the source under test, where the code under test could write it."""

    def run_cli(self, record, write_new=None):
        """The command line over a first round that lists declarations; write_new stands in for the writing of
        the report's files. (exit status, the output directory)."""
        import io
        from unittest import mock
        from toolkit import scan_cli
        work = Path(tempfile.mkdtemp(dir=_RECORDS.name))
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = {**POLICY, 'max_new_declarations': 20}
        (work / 'manifest.json').write_text(json.dumps(m), encoding='utf-8')
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        args = ['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report'), '--feedback-state', str(record)]
        with mock.patch.object(scan_cli, '_write_new', write_new or scan_cli._write_new):
            code = scan_cli.main(args, io.StringIO(), io.StringIO(), prepare=prepare, clear=lambda project: 'absent')
        return code, work / 'report'

    def test_a_record_path_no_file_can_have_is_unreadable_and_the_run_still_reports(self):
        # 〈定義：觀測紀錄〉 跨輪狀態: only a record inside the source under test is refused before the start; one that
        # cannot be read (a NUL in its path) proposes nothing, and the run goes on (feedback_state_unavailable)
        code, directory = self.run_cli(Path(tempfile.mkdtemp(dir=_RECORDS.name)) / 'state\x00.json')
        self.assertEqual(code, 0)
        fb = json.loads((directory / 'report.json').read_text(encoding='utf-8'))['feedback']
        self.assertEqual((fb['stop_reason'], fb['state_record']['read'], fb['state_record']['written']),
                         ('feedback_state_unavailable', 'unreadable', False))

    def test_the_record_is_as_it_was_when_the_report_could_not_be_written(self):
        # a round whose candidate declarations file was never written must not count it as seen (TK-RUN-011)
        from toolkit import scan_cli
        real = scan_cli._write_new

        def failing(directory, name, text, created):
            if name == scan_cli.PROPOSED:
                created.append(name)
                raise OSError('disk full')
            return real(directory, name, text, created)
        first = state_record()
        self.assertEqual(self.run_cli(first)[0], 0)  # a first round, written: its target is this run's
        earlier = {**json.loads(first.read_text(encoding='utf-8'))['state'], 'seen_digests': []}  # lists again
        for name, record, before in (('no record yet', state_record(), None),
                                     ('an earlier round', state_record(earlier), earlier)):
            with self.subTest(name):
                code, _ = self.run_cli(record, failing)
                self.assertEqual(code, scan_cli.EXIT_TOOL_ERROR)
                if before is None:
                    self.assertFalse(record.exists())
                else:
                    self.assertEqual(json.loads(record.read_text(encoding='utf-8'))['state'], before)

    def test_the_record_is_as_it_was_when_the_run_is_forced_to_stop_while_writing(self):
        from toolkit import scan_cli
        real = scan_cli._write_new

        def interrupted(directory, name, text, created):
            if name == scan_cli.PROPOSED:
                raise KeyboardInterrupt
            return real(directory, name, text, created)
        record = state_record()
        code, _ = self.run_cli(record, interrupted)
        self.assertEqual(code, scan_cli.EXIT_TOOL_ERROR)
        self.assertFalse(record.exists())

    def test_the_record_is_as_it_was_when_the_run_is_forced_to_stop_while_its_markdown_is_made(self):
        from unittest import mock
        from toolkit import report, scan_cli
        record = state_record()
        with mock.patch.object(report, 'render_markdown', side_effect=KeyboardInterrupt):
            code, _ = self.run_cli(record)
        self.assertEqual(code, scan_cli.EXIT_TOOL_ERROR)
        self.assertFalse(record.exists())

    def test_when_the_record_cannot_be_put_back_the_command_line_says_the_round_was_counted(self):
        import io
        from unittest import mock
        from toolkit import scan_cli
        real = scan_cli._write_new

        def failing(directory, name, text, created):
            if name == scan_cli.PROPOSED:
                created.append(name)
                raise OSError('disk full')
            return real(directory, name, text, created)
        record = state_record()
        err = io.StringIO()
        with mock.patch.object(feedback_state.StateRecord, 'restore', return_value=f'{record} cannot be restored: denied'), \
                mock.patch.object(scan_cli, '_write_new', failing):
            work = Path(tempfile.mkdtemp(dir=_RECORDS.name))
            m = one_case('READ-other-tenant')
            m['limits']['feedback'] = {**POLICY, 'max_new_declarations': 20}
            (work / 'manifest.json').write_text(json.dumps(m), encoding='utf-8')
            prepare, _ = scripted.prepare_with(scripted.World(attempt=(302, None), location='/rest/v1/documents/export'),
                                               declaration_map=sample_map())
            code = scan_cli.main(['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report'),
                                  '--feedback-state', str(record)], io.StringIO(), err, prepare=prepare,
                                 clear=lambda project: 'absent')
        self.assertEqual(code, scan_cli.EXIT_TOOL_ERROR)
        said = err.getvalue()
        self.assertIn('cannot be restored', said)
        self.assertIn('counts a round whose report was not written', said)
        self.assertIn(str(record), said)

    def test_a_round_whose_report_was_written_keeps_its_state(self):
        record = state_record()
        code, out = self.run_cli(record)
        self.assertEqual(code, 0)
        written = json.loads(record.read_text(encoding='utf-8'))['state']
        self.assertEqual(written, json.loads((out / 'report.json').read_text(encoding='utf-8'))['feedback']['state'])

    def test_a_record_inside_the_source_under_test_is_refused_before_anything_runs(self):
        import io
        from toolkit import scan_cli
        work = Path(tempfile.mkdtemp(dir=_RECORDS.name))
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = dict(POLICY)
        (work / 'manifest.json').write_text(json.dumps(m), encoding='utf-8')
        inside = Path(m['target']['project']) / 'feedback-state.json'
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        err = io.StringIO()
        code = scan_cli.main(['--manifest', str(work / 'manifest.json'), '--out', str(work / 'report'),
                              '--feedback-state', str(inside)], io.StringIO(), err, prepare=prepare,
                             clear=lambda project: 'absent')
        self.assertEqual(code, scan_cli.EXIT_REFUSED)
        self.assertIn('inside the sample source', err.getvalue())
        self.assertFalse(inside.exists())
        self.assertFalse((work / 'report').exists())
        self.assertEqual(world.http_calls, [])


class TheCandidateDeclarationsFileOfARound(unittest.TestCase):
    """〈定義：候選測試宣告〉 檔案, 〈定義：有界回饋流程〉: the groups a round lists for observations are in the
    candidate declarations file, and the report names that file whether or not the run had a model review."""

    def test_with_a_model_review_the_file_holds_both_and_the_report_counts_both(self):
        from toolkit import adapters, control
        from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded
        m = one_case('READ-other-tenant')
        m['limits']['feedback'] = {**POLICY, 'max_new_declarations': 20}
        adapter = adapters.Replay(recorded(documents=blocks(output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'}))))
        world = scripted.World(attempt=(302, None), location='/rest/v1/documents/export')
        prepare, _ = scripted.prepare_with(world, declaration_map=sample_map())
        res = scan.run(m, prepare=prepare, model=adapter, feedback_state=state_record())
        self.assertEqual(report.validate(res.report), [])
        rules = sorted({g['rule'] for g in res.candidate_declarations['groups']})
        self.assertEqual(len(rules), 2)  # a review bundle's and bounded feedback's
        self.assertIn(feedback.RULE, rules)
        said = res.report['model_review']['candidate_declarations']
        self.assertEqual(said['digest'], control.json_digest(res.candidate_declarations))
        self.assertEqual(said['counts']['groups'], len(res.candidate_declarations['groups']))
        self.assertNotIn('candidate_declarations', res.report['feedback'])
        md = res.markdown  # the line says where the groups came from: both, here
        self.assertIn(f'沒有相關測試的模型威脅 {said["counts"]["groups"] - res.report["feedback"]["proposed_groups"]} 組'
                      f'、有界回饋的範圍內觀測 {res.report["feedback"]["proposed_groups"]} 組', md)

    def test_without_a_model_review_the_feedback_record_names_the_file(self):
        from toolkit import control
        res, _ = run_with_feedback('/rest/v1/documents/export', fb_policy={**POLICY, 'max_new_declarations': 20})
        self.assertEqual(report.validate(res.report), [])
        self.assertIsNone(res.report['model_review'])
        said = res.report['feedback']['candidate_declarations']
        self.assertEqual((said['file'], said['digest']),
                         ('candidate-declarations.json', control.json_digest(res.candidate_declarations)))
        doc = copy.deepcopy(res.report)
        del doc['feedback']['candidate_declarations']
        self.assertTrue(any('candidate_declarations' in p for p in report.validate(doc)))
        doc = copy.deepcopy(res.report)
        doc['feedback']['candidate_declarations']['counts']['groups'] += 1
        self.assertTrue(any('candidate_declarations' in p for p in report.validate(doc)))


if __name__ == '__main__':
    unittest.main()
