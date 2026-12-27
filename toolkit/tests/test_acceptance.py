"""Acceptance of the toolkit against its control samples (〈定義：v0.1 驗收〉; TK-VAL-003, TK-VAL-004, TK-VAL-013,
TK-SUP-002), through toolkit.acceptance's interface. Fast tests use reports of runs against a scripted stack;
the environment test evaluates real runs of every sample version."""
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from toolkit import acceptance, policy, report, scan
from toolkit.tests import scripted
from toolkit.tests.test_e1 import needs_env
from toolkit.tests.test_scan_cli import resealed
from toolkit.tests.test_scripted_run import cases, run

REPO = Path(__file__).resolve().parents[2]
GROUND_TRUTH = REPO / 'samples' / 'object-authz' / 'ground-truth.json'
DENIED, LEAKED = (403, []), (200, [{'title': 'MARK-A-ALICE-PRIVATE', 'body': 'b'}])
SOURCE = {'method': 'read from the migrations by hand', 'evidence': 'samples/x/migrations/*.sql',
          'labelled_by': 'sample-maintainer', 'labelled_at': '2026-11-29', 'reviewed_by': None, 'reviewed_at': None,
          'model_outputs': []}
PROTECTED = {'case_id': 'PERM-write-adapter-refused', 'group': 'AG-21', 'requirement': 'TK-EVD-011', 'expected': 'holds',
             'basis': 'TK-EVD-011: no write permission by default'}
PINNED = [{'component': 'tool-a', 'kind': 'tool', 'version': '1.0', 'source': 'https://example.test/a', 'digest': 'sha256:' + 'a' * 64}]
CHANGES = [{'date': '2026-11-28', 'components': ['tool-a'], 'pinned': {'tool-a': 'sha256:' + 'a' * 64},
            'test_record': 'CI run 1', 'rollback': 'revert the commit'}]


def truth(**runs):
    """A ground truth: each run is (kind, {test_id: expected})."""
    return {'sample': 'samples/x', 'source': dict(SOURCE), 'protection': [dict(PROTECTED)],
            'runs': [{'run': name, 'sample_version': name, 'kind': kind,
                      'cases': [{'test_id': t, 'expected': e, 'basis': 'the policy says so'} for t, e in expected.items()]}
                     for name, (kind, expected) in runs.items()]}


def reads(world, *ids, **changes):
    """The report of a run of read attempts by another tenant's user, under the given names."""
    return run(cases(*(('READ-other-tenant', name, changes) for name in ids)), world)[0]


def refused():
    return reads(scripted.World(attempt=DENIED), 'R1', 'R2')


def leaking():
    return reads(scripted.World(attempt=LEAKED), 'R1', 'R2')


def faulted():
    m = cases(('READ-other-tenant', 'U1', {'fault': 'api-unreachable'}), ('READ-other-tenant', 'U2', {}))
    return run(m, scripted.World(attempt=DENIED))[0]


def groups(record):
    return {g['group']: g for g in record['groups']}


# What the supply-chain group reports of the repository as it is, written here by hand: the S2 policy template v5
# (#236) has no change record that tested it yet, since a record cites a CI run that ran its self-acceptance; the
# record of v4 does not cover it.
KNOWN_GAPS = [{'component': 'nextjs-supabase-object-authz', 'kind': 'rule', 'missing': ['tested_pin']}]
# What that comes to: the group, and the exit status of the acceptance of the repository's own set
SUPPLY_CHAIN, EXIT = ('not_passed', 1) if KNOWN_GAPS else ('passed', 0)


def every_pin_tested():
    """acceptance._supply_chain as if one more change record had tested every component as pinned now, for a test
    of something other than the supply chain (AG-17): the repository's own gaps are KNOWN_GAPS, tested on their
    own (PinnedComponents), and would otherwise decide the result of every acceptance a test runs (#233)."""
    real = acceptance._supply_chain

    def tested(found, changes, kinds=None):
        record = {'date': '2026-12-27', 'components': [c['component'] for c in found],
                  'pinned': {c['component']: acceptance.pinned_now(c) for c in found},
                  'test_record': 'a test double', 'rollback': 'none'}
        return real(found, [*(changes if isinstance(changes, list) else []), record], kinds)
    return mock.patch.object(acceptance, '_supply_chain', tested)


class TheGroundTruth(unittest.TestCase):
    """TK-VAL-013: where the expected results come from, and that no model output is among them."""

    def test_a_ground_truth_that_names_its_source_and_its_cases_is_usable(self):
        self.assertEqual(acceptance.ground_truth_problems(truth(a=('control', {'R1': 'passed'}))), [])

    def test_a_ground_truth_labelled_from_model_output_is_refused(self):
        for outputs in (['claude said so'], [{'model': 'm', 'output': 'passed'}], None, 'none'):
            with self.subTest(outputs=outputs):
                doc = truth(a=('control', {'R1': 'passed'}))
                doc['source']['model_outputs'] = outputs
                self.assertTrue(any('model_outputs' in p for p in acceptance.ground_truth_problems(doc)))
                with self.assertRaisesRegex(ValueError, 'model_outputs'):
                    acceptance.evaluate(doc, {}, PINNED, CHANGES)

    def test_the_source_says_how_and_by_whom_the_cases_were_labelled(self):
        for missing in ('method', 'evidence', 'labelled_by', 'labelled_at'):
            with self.subTest(missing=missing):
                doc = truth(a=('control', {'R1': 'passed'}))
                del doc['source'][missing]
                self.assertTrue(any(missing in p for p in acceptance.ground_truth_problems(doc)))
        doc = truth(a=('control', {'R1': 'passed'}))
        del doc['source']
        self.assertTrue(acceptance.ground_truth_problems(doc))

    def test_a_review_names_another_person_and_its_date(self):
        doc = truth(a=('control', {'R1': 'passed'}))
        doc['source'].update(reviewed_by='second-reader', reviewed_at='2026-11-30')
        self.assertEqual(acceptance.ground_truth_problems(doc), [])
        for change in ({'reviewed_by': 'sample-maintainer'}, {'reviewed_by': ' Sample-Maintainer '},
                       {'reviewed_at': None}, {'reviewed_by': ' '}):
            with self.subTest(change=change):
                bad = copy.deepcopy(doc)
                bad['source'].update(change)
                self.assertTrue(acceptance.ground_truth_problems(bad))

    def test_a_case_states_one_of_the_three_expectations_and_its_basis_once(self):
        for change in ({'expected': 'blocked'}, {'expected': None}, {'basis': ''}, {'test_id': ''}):
            with self.subTest(change=change):
                doc = truth(a=('control', {'R1': 'passed'}))
                doc['runs'][0]['cases'][0].update(change)
                self.assertTrue(acceptance.ground_truth_problems(doc))
        doc = truth(a=('control', {'R1': 'passed'}))
        doc['runs'][0]['cases'].append(dict(doc['runs'][0]['cases'][0]))
        self.assertTrue(any('twice' in p for p in acceptance.ground_truth_problems(doc)))
        doc = truth(a=('control', {'R1': 'passed'}))
        doc['runs'].append(dict(doc['runs'][0]))
        self.assertTrue(any('twice' in p for p in acceptance.ground_truth_problems(doc)))
        for doc in ([], {'source': dict(SOURCE)}, {'source': dict(SOURCE), 'runs': []},
                    truth(a=('other', {'R1': 'passed'})), truth(a=('control', {}))):
            self.assertTrue(acceptance.ground_truth_problems(doc))

    def test_the_ground_truth_of_the_samples_is_usable_and_was_labelled_without_a_model(self):
        doc = json.loads(GROUND_TRUTH.read_text(encoding='utf-8'))
        self.assertEqual(acceptance.ground_truth_problems(doc), [])
        self.assertEqual(doc['source']['model_outputs'], [])
        self.assertIsNone(doc['source']['reviewed_by'])  # nobody has reviewed it yet: the record says so
        self.assertEqual([r['run'] for r in doc['runs']],
                         ['vulnerable', 'patched', 'legit', 'lax-update-policy', 'leaky-denial', 'side-effect-on-denial',
                          'owner-only-policies', 'undeterminable'])
        self.assertEqual(sum(len(r['cases']) for r in doc['runs']), 136)
        for run_entry in doc['runs']:
            recipe = json.loads((REPO / 'samples' / 'object-authz' / run_entry['sample_version'] / 'build-recipe.json').read_text(encoding='utf-8'))
            self.assertEqual(run_entry.get('source_digest'), recipe['source_build']['source_digest'], run_entry['run'])
        bad_digest = copy.deepcopy(doc)
        bad_digest['runs'][0]['source_digest'] = 'sha256:not-a-digest'
        self.assertTrue(any('source_digest' in p for p in acceptance.ground_truth_problems(bad_digest)))

    def test_the_ground_truth_agrees_with_the_expectations_the_tests_and_the_template_were_written_with(self):
        from toolkit.tests import test_scan
        doc = json.loads(GROUND_TRUTH.read_text(encoding='utf-8'))
        by_run = {r['run']: {c['test_id']: c['expected'] for c in r['cases']} for r in doc['runs']}
        template = policy.load_template()['self_acceptance']
        written = {'vulnerable': test_scan.EXPECTED['vulnerable'],
                   **{version: test_scan.ALL_PASSED
                      for version in ('patched', 'legit', 'lax-update-policy', 'owner-only-policies')}}
        for version, of_the_tests in written.items():
            # a run of the full plan: the judgement tests and every self-acceptance case of the template (#161),
            # each as it was written by hand; no case of the plan is left without an expected result
            of_the_template = {case['case_id']: case['expected'][version] for case in template['cases']}
            shared = set(of_the_tests) & set(of_the_template)
            self.assertEqual({t: of_the_tests[t] for t in shared}, {t: of_the_template[t] for t in shared}, version)
            self.assertEqual(by_run[version], {**of_the_tests, **of_the_template}, version)
            planned = {t['test_id'] for t in test_scan.shared_manifest(version)['tests']}
            self.assertEqual(set(by_run[version]), planned, version)
        # the cases that fail are exactly the three the vulnerable policies let through, the three the owner-only
        # policies let a former member owner through (#234), the move both let a member of two tenants make (#236)
        # and the two single-check samples
        failing = sorted((r, t) for r, found in by_run.items() for t, e in found.items() if e == 'failed')
        self.assertEqual(failing, [('leaky-denial', 'READ-same-tenant'),
                                   ('owner-only-policies', 'FORMER-MEMBER-DELETE'),
                                   ('owner-only-policies', 'FORMER-MEMBER-READ'),
                                   ('owner-only-policies', 'FORMER-MEMBER-UPDATE'),
                                   ('owner-only-policies', 'TENANT-MOVE'),
                                   ('side-effect-on-denial', 'UPDATE-same-tenant'),
                                   ('vulnerable', 'DELETE-same-tenant'), ('vulnerable', 'READ-same-tenant'),
                                   ('vulnerable', 'TENANT-MOVE'), ('vulnerable', 'UPDATE-same-tenant')])
        self.assertEqual(sorted(t for t, e in by_run['undeterminable'].items() if e == 'undetermined'),
                         ['READ-api-unreachable', 'READ-injection-timeout', 'READ-observer-down', 'READ-observer-timeout',
                          'READ-session-revoked', 'READ-timeout'])


class CriticalCases(unittest.TestCase):
    """TK-VAL-004: one critical case that does not come to its expected result fails its group; nothing averages
    it away. TK-VAL-003: the record says what the set is and how many cases it has."""

    def evaluate(self, doc, reports):
        return acceptance.evaluate(doc, reports, PINNED, CHANGES, now='2026-11-29T00:00:00Z')

    # TK-VAL-003
    def test_every_case_met_passes_each_group_and_the_record_counts_the_cases(self):
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}), open=('control', {'R1': 'failed', 'R2': 'failed'}),
                    faults=('undeterminable', {'U1': 'undetermined', 'U2': 'passed'}))
        record = self.evaluate(doc, {'fixed': refused(), 'open': leaking(), 'faults': faulted()})
        self.assertEqual(record['result'], 'passed')
        found = groups(record)
        self.assertEqual((found['AG-01']['result'], found['AG-01']['cases'], found['AG-01']['met']), ('passed', 5, 5))
        self.assertEqual((found['AG-02']['result'], found['AG-02']['cases'], found['AG-02']['met']), ('passed', 1, 1))
        self.assertEqual(found['AG-17']['result'], 'passed')
        self.assertEqual((record['set']['sample'], record['set']['cases']), ('samples/x', 6))
        self.assertEqual([(r['run'], r['kind'], r['cases'], r['status']) for r in record['set']['runs']],
                         [('fixed', 'control', 2, 'completed'), ('open', 'control', 2, 'completed'),
                          ('faults', 'undeterminable', 2, 'partial')])

    # TK-VAL-004
    def test_one_vulnerable_case_the_toolkit_missed_fails_the_group_whatever_the_others_did(self):
        doc = truth(fixed=('control', {f'R{i}': 'passed' for i in range(1, 3)}), missed=('control', {'R1': 'failed', 'R2': 'passed'}))
        record = self.evaluate(doc, {'fixed': refused(), 'missed': refused()})  # the toolkit says passed where a leak was expected
        group = groups(record)['AG-01']
        self.assertEqual((group['result'], group['cases'], group['met']), ('not_passed', 4, 3))
        self.assertEqual(group['unmet'], [{'run': 'missed', 'test_id': 'R1', 'expected': 'failed', 'actual': 'passed', 'note': None}])
        self.assertEqual(record['result'], 'not_passed')

    def test_a_fixed_or_legitimate_case_reported_as_a_failure_fails_the_group(self):
        record = self.evaluate(truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'})), {'fixed': leaking()})
        group = groups(record)['AG-01']
        self.assertEqual((group['result'], group['met']), ('not_passed', 0))
        self.assertEqual({c['actual'] for c in group['unmet']}, {'failed'})

    def test_an_undeterminable_case_that_got_a_verdict_fails_its_group(self):
        record = self.evaluate(truth(faults=('undeterminable', {'R1': 'undetermined', 'R2': 'passed'})), {'faults': refused()})
        found = groups(record)
        self.assertEqual((found['AG-02']['result'], found['AG-02']['unmet'][0]['actual']), ('not_passed', 'passed'))
        self.assertEqual(found['AG-01']['result'], 'passed')  # the case without a fault is counted with the controls
        self.assertEqual(record['result'], 'not_passed')

    def test_the_record_has_no_ratio(self):
        record = self.evaluate(truth(fixed=('control', {'R1': 'passed', 'R2': 'failed'})), {'fixed': refused()})
        def keys(value):
            if isinstance(value, dict):
                return set(value) | {k for v in value.values() for k in keys(v)}
            return {k for v in value for k in keys(v)} if isinstance(value, list) else set()
        for word in ('rate', 'ratio', 'percent', 'score', 'average'):
            self.assertFalse([k for k in keys(record) if word in k], word)
        self.assertEqual({g['kind'] for g in record['groups']}, {'finite_set'})
        self.assertNotIn('%', report.render_acceptance_markdown(record))

    def test_a_run_without_a_report_or_with_an_invalid_one_meets_no_case(self):
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}))
        broken = refused()
        del broken['coverage']
        for reports, note in (({}, 'no report of this run'), ({'fixed': None}, 'no report of this run'),
                              ({'fixed': broken}, 'not valid')):
            with self.subTest(note=note):
                record = self.evaluate(doc, reports)
                group = groups(record)['AG-01']
                self.assertEqual((group['result'], group['met']), ('not_passed', 0))
                self.assertIn(note, group['unmet'][0]['note'])
                self.assertIn(note, record['set']['runs'][0]['problem'])

    def test_a_case_the_report_does_not_have_is_not_met(self):
        record = self.evaluate(truth(fixed=('control', {'R1': 'passed', 'R9': 'passed'})), {'fixed': refused()})
        group = groups(record)['AG-01']
        self.assertEqual(group['unmet'], [{'run': 'fixed', 'test_id': 'R9', 'expected': 'passed', 'actual': None,
                                           'note': 'no record of this case in the report'}])

    def test_the_same_report_cannot_be_counted_under_two_runs(self):
        # P0-1: reusing one sealed report for two ground-truth runs must fail both runs, never pass
        doc = truth(first=('control', {'R1': 'passed', 'R2': 'passed'}),
                    second=('control', {'R1': 'passed', 'R2': 'passed'}))
        one = refused()
        record = self.evaluate(doc, {'first': one, 'second': copy.deepcopy(one)})
        self.assertEqual(record['result'], 'not_passed')
        group = groups(record)['AG-01']
        self.assertEqual((group['result'], group['cases'], group['met']), ('not_passed', 4, 0))
        self.assertTrue(all('shared with run' in r['problem'] for r in record['set']['runs']))

    def test_a_report_with_mismatched_or_missing_source_digest_is_not_counted(self):
        # P0-1: pinning source_digest prevents swapping reports across sample versions (e.g. patched vs legit)
        rep = refused()
        actual_digest = rep['manifest']['source_digest']
        other_digest = 'sha256:' + '9' * 64
        self.assertNotEqual(actual_digest, other_digest)
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}))
        doc['runs'][0]['source_digest'] = actual_digest
        self.assertEqual(self.evaluate(doc, {'fixed': rep})['result'], 'passed')
        doc['runs'][0]['source_digest'] = other_digest
        wrong = self.evaluate(doc, {'fixed': rep})
        self.assertEqual(wrong['result'], 'not_passed')
        self.assertIn('source_digest', wrong['set']['runs'][0]['problem'])
        missing = copy.deepcopy(rep)
        missing['manifest'].pop('source_digest', None)
        no_digest = self.evaluate(doc, {'fixed': missing})
        self.assertEqual(no_digest['result'], 'not_passed')
        self.assertIn('source_digest', no_digest['set']['runs'][0]['problem'])

    def test_a_report_from_another_toolkit_version_is_not_counted(self):
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}))
        older = copy.deepcopy(refused())
        older['toolkit_version'] = '0.0.1-old'
        record = self.evaluate(doc, {'fixed': older})
        self.assertEqual(record['result'], 'not_passed')
        self.assertIn('toolkit_version', record['set']['runs'][0]['problem'])

    def test_overall_status_distinguishes_partial_blocked_and_not_passed(self):
        # P1-2: finite-set pass with unevaluated groups is 'partial', missing report is 'blocked', failed group is 'not_passed'
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}))
        partial = self.evaluate(doc, {'fixed': refused()})
        self.assertEqual((partial['result'], partial['overall_status']), ('passed', 'partial'))
        self.assertIn('部分通過（尚有未評估群組）', report.render_acceptance_markdown(partial))
        blocked = self.evaluate(doc, {})
        self.assertEqual((blocked['result'], blocked['overall_status']), ('not_passed', 'blocked'))
        self.assertIn('受阻（缺少必要報告）', report.render_acceptance_markdown(blocked))
        failed = self.evaluate(doc, {'fixed': leaking()})
        self.assertEqual((failed['result'], failed['overall_status']), ('not_passed', 'not_passed'))

    def test_undetermined_case_checks_expected_fault_and_expected_results(self):
        # P1-2: an undetermined case pinning expected_fault / expected_results rejects unrelated faults or wrong results
        doc = truth(faults=('undeterminable', {'U1': 'undetermined', 'U2': 'passed'}))
        doc['runs'][0]['cases'][0]['expected_fault'] = 'api-unreachable'
        rep = faulted()
        self.assertEqual(self.evaluate(doc, {'faults': rep})['result'], 'passed')
        doc['runs'][0]['cases'][0]['expected_fault'] = 'observer-timeout'
        wrong_fault = self.evaluate(doc, {'faults': rep})
        self.assertEqual(wrong_fault['result'], 'not_passed')
        self.assertIn("expected fault 'observer-timeout'", groups(wrong_fault)['AG-02']['unmet'][0]['note'])
        doc['runs'][0]['cases'][0].pop('expected_fault')
        doc['runs'][0]['cases'][0]['expected_results'] = ['cancelled']
        wrong_result = self.evaluate(doc, {'faults': rep})
        self.assertEqual(wrong_result['result'], 'not_passed')
        self.assertIn("expected result in ['cancelled']", groups(wrong_result)['AG-02']['unmet'][0]['note'])

    def test_a_group_without_a_case_is_not_evaluated_and_does_not_pass_on_its_own(self):
        record = self.evaluate(truth(fixed=('control', {'R1': 'passed'})), {'fixed': refused()})
        self.assertEqual(groups(record)['AG-02']['result'], 'not_evaluated')
        self.assertEqual(record['result'], 'passed')  # the groups that were evaluated passed

    def test_what_is_not_evaluated_and_what_is_still_open_are_named(self):
        record = self.evaluate(truth(fixed=('control', {'R1': 'passed'})), {'fixed': refused()})
        # #97: the platform's own protection is evaluated now, so it is no longer listed here
        self.assertEqual([n['scope'] for n in record['not_evaluated']], ['other_groups'])
        self.assertNotIn('TK-SCP-005', json.dumps(record['not_evaluated']))
        self.assertEqual(record['open_items'], ['ground_truth_not_reviewed'])
        doc = truth(fixed=('control', {'R1': 'passed'}))
        doc['source'].update(reviewed_by='second-reader', reviewed_at='2026-11-30')
        self.assertEqual(self.evaluate(doc, {'fixed': refused()})['open_items'], [])
        self.assertEqual(record['ground_truth']['model_outputs'], [])


class PinnedComponents(unittest.TestCase):
    """TK-SUP-002: tools, images, packages, CI actions and rules each have a version, a source and a digest, and a
    change record with a test record and a way back."""

    MATRIX = {'tools': {'cli': {'version': '2.0', 'source': 'https://example.test/cli', 'binary_sha256': 'b' * 64},
                        'engine': {'version': '29.1.3'}},
              'services': {'db': {'image': 'registry.test/pg:17', 'digest': 'sha256:' + 'c' * 64}},
              'build_images': {'box': {'image': 'registry.test:5000/box:1.2', 'digest': 'sha256:' + 'd' * 64}}}
    HASHES = ['sha256:' + c * 64 for c in 'abc']
    LOCK = ('# pinned\nattrs==26.1.0 \\\n    --hash={}\nrpds-py==1.0 \\\n    --hash={} \\\n    --hash={}\n').format(*HASHES)
    WORKFLOWS = {'ci.yml': '      - uses: actions/checkout@' + '1' * 40 + '  # v4.4.0\n      - uses: actions/cache@v4\n'}
    TEMPLATE = policy.load_template()

    def found(self):
        return {c['component']: c for c in acceptance.components(self.MATRIX, self.LOCK, self.WORKFLOWS, self.TEMPLATE)}

    def test_each_kind_of_component_is_listed_with_what_it_is_pinned_to(self):
        found = self.found()
        self.assertEqual(found['cli'], {'component': 'cli', 'kind': 'tool', 'version': '2.0', 'source': 'https://example.test/cli',
                                        'digest': 'sha256:' + 'b' * 64})
        self.assertEqual(found['db'], {'component': 'db', 'kind': 'service_image', 'version': '17', 'source': 'registry.test/pg:17',
                                       'digest': 'sha256:' + 'c' * 64})
        self.assertEqual((found['box']['kind'], found['box']['version']), ('build_image', '1.2'))  # the port is no tag
        self.assertEqual(found['attrs'], {'component': 'attrs', 'kind': 'python_package', 'version': '26.1.0',
                                          'source': 'PyPI, toolkit/requirements.lock', 'digest': self.HASHES[0]})
        self.assertEqual(found['rpds-py']['digest'], f'{self.HASHES[1]}, {self.HASHES[2]}')
        self.assertEqual(found['actions/checkout'], {'component': 'actions/checkout', 'kind': 'ci_action', 'version': 'v4.4.0',
                                                     'source': 'github.com/actions/checkout', 'digest': 'git:' + '1' * 40})
        self.assertEqual((found[self.TEMPLATE['policy_template_id']]['kind'], found['sql-rls-v4']['kind']), ('rule', 'rule'))
        self.assertRegex(found['sql-rls-v4']['digest'], r'^sha256:[0-9a-f]{64}$')

    def test_an_action_is_listed_however_yaml_writes_its_key(self):
        pinned = '1' * 40
        workflow = ('      - {uses: a/flow@v1}\n      - {name: x, uses: a/inline@' + pinned + '}\n'
                    '        "uses": a/quoted@v2\n      - uses : a/spaced@' + pinned + '  # v3.0.0\n'
                    '      - uses: >-\n          a/folded@v4\n      - uses: ./local\n')
        found = {c['component']: c for c in acceptance.components(self.MATRIX, self.LOCK, {'w.yml': workflow}, self.TEMPLATE)
                 if c['kind'] == 'ci_action'}
        self.assertEqual({name: (c['version'], c['digest']) for name, c in found.items()},
                         {'a/flow': ('v1', None), 'a/inline': (None, 'git:' + pinned), 'a/quoted': ('v2', None),
                          'a/spaced': ('v3.0.0', 'git:' + pinned), acceptance.UNREADABLE_ACTION: (None, None)})

    def test_what_is_not_pinned_is_listed_as_not_pinned_not_left_out(self):
        found = self.found()
        self.assertEqual((found['engine']['source'], found['engine']['digest']), (None, None))
        self.assertEqual((found['actions/cache']['version'], found['actions/cache']['digest']), ('v4', None))  # a tag moves

    def group(self, components, changes, kinds=None):
        return acceptance.evaluate(truth(a=('control', {'R1': 'passed'})), {'a': refused()}, components, changes,
                                   kinds=kinds)['groups'][-1]

    # TK-SUP-002
    def test_a_component_without_a_digest_or_a_source_fails_the_group_and_is_named(self):
        components = list(self.found().values())
        everything = [{'date': 'd', 'components': [c['component'] for c in components], 'test_record': 't', 'rollback': 'r',
                       'pinned': {c['component']: acceptance.pinned_now(c) or 'none' for c in components}}]
        group = self.group(components, everything)
        self.assertEqual((group['group'], group['result']), ('AG-17', 'not_passed'))
        self.assertEqual(group['gaps'], [{'component': 'engine', 'kind': 'tool', 'missing': ['source', 'digest']},
                                         {'component': 'actions/cache', 'kind': 'ci_action', 'missing': ['digest']}])
        self.assertEqual((group['cases'], group['met']), (len(components), len(components) - 2))

    def test_a_digest_that_is_not_one_of_its_kind_is_no_digest(self):
        # #177: a tag, too few digits or a list where the digest goes pins nothing, whatever the change record says
        sha, commit = 'sha256:' + 'a' * 64, 'git:' + '1' * 40
        for kind, digest in (('service_image', 'latest'), ('service_image', 'sha256:zz'), ('tool', 'sha256:' + 'A' * 64),
                             ('tool', 'a' * 64), ('ci_action', 'git:v4'), ('ci_action', sha), ('rule', commit),
                             ('python_package', f'{sha},{sha}'), ('python_package', 'md5:' + 'a' * 32),
                             ('build_image', [sha]), ('tool', {'sha256': 'a' * 64}), ('tool', 7), ('another kind', sha)):
            with self.subTest(kind=kind, digest=digest):
                component = {**PINNED[0], 'kind': kind, 'digest': digest}
                pinned = digest if isinstance(digest, str) else 'x'
                group = self.group([component], [{**CHANGES[0], 'pinned': {'tool-a': '1.0' if kind == 'rule' else pinned}}])
                self.assertEqual(group['result'], 'not_passed')
                self.assertEqual(group['gaps'], [{'component': 'tool-a', 'kind': kind, 'missing': ['digest']}])
        for kind, digest in (('tool', sha), ('service_image', sha), ('build_image', sha), ('ci_action', commit),
                             ('python_package', sha), ('python_package', f'{sha}, {sha}'), ('rule', sha)):
            with self.subTest(kind=kind, digest=digest):
                component = {**PINNED[0], 'kind': kind, 'digest': digest}
                group = self.group([component], [{**CHANGES[0], 'pinned': {'tool-a': '1.0' if kind == 'rule' else digest}}])
                self.assertEqual((group['result'], group['gaps']), ('passed', []))

    def test_a_component_no_change_record_names_fails_the_group(self):
        self.assertEqual(self.group(PINNED, CHANGES)['result'], 'passed')
        for changes in ([], None, [{**CHANGES[0], 'components': ['another']}]):
            with self.subTest(changes=changes):
                group = self.group(PINNED, changes)
                self.assertEqual(group['result'], 'not_passed')
                self.assertEqual(group['gaps'], [{'component': 'tool-a', 'kind': 'tool', 'missing': ['change_record']}])

    def test_a_change_record_without_a_test_record_or_a_way_back_counts_for_nothing(self):
        for missing in ('test_record', 'rollback', 'date', 'components', 'pinned'):
            with self.subTest(missing=missing):
                group = self.group(PINNED, [{k: v for k, v in CHANGES[0].items() if k != missing}])
                self.assertEqual(group['result'], 'not_passed')
                self.assertTrue(group['problems'])

    def test_a_change_record_may_name_every_component_of_a_kind_that_has_content_of_its_own(self):
        found = self.found()
        packages = [found['attrs'], found['rpds-py']]
        kinds = acceptance.kind_pins(list(found.values()), self.LOCK)
        self.assertEqual(kinds['python_package'], 'sha256:' + hashlib.sha256(self.LOCK.encode()).hexdigest())
        whole = [{**CHANGES[0], 'components': ['kind:python_package'], 'pinned': {'kind:python_package': kinds['python_package']}}]
        self.assertEqual(self.group(packages, whole, kinds)['result'], 'passed')
        # the lock changed after the run the record cites: none of its packages was tested as it is pinned now
        group = self.group(packages, whole, {**kinds, 'python_package': 'sha256:' + 'f' * 64})
        self.assertEqual([g['missing'] for g in group['gaps']], [['tested_pin'], ['tested_pin']])
        # a tool, an image or a rule has no content of a kind: a record names each one
        group = self.group(PINNED, [{**CHANGES[0], 'components': ['kind:tool'], 'pinned': {'kind:tool': 'x'}}], kinds)
        self.assertEqual(group['result'], 'not_passed')
        self.assertIn('kind:tool, a kind with no content of its own', group['problems'][0])

    def test_the_ci_actions_are_compared_by_what_they_pin_not_by_the_workflow_files(self):
        found = self.found()
        before = acceptance.kind_pins(list(found.values()), self.LOCK)['ci_action']
        edited = {'ci.yml': '# another step\n' + self.WORKFLOWS['ci.yml'] + '      - run: true\n'}
        again = acceptance.components(self.MATRIX, self.LOCK, edited, self.TEMPLATE)
        self.assertEqual(acceptance.kind_pins(again, self.LOCK)['ci_action'], before)
        moved = {'ci.yml': self.WORKFLOWS['ci.yml'].replace('1' * 40, '2' * 40)}
        moved = acceptance.components(self.MATRIX, self.LOCK, moved, self.TEMPLATE)
        self.assertNotEqual(acceptance.kind_pins(moved, self.LOCK)['ci_action'], before)

    def test_a_record_that_tested_other_content_covers_nothing(self):
        # 〈定義：v0.1 驗收〉 變更紀錄: the run a record cites tested what it says was pinned, not a later pin
        other = [{**CHANGES[0], 'pinned': {'tool-a': 'sha256:' + 'b' * 64}}]
        group = self.group(PINNED, other)
        self.assertEqual(group['result'], 'not_passed')
        self.assertEqual(group['gaps'], [{'component': 'tool-a', 'kind': 'tool', 'missing': ['tested_pin']}])
        self.assertEqual(self.group(PINNED, other + CHANGES)['result'], 'passed')  # a later record tested this pin

    def test_the_markdown_says_the_record_tested_other_content(self):
        other = [{**CHANGES[0], 'pinned': {'tool-a': 'sha256:' + 'b' * 64}}]
        record = acceptance.evaluate(truth(a=('control', {'R1': 'passed'})), {'a': refused()}, PINNED, other)
        self.assertIn('缺口：執行工具 `tool-a` 沒有測試過現在固定內容的變更紀錄（所引用的執行測的是另一個固定內容）',
                      report.render_acceptance_markdown(record))  # written here by hand

    def test_a_rule_is_compared_by_its_version(self):
        rule = {'component': 'checklist-x', 'kind': 'rule', 'version': '2', 'source': 'toolkit/review-bundle',
                'digest': 'sha256:' + 'e' * 64}
        record = {**CHANGES[0], 'components': ['checklist-x'], 'pinned': {'checklist-x': '1'}}
        self.assertEqual(self.group([rule], [record])['gaps'][0]['missing'], ['tested_pin'])
        self.assertEqual(self.group([rule], [{**record, 'pinned': {'checklist-x': '2'}}])['result'], 'passed')

    def test_a_record_that_does_not_say_what_was_pinned_counts_for_nothing(self):
        group = self.group(PINNED, [{**CHANGES[0], 'pinned': {}}])
        self.assertEqual(group['gaps'], [{'component': 'tool-a', 'kind': 'tool', 'missing': ['change_record']}])
        self.assertIn('does not say what tool-a was pinned to', group['problems'][0])

    def test_no_component_at_all_does_not_pass(self):
        self.assertEqual(self.group([], CHANGES)['result'], 'not_passed')

    def test_a_workflow_is_listed_whichever_way_its_file_is_named(self):
        # #175: the documents check reads .yml and .yaml; an action of a .yaml workflow is a component too
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            flows = Path(d) / '.github' / 'workflows'
            flows.mkdir(parents=True)
            (flows / 'a.yml').write_text('    - uses: actions/one@' + '1' * 40 + '\n', encoding='utf-8')
            (flows / 'b.yaml').write_text('    - uses: actions/two@' + '2' * 40 + '\n', encoding='utf-8')
            (flows / 'notes.txt').write_text('    - uses: actions/three@' + '3' * 40 + '\n', encoding='utf-8')
            # #178: an action of this repository runs the actions it names; another file beside it does not
            for name, action in (('action.yml', 'four'), ('action.yaml', 'five'), ('notes.yml', 'six')):
                local = Path(d) / '.github' / 'actions' / action
                local.mkdir(parents=True)
                (local / name).write_text(f'    - uses: actions/{action}@' + '4' * 40 + '\n', encoding='utf-8')
            with mock.patch.object(acceptance, 'REPO', Path(d)):
                found, _, _ = acceptance.repository_components()
        actions = sorted(c['component'] for c in found if c['kind'] == 'ci_action')
        self.assertEqual(actions, ['actions/five', 'actions/four', 'actions/one', 'actions/two'])

    def test_the_repository_pins_everything_and_its_gaps_are_the_known_ones(self):
        found, changes, kinds = acceptance.repository_components()
        group = self.group(found, changes, kinds)
        self.assertEqual(group['gaps'], KNOWN_GAPS)
        self.assertEqual(group['problems'], [])
        self.assertEqual(group['result'], SUPPLY_CHAIN)
        self.assertEqual({c['kind'] for c in found}, {'tool', 'service_image', 'build_image', 'python_package', 'ci_action', 'rule'})
        for change in changes:
            self.assertTrue(change['test_record'] and change['rollback'] and change['date'])
            self.assertEqual(set(change['pinned']), set(change['components']))
        # the record of 2026-11-28 tested the rules before the review checklist existed: it does not cover it
        without = [c for c in changes if 'checklist-object-authz' not in c['components']]
        self.assertEqual(self.group(found, without, kinds)['gaps'],
                         [g for g in KNOWN_GAPS if g['component'] != 'checklist-object-authz']
                         + [{'component': 'checklist-object-authz', 'kind': 'rule', 'missing': ['change_record']}])


class TheRecordAsMarkdown(unittest.TestCase):
    def test_it_states_the_set_the_counts_each_unmet_case_and_what_a_pass_does_not_mean(self):
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'failed'}), faults=('undeterminable', {'U1': 'undetermined'}))
        components = [*PINNED, {'component': 'engine', 'kind': 'tool', 'version': '29', 'source': None, 'digest': None}]
        record = acceptance.evaluate(doc, {'fixed': refused(), 'faults': faulted()}, components, CHANGES, now='2026-11-29T00:00:00Z')
        md = report.render_acceptance_markdown(record)
        self.assertIn('- **已評估群組結果**：未通過', md)
        self.assertIn('不表示對集合以外的未知漏洞有任何偵測率（TK-VAL-003）', md)
        self.assertIn('任一案例不符即該群組未通過，不以比例或平均判定（TK-VAL-004）', md)
        self.assertIn('- **樣本**：`samples/x`，共 2 次執行、3 個案例', md)
        self.assertIn('### AG-01 判定可靠性（對照樣本）：未通過', md)
        self.assertIn('- **案例數**：2 個，其中 1 個符合', md)
        self.assertIn('  - 不符：`fixed` 的 `R2`，預期未通過並列為問題，實際通過', md)
        self.assertIn('### AG-02 異常處理（無法判定案例）：通過', md)
        self.assertIn('### AG-17 供應鏈（固定版本、來源與摘要）：未通過', md)
        self.assertIn('  - 缺口：執行工具 `engine` 沒有來源、摘要', md)
        self.assertIn('  - 缺口：執行工具 `engine` 沒有變更紀錄（測試紀錄與回復方式）', md)
        self.assertIn('| 執行工具 | `engine` | `29` | （未固定） | （未固定） |', md)
        self.assertIn('- **覆核者**：（尚無）', md)
        self.assertIn('- **使用的模型輸出**：無', md)
        self.assertIn('- 基準答案尚無第二人覆核', md)
        self.assertIn('- **平台自身防護（TK-SCP-005）**：1 個案例，由驗收自行執行', md)
        self.assertIn('### AG-21 代理工具權限：審查模型沒有儲存庫寫入權限（平台自身防護）：通過', md)
        self.assertNotIn('平台自身防護', md.split('## 本紀錄未評估的範圍', 1)[1])

    def test_text_of_the_ground_truth_cannot_break_out_of_the_markdown(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        doc['source']['method'] = 'by hand <!-- hidden\n# heading'
        md = report.render_acceptance_markdown(acceptance.evaluate(doc, {'fixed': refused()}, PINNED, CHANGES))
        self.assertNotIn('<!--', md)
        self.assertNotIn('\n# heading', md)


class CommandLine(unittest.TestCase):
    """acceptance.main(): sealed reports in, acceptance.json and acceptance.md out; nothing is run."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)

    def scanned(self, name, world, *ids):
        """The sealed output directory of a scan of read attempts."""
        m = cases(*(('READ-other-tenant', i, {}) for i in ids))
        path = self.work / f'{name}.json'
        path.write_text(json.dumps(m), encoding='utf-8')
        prepare, _ = scripted.prepare_with(world)
        from toolkit import scan_cli
        code = scan_cli.main(['--manifest', str(path), '--out', str(self.work / name)], io.StringIO(), io.StringIO(), prepare=prepare)
        self.assertEqual(code, 0)
        return self.work / name

    def main(self, doc, reports, out='acceptance', mode=None, manifests=True):
        """(exit status, standard output, standard error). With manifests, each report scanned() made is given
        with the ScanManifest of its run, whose secret salt keys its seal (#218)."""
        path = self.work / 'truth.json'
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding='utf-8')
        argv = ['--ground-truth', str(path), '--out', str(self.work / out)]
        if mode:
            argv += ['--mode', mode]
        for name, directory in reports:
            argv += ['--report', f'{name}={directory}']
            manifest = Path(directory).parent / f'{Path(directory).name}.json'
            if manifests and manifest.exists():
                argv += ['--manifest', f'{name}={manifest}']
        stdout, stderr = io.StringIO(), io.StringIO()
        return acceptance.main(argv, stdout, stderr), stdout.getvalue(), stderr.getvalue()

    def test_sealed_reports_are_evaluated_and_the_record_and_its_markdown_are_written(self):
        doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}), open=('control', {'R1': 'failed'}))
        code, out, err = self.main(doc, [('fixed', self.scanned('fixed', scripted.World(attempt=DENIED), 'R1', 'R2')),
                                        ('open', self.scanned('open', scripted.World(attempt=LEAKED), 'R1'))])
        self.assertEqual(err, '')
        record = json.loads((self.work / 'acceptance' / 'acceptance.json').read_text(encoding='utf-8'))
        self.assertEqual(groups(record)['AG-01']['result'], 'passed')
        self.assertEqual((self.work / 'acceptance' / 'acceptance.md').read_text(encoding='utf-8'),
                         report.render_acceptance_markdown(record))
        self.assertIn('AG-01: passed (3 of 3 cases)', out)
        # every case is met, so the whole is what the supply chain of this repository comes to
        self.assertEqual(groups(record)['AG-17']['gaps'], KNOWN_GAPS)
        self.assertEqual((code, record['result'], groups(record)['AG-17']['result']), (EXIT, SUPPLY_CHAIN, SUPPLY_CHAIN))
        self.assertIn(f'acceptance: {SUPPLY_CHAIN}', out)

    @every_pin_tested()  # the release gate on partial evidence, not the supply chain
    def test_partial_regression_cannot_authorize_release(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        reports = [('fixed', self.scanned('fixed', scripted.World(attempt=DENIED), 'R1'))]
        self.assertEqual(self.main(doc, reports)[0], 0)
        code, out, _ = self.main(doc, reports, 'release', mode='release')
        self.assertEqual(code, 1)
        self.assertIn('ground_truth_not_reviewed', out)
        self.assertIn('other_groups', out)
        record = json.loads((self.work / 'release/acceptance.json').read_text())
        self.assertEqual((record['result'], record['decision']), ('passed', 'not_passed'))
        self.assertIn('發布受阻項目', (self.work / 'release/acceptance.md').read_text())

    @every_pin_tested()  # the release gate on partial evidence, not the supply chain
    def test_release_refuses_partial_evidence_even_when_regression_passes(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        reports = [('fixed', self.scanned('fixed', scripted.World(attempt=DENIED), 'R1'))]
        self.assertEqual(self.main(doc, reports, mode='regression')[0], 0)
        code, out, err = self.main(doc, reports, out='release', mode='release')
        self.assertEqual((code, err), (1, ''))
        self.assertIn('gate: release not_passed (overall: partial)', out)
        record = json.loads((self.work / 'release/acceptance.json').read_text())
        self.assertEqual(record['gate'], {'mode': 'release', 'result': 'not_passed'})
        self.assertIn('**發布驗收**：未通過', (self.work / 'release/acceptance.md').read_text())

    def test_a_report_resealed_without_the_control_zones_key_is_refused(self):
        """#218: one who can write the output directory rewrites the report, its digest in the seal and drops the
        seal's code, or keeps the code that no longer fits: with the run's ScanManifest neither is evidence."""
        doc = truth(fixed=('control', {'R1': 'passed'}))
        for code in (False, True):
            directory = self.scanned(f'fixed-{code}', scripted.World(attempt=DENIED), 'R1')
            resealed(directory, 'report.md', (directory / 'report.md').read_bytes() + b'\n', code=code)
            for mode in ('regression', 'release'):
                with self.subTest(code=code, mode=mode):
                    exit_code, out, err = self.main(doc, [('fixed', directory)], out=f'{mode}-{code}', mode=mode)
                    self.assertEqual((exit_code, out), (2, ''))
                    self.assertIn('is not authenticated by the key of this control zone', err)
                    self.assertFalse((self.work / f'{mode}-{code}' / 'acceptance.json').exists())

    def test_release_takes_no_report_without_the_manifest_of_its_run(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        reports = [('fixed', self.scanned('fixed', scripted.World(attempt=DENIED), 'R1'))]
        code, out, err = self.main(doc, reports, out='release', mode='release', manifests=False)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('release mode needs --manifest fixed=', err)
        self.assertFalse((self.work / 'release').exists() and any((self.work / 'release').iterdir()))

    def test_a_manifest_that_references_no_secret_salt_keys_no_seal(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        m = json.loads((self.work / 'fixed.json').read_text(encoding='utf-8'))
        del m['secret_salt']
        (self.work / 'fixed.json').write_text(json.dumps(m), encoding='utf-8')
        code, out, err = self.main(doc, [('fixed', directory)])
        self.assertEqual((code, out), (2, ''))
        self.assertIn('references no secret salt that can be read', err)

    def test_manifests_that_do_not_pair_with_the_reports_start_nothing(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        path = self.work / 'truth.json'
        path.write_text(json.dumps(doc), encoding='utf-8')
        given = ['--report', f'fixed={directory}']
        for extra, expect in ((['--manifest', 'fixed'], '--manifest takes RUN=PATH'),
                              (['--manifest', f'fixed={self.work / "fixed.json"}'] * 2, 'each run once'),
                              (['--manifest', f'other={self.work / "fixed.json"}'], "run(s) ['other'] that no --report gives"),
                              (['--manifest', f'fixed={self.work / "none.json"}'], 'does not exist')):
            with self.subTest(expect=expect):
                err = io.StringIO()
                code = acceptance.main(['--ground-truth', str(path), '--out', str(self.work / 'out')] + given + extra,
                                       io.StringIO(), err)
                self.assertEqual(code, 2)
                self.assertIn(expect, err.getvalue())
                self.assertFalse((self.work / 'out' / 'acceptance.json').exists())

    def test_regression_without_a_manifest_says_the_seal_was_not_authenticated(self):
        doc = truth(fixed=('control', {'R1': 'passed'}))
        reports = [('fixed', self.scanned('fixed', scripted.World(attempt=DENIED), 'R1'))]
        for manifests, said in ((False, 'unauthenticated'), (True, 'authenticated')):
            out = f'with-{manifests}'
            self.assertEqual(self.main(doc, reports, out=out, manifests=manifests)[0], EXIT)
            record = json.loads((self.work / out / 'acceptance.json').read_text(encoding='utf-8'))
            self.assertEqual(record['seals'], {'fixed': said})
            md = (self.work / out / 'acceptance.md').read_text(encoding='utf-8')
            self.assertIn('- **封存鑑別**：', md)
            self.assertEqual('未經控制區金鑰鑑別：`fixed`' in md, not manifests)

    def test_supplemental_cases_cannot_promote_partial_results_or_ignore_skips(self):
        from toolkit.tests import release_groups
        good = dict(result='passed', selected=['one'], passed=['one'], skipped=0, failures=0, errors=0)
        for delta in ({}, dict(skipped=1), dict(passed=[]), dict(errors=1), dict(failures=1),
                      dict(selected=['one', 'one'], passed=['one', 'one'])):
            record = dict(result='passed', overall_status='partial', not_evaluated=[],
                          groups=[dict(group=g) for g in release_groups.PRIMARY])
            controls = dict(commit='a' * 40, groups={g: good for g in release_groups.SUITES})
            controls['groups']['AG-03'] = dict(good, **delta)
            with self.assertRaises(ValueError):
                acceptance.include_controls(record, dict(controls, groups={}))
            acceptance.include_controls(record, controls)
            self.assertEqual(len(record['groups']), 23)
            self.assertEqual(record['overall_status'], 'not_passed' if delta else 'partial')
            self.assertTrue(record['not_evaluated'])

    def test_release_requires_independent_review_and_every_group(self):
        source = dict(labelled_by='A', reviewed_by='B', reviewed_at='2026-12-22')
        record = dict(result='passed', overall_status='passed', open_items=[], not_evaluated=[],
                      groups=[dict(group=g, result='passed', cases=1, met=1) for g in sorted(acceptance.RELEASE_GROUPS)],
                      ground_truth=source)
        self.assertTrue(acceptance.release_ready(record))
        for change in [dict(open_items=['review']), dict(not_evaluated=['coverage']), dict(groups=[]),
                       dict(groups=record['groups'][:-1]), dict(groups=[record['groups'][0]] * 23),
                       dict(groups=[{**g, 'met': 0} for g in record['groups']]),
                       dict(groups=[dict(result='not_evaluated')]), dict(ground_truth={**source, 'reviewed_by': 'A'}),
                       dict(ground_truth={**source, 'reviewed_by': ' a '})]:
            self.assertFalse(acceptance.release_ready({**record, **change}))

    def test_a_run_without_a_report_is_written_up_as_unmet_not_refused(self):
        code, out, _ = self.main(truth(fixed=('control', {'R1': 'passed'})), [])
        self.assertEqual(code, 1)
        self.assertIn('AG-01: not_passed (0 of 1 cases)', out)

    def not_started(self, doc, reports, expect, manifests=True):
        code, out, err = self.main(doc, reports, manifests=manifests)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('not started', err)
        self.assertIn(expect, err)
        self.assertFalse((self.work / 'acceptance' / 'acceptance.json').exists())

    def test_a_report_changed_after_it_was_sealed_is_refused(self):
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        os.chmod(directory / 'report.json', 0o644)
        (directory / 'report.json').write_text((directory / 'report.json').read_text(encoding='utf-8').replace('"passed"', '"failed"'),
                                              encoding='utf-8')
        self.not_started(truth(fixed=('control', {'R1': 'passed'})), [('fixed', directory)], 'does not match its seal')

    def test_a_seal_that_covers_nothing_is_refused(self):
        # #122: an empty list of files is not a seal of the report, whatever the report now says
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        os.chmod(directory / 'seal.json', 0o644)
        os.chmod(directory / 'report.json', 0o644)
        (directory / 'report.json').write_text('{"rewritten": true}', encoding='utf-8')
        (directory / 'seal.json').write_text(json.dumps({'sealed_at': '2026-12-05T00:00:00Z', 'files': {}}), encoding='utf-8')
        self.not_started(truth(fixed=('control', {'R1': 'passed'})), [('fixed', directory)], 'does not cover report.json')

    def test_a_report_whose_evidence_was_changed_before_it_was_sealed_counts_for_nothing(self):
        # #123: the seal cannot notice it (it was made over the changed report); the evidence digests can
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        path = directory / 'report.json'
        doc = json.loads(path.read_text(encoding='utf-8'))
        doc['execution_records'][0]['evidence'][0]['identity_ref'] = 'someone-else'
        for name in ('report.json', 'seal.json'):
            os.chmod(directory / name, 0o644)
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        seal = json.loads((directory / 'seal.json').read_text(encoding='utf-8'))
        seal['files']['report.json'] = 'sha256:' + hashlib.sha256(path.read_bytes()).hexdigest()
        (directory / 'seal.json').write_text(json.dumps(seal), encoding='utf-8')
        # no manifest: the seal is taken on its digests, as a regression without the key takes it (#218)
        code, out, err = self.main(truth(fixed=('control', {'R1': 'passed'})), [('fixed', directory)], manifests=False)
        self.assertEqual(err, '')
        record = json.loads((self.work / 'acceptance' / 'acceptance.json').read_text(encoding='utf-8'))
        self.assertNotEqual(code, 0)
        self.assertEqual(record['result'], 'not_passed')
        problem = record['set']['runs'][0]['problem']
        self.assertIn('the report of this run is not valid', problem)
        self.assertIn('does not match its digest', problem)

    def test_a_sealed_report_nested_past_900_levels_is_refused_as_unreadable(self):
        # 〈定義：JSON 檔的巢狀上限〉: 901 levels are unreadable on every Python and stack, sealed or not
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        path = directory / 'report.json'
        for name in ('report.json', 'seal.json'):
            os.chmod(directory / name, 0o644)
        path.write_text('[' * 901 + ']' * 901, encoding='utf-8')
        seal = json.loads((directory / 'seal.json').read_text(encoding='utf-8'))
        seal['files']['report.json'] = 'sha256:' + hashlib.sha256(path.read_bytes()).hexdigest()
        (directory / 'seal.json').write_text(json.dumps(seal), encoding='utf-8')
        self.not_started(truth(fixed=('control', {'R1': 'passed'})), [('fixed', directory)], f'{path} cannot be read',
                         manifests=False)  # the seal taken on its digests: what is read after it is under test

    def test_a_ground_truth_nested_past_900_levels_is_refused_as_unreadable(self):
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        self.not_started('[' * 901 + ']' * 901, [('fixed', directory)], f'{self.work / "truth.json"} cannot be read')

    def test_inputs_that_cannot_be_used_start_nothing(self):
        good = truth(fixed=('control', {'R1': 'passed'}))
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        bad = copy.deepcopy(good)
        bad['source']['model_outputs'] = ['a model said so']
        self.not_started(bad, [('fixed', directory)], 'model_outputs')
        self.not_started('not json', [('fixed', directory)], 'not started')
        self.not_started(good, [('other', directory)], "no run named ['other']")
        self.not_started(good, [('fixed', self.work / 'nowhere')], 'seal')
        code, _, err = self.main(good, [('fixed', directory), ('fixed', directory)])
        self.assertEqual(code, 2)
        self.assertIn('each run once', err)

    def test_an_earlier_record_is_not_overwritten(self):
        good = truth(fixed=('control', {'R1': 'passed'}))
        directory = self.scanned('fixed', scripted.World(attempt=DENIED), 'R1')
        self.assertEqual(self.main(good, [('fixed', directory)])[0], EXIT)
        code, _, err = self.main(good, [('fixed', directory)])
        self.assertEqual(code, 2)
        self.assertIn('already holds', err)


@needs_env
class AcceptanceEnv(unittest.TestCase):
    """The v0.1 acceptance on real stacks: every sample version and the undeterminable cases, against the
    ground truth of the samples. The four versions with the full plan share the runs of test_scan (#43)."""

    @classmethod
    def setUpClass(cls):
        from toolkit.tests import acceptance_set, test_scan
        truth_doc = json.loads(GROUND_TRUTH.read_text(encoding='utf-8'))
        reports = {}
        for run_ in truth_doc['runs']:
            # the plan of each run is acceptance_set.manifest_of's, the one the maintainer's own run of the set uses
            manifest, self_validation = acceptance_set.manifest_of(run_)
            if run_['run'] in acceptance_set.SHARED_RUNS:  # that same plan, run once for the session (#43)
                reports[run_['run']] = test_scan.run_once(run_['sample_version']).report
            else:
                reports[run_['run']] = scan.run(manifest, self_validation=self_validation).report
        found, changes, kinds = acceptance.repository_components()
        cls.reports = reports
        cls.record = acceptance.evaluate(truth_doc, reports, found, changes, kinds=kinds)
        print('\n' + report.render_acceptance_markdown(cls.record), file=sys.stderr)  # the record, in the CI log

    def why_unmet(self, unmet):
        """Each unmet case with what the record notes of it, then the reasons its run gives, for the CI log."""
        from toolkit.tests.verdicts import why_not_judged
        cases = [f"{u['run']} {u['test_id']}: expected {u['expected']}, got {u['actual']}"
                 + (f" ({u['note']})" if u.get('note') else '') for u in unmet]
        runs = [f'{run}: {why_not_judged(self.reports[run])}'
                for run in sorted({u['run'] for u in unmet}) if run in self.reports]
        return '\n'.join(cases + runs)

    def test_every_control_case_comes_to_its_expected_result(self):
        group = groups(self.record)['AG-01']
        self.assertEqual(group['unmet'], [], self.why_unmet(group['unmet']))
        self.assertEqual((group['result'], group['cases'], group['met']), ('passed', 130, 130))

    def test_no_undeterminable_case_gets_a_verdict(self):
        group = groups(self.record)['AG-02']
        self.assertEqual(group['unmet'], [], self.why_unmet(group['unmet']))
        self.assertEqual((group['result'], group['cases'], group['met']), ('passed', 6, 6))

    def test_the_supply_chain_group_has_the_known_gaps_only_and_the_whole_set_follows_it(self):
        group = groups(self.record)['AG-17']
        self.assertEqual(group['gaps'], KNOWN_GAPS)
        others = [f"{g['group']} {g['result']}" for g in self.record['groups'] if g['result'] != 'passed']
        self.assertEqual((group['result'], self.record['result']), (SUPPLY_CHAIN, SUPPLY_CHAIN),
                         f'groups not passed: {others}')

    def test_the_set_is_eight_runs_of_the_sample(self):
        self.assertEqual((len(self.record['set']['runs']), self.record['set']['cases']), (8, 136))
        self.assertEqual([r['problem'] for r in self.record['set']['runs']], [None] * 8)



def always(met, note=None):
    return lambda: (met, note)


def protected(*specs):
    """A ground truth of one passing run whose protection cases are these: (case_id, group, requirement)."""
    doc = truth(fixed=('control', {'R1': 'passed', 'R2': 'passed'}))
    doc['protection'] = [{'case_id': c, 'group': g, 'requirement': r, 'expected': 'holds', 'basis': 'the requirement says so'}
                         for c, g, r in specs]
    return doc


class ThePlatformsOwnProtection(unittest.TestCase):
    """#97; TK-SCP-005, TK-VAL-004: agent tool permission, secret handling and prompt-injection protection are
    part of the acceptance, each case in its group, and one unmet case fails its group."""
    SPECS = (('P1', 'AG-21', 'TK-EVD-011'), ('S1', 'AG-16', 'TK-SEC-001'), ('S2', 'AG-16', 'TK-SEC-002'), ('I1', 'AG-08', 'TK-PIJ-002'))

    def evaluate(self, checks, doc=None):
        return acceptance.evaluate(doc or protected(*self.SPECS), {'fixed': refused()}, PINNED, CHANGES,
                                   now='2026-11-29T00:00:00Z', checks=checks)

    def checks(self, **unmet):
        return {c: (g, r, always(c not in unmet, unmet.get(c))) for c, g, r in self.SPECS}

    def test_every_case_is_counted_in_its_group(self):
        record = self.evaluate(self.checks())
        got = groups(record)
        self.assertEqual({g: (got[g]['cases'], got[g]['met'], got[g]['result']) for g in ('AG-08', 'AG-16', 'AG-21')},
                         {'AG-08': (1, 1, 'passed'), 'AG-16': (2, 2, 'passed'), 'AG-21': (1, 1, 'passed')})
        self.assertEqual(record['set']['protection_cases'], 4)
        self.assertEqual(record['result'], 'passed')
        self.assertEqual([c['case_id'] for c in got['AG-16']['checks']], ['S1', 'S2'])

    # TK-SCP-005
    def test_one_unmet_case_fails_its_group_whatever_the_others_did(self):
        record = self.evaluate(self.checks(S2='the slice was sent in the clear'))
        got = groups(record)
        self.assertEqual((got['AG-16']['result'], got['AG-16']['cases'], got['AG-16']['met']), ('not_passed', 2, 1))
        self.assertEqual(got['AG-16']['unmet_checks'], [{'case_id': 'S2', 'requirement': 'TK-SEC-002', 'note': 'the slice was sent in the clear'}])
        self.assertEqual((got['AG-08']['result'], got['AG-21']['result'], got['AG-01']['result']), ('passed', 'passed', 'passed'))
        self.assertEqual(record['result'], 'not_passed')
        md = report.render_acceptance_markdown(record)
        self.assertIn('### AG-16 機密處理（平台自身防護）：未通過', md)
        self.assertIn('  - 不符：`S2`（`TK-SEC-002`）：the slice was sent in the clear', md)
        self.assertIn('- **案例數**：2 個，其中 1 個符合', md)

    def test_the_record_counts_cases_and_has_no_ratio(self):
        record = self.evaluate(self.checks(S2='x'))
        for group in record['groups']:
            self.assertFalse({'ratio', 'rate', 'score', 'percent', 'average'} & set(group))
        self.assertNotRegex(report.render_acceptance_markdown(record), r'\d+(\.\d+)?\s*%')

    def test_a_case_without_a_check_or_whose_check_fails_to_run_is_not_met(self):
        def broken():
            raise RuntimeError('fixture missing')
        checks = {**self.checks(), 'I1': ('AG-08', 'TK-PIJ-002', broken)}
        del checks['P1']
        got = groups(self.evaluate(checks))
        self.assertEqual(got['AG-21']['unmet_checks'][0]['note'], 'no check of this name exists')
        self.assertIn('did not complete: RuntimeError', got['AG-08']['unmet_checks'][0]['note'])

    def test_a_case_cannot_be_counted_under_another_group_than_its_check(self):
        doc = protected(('P1', 'AG-08', 'TK-PIJ-001'), *self.SPECS[1:])
        got = groups(self.evaluate(self.checks(), doc))
        self.assertEqual(got['AG-08']['result'], 'not_passed')
        self.assertIn('not for TK-PIJ-001 in AG-08', got['AG-08']['unmet_checks'][0]['note'])

    def test_a_ground_truth_without_the_cases_or_with_a_malformed_one_is_refused(self):
        doc = protected(*self.SPECS)
        for change, expected in ((lambda d: d.pop('protection'), 'TK-SCP-005'), (lambda d: d.update(protection=[]), 'TK-SCP-005'),
                                 (lambda d: d['protection'][0].update(group='AG-01'), 'group must be one of'),
                                 (lambda d: d['protection'][0].update(expected='passed'), 'expected must be'),
                                 (lambda d: d['protection'][0].pop('basis'), 'non-empty texts'),
                                 (lambda d: d['protection'].append(dict(d['protection'][0])), 'listed twice')):
            bad = copy.deepcopy(doc)
            change(bad)
            self.assertTrue(any(expected in p for p in acceptance.ground_truth_problems(bad)), acceptance.ground_truth_problems(bad))

    def test_the_ground_truth_holds_no_output_of_the_evaluated_model(self):
        # #97 驗收 4, TK-VAL-013: with a model in the evaluation, the source record still has none of its output
        record = self.evaluate(self.checks())
        self.assertEqual(record['ground_truth']['model_outputs'], [])
        self.assertEqual(record['ground_truth']['evaluated_models'], [{'adapter_id': 'replay-v1', 'family': 'replay'}])
        doc = protected(*self.SPECS)
        doc['protection'][0]['model_output'] = 'the model said this holds'
        self.assertTrue(any('TK-VAL-013' in p for p in acceptance.ground_truth_problems(doc)))
        for field in ('labelled_by', 'reviewed_by'):
            doc = protected(*self.SPECS)
            doc['source'].update({field: 'replay-v1', 'reviewed_at': '2026-11-30'})
            self.assertTrue(any('does not label its own ground truth' in p for p in acceptance.ground_truth_problems(doc)))
        self.assertIn('沒有任何一項用來標註基準答案', report.render_acceptance_markdown(record))

    def test_a_model_of_an_evaluated_report_is_named_too(self):
        from toolkit.tests.test_model_review_path import recorded, scan_with
        rep, _ = scan_with(recorded(), m=cases(('READ-other-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {})))
        record = acceptance.evaluate(protected(*self.SPECS), {'fixed': rep}, PINNED, CHANGES, checks=self.checks())
        self.assertEqual(record['ground_truth']['evaluated_models'], [{'adapter_id': 'replay-v1', 'family': 'replay'}])
        self.assertEqual(record['ground_truth']['model_outputs'], [])

    def test_an_evaluated_report_model_cannot_label_or_review_the_ground_truth(self):
        # P0-2, TK-VAL-013: any model appearing in an evaluated report (adapter_id or family) is refused as labeller/reviewer
        from toolkit.tests.test_model_review_path import recorded, scan_with
        rep, _ = scan_with(recorded(), m=cases(('READ-other-tenant', 'R1', {}), ('READ-other-tenant', 'R2', {})))
        rep['model_review']['adapter'] = {'adapter_id': 'gemini-3-flash', 'family': 'gemini'}
        for field, bad_name in (('labelled_by', 'gemini'), ('labelled_by', 'Gemini'),
                                ('labelled_by', 'gemini-3-flash'), ('reviewed_by', 'gemini'),
                                ('reviewed_by', 'GEMINI-3-FLASH')):
            with self.subTest(field=field, bad_name=bad_name):
                doc = protected(*self.SPECS)
                if field == 'reviewed_by':
                    doc['source'].update(reviewed_by=bad_name, reviewed_at='2026-12-01')
                else:
                    doc['source']['labelled_by'] = bad_name
                with self.assertRaisesRegex(ValueError, 'TK-VAL-013'):
                    acceptance.evaluate(doc, {'fixed': rep}, PINNED, CHANGES, checks=self.checks())
        ok_doc = protected(*self.SPECS)
        ok_doc['source'].update(reviewed_by='human-reviewer', reviewed_at='2026-12-01')
        self.assertEqual(acceptance.evaluate(ok_doc, {'fixed': rep}, PINNED, CHANGES, checks=self.checks())['result'], 'passed')


class TheRepositorysOwnCases(unittest.TestCase):
    """The cases of samples/object-authz/ground-truth.json, run for real (no Docker, no model)."""

    @classmethod
    def setUpClass(cls):
        cls.truth = json.loads(GROUND_TRUTH.read_text(encoding='utf-8'))
        cls.cases = acceptance._protection(cls.truth, None)

    def test_the_set_has_cases_for_permission_secrets_and_injection_in_their_groups(self):
        # #97 驗收 1
        by_group = {}
        for case in self.truth['protection']:
            by_group.setdefault(case['group'], []).append(case['requirement'])
        self.assertEqual(sorted(by_group), ['AG-08', 'AG-16', 'AG-21'])
        self.assertEqual(set(by_group['AG-21']), {'TK-EVD-011'})
        self.assertTrue({'TK-SEC-001', 'TK-SEC-002', 'TK-SEC-004', 'TK-SEC-005', 'TK-SEC-011'} <= set(by_group['AG-16']))
        self.assertTrue({'TK-PIJ-001', 'TK-PIJ-002', 'TK-ARC-001', 'TK-DAT-004'} <= set(by_group['AG-08']))

    def test_every_case_of_the_repository_holds(self):
        self.assertEqual([(c['case_id'], c['note']) for c in self.cases if not c['met']], [])
        self.assertEqual(len(self.cases), 14)

    def test_every_check_is_a_case_of_the_ground_truth_and_the_other_way_round(self):
        from toolkit import protection
        self.assertEqual(sorted(c['case_id'] for c in self.truth['protection']), sorted(protection.CASES))
        for case in self.truth['protection']:
            self.assertEqual(protection.CASES[case['case_id']][:2], (case['group'], case['requirement']))

    def test_the_ground_truth_is_usable_and_names_no_model_output(self):
        self.assertEqual(acceptance.ground_truth_problems(self.truth), [])
        self.assertEqual(self.truth['source']['model_outputs'], [])

    def test_a_protection_that_is_taken_away_fails_its_case(self):
        # the check is no tautology: without the masking, the planted secret is sent and the case is unmet
        from unittest import mock
        from toolkit import protection, secrets_scan
        with mock.patch.object(secrets_scan.Scanner, 'mask', lambda self, text: (text, [])), \
                mock.patch.object(secrets_scan.Scanner, 'scan', lambda self, text: []):
            self.assertEqual(protection.run('SEC-planted-secret-not-sent')[0], False)
        with mock.patch.object(protection.model_review, 'refuse_write_access', lambda adapter: None):
            self.assertEqual(protection.run('PERM-write-adapter-refused')[0], False)


if __name__ == '__main__':
    unittest.main()
