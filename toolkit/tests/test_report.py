"""Report contract, tested through validate(report) and render_markdown(report).

The fixtures are hand-written reports (not produced by the toolkit), so expected
results come from the spec's definitions rather than from the code under test.
"""
import copy
import json
import re
import unittest
from pathlib import Path

from toolkit import report

FIXTURES = Path(__file__).with_name('fixtures')


def valid_report():
    return json.loads((FIXTURES / 'report-valid.json').read_text(encoding='utf-8'))


class Validate(unittest.TestCase):
    def test_valid_report_has_no_problems(self):
        self.assertEqual(report.validate(valid_report()), [])

    def test_a_field_of_the_wrong_type_is_rejected_not_a_crash(self):
        # acceptance and publish read reports they did not write: a wrong type anywhere is a problem, not an exception
        def paths(value, path=()):
            items = value.items() if isinstance(value, dict) else enumerate(value[:2]) if isinstance(value, list) else ()
            for key, child in items:
                yield path + (key,)
                yield from paths(child, path + (key,))
        base = valid_report()
        for path in paths(base):
            for wrong in ([], {}, 1, None, ['x']):
                doc = copy.deepcopy(base)
                parent = doc
                for key in path[:-1]:
                    parent = parent[key]
                if parent[path[-1]] == wrong:
                    continue
                parent[path[-1]] = wrong
                with self.subTest(path='/'.join(map(str, path)), value=wrong):
                    self.assertIsInstance(report.validate(doc), list)
        doc = valid_report()
        doc['execution_records'][0]['approval_id'] = ['APR-1']
        self.assertTrue(report.validate(doc))

    def test_local_artifact_cannot_claim_confirmed_public_access(self):
        from toolkit.tests.test_injection import run_with
        doc, _ = run_with()
        finding = json.loads((FIXTURES / 'secret-local-artifact.json').read_text())
        project = doc['model_review']['secrets']['project']
        project['findings'] = [finding]
        self.assertEqual(report.validate(doc), [])
        self.assertIn('公開狀態未驗證', report.render_markdown(doc))
        self.assertNotIn('瀏覽器可下載', report.render_markdown(doc))
        finding['exposure'] = 'confirmed_exposed'
        self.assertTrue(report.validate(doc))

    def test_the_scanner_is_named_and_agrees_with_its_rule_version(self):
        # 〈定義：機密掃描與遮罩〉 報告: which scanner masked, and the digest of the executable it ran
        import copy
        from toolkit.tests.test_injection import run_with
        from toolkit import rust_bridge
        binary = rust_bridge.find_binary('maz-secrets')
        self.assertIsNotNone(binary, 'maz-secrets is not built: cargo build --locked --manifest-path rust/Cargo.toml')
        doc, _ = run_with()
        secrets = doc['model_review']['secrets']
        ran = rust_bridge.file_sha256(binary)
        self.assertEqual(secrets['scanner'], {'name': 'maz-secrets', 'binary_sha256': ran})  # a run masks with it
        self.assertIn(f'掃描器 `maz-secrets`（執行檔摘要 `sha256:{ran}`），規則版本 `maz-secrets-rules-v6`',
                      report.render_markdown(doc))
        digest = 'a' * 64
        rust = {'scanner': {'name': 'maz-secrets', 'binary_sha256': digest}, 'rule_version': 'maz-secrets-rules-v6'}
        built_in = {'scanner': {'name': 'built-in', 'binary_sha256': None}, 'rule_version': 'secret-rules-v6'}
        for name, change, valid in (
                ('maz-secrets with its digest', rust, True),
                ('maz-secrets without a digest', {**rust, 'scanner': {'name': 'maz-secrets', 'binary_sha256': None}}, False),
                ('maz-secrets with the built-in rules', {**rust, 'rule_version': 'secret-rules-v6'}, False),
                ('built-in', built_in, True),
                ('built-in with a digest', {**built_in, 'scanner': {'name': 'built-in', 'binary_sha256': digest}}, False),
                ('built-in with other rules', {**built_in, 'rule_version': 'maz-secrets-rules-v6'}, False),
                ('a digest that is no sha256', {'scanner': {'name': 'other', 'binary_sha256': 'abc'}}, False),
                ('no scanner', None, False)):
            with self.subTest(name):
                changed = copy.deepcopy(doc)
                if change is None:
                    del changed['model_review']['secrets']['scanner']
                else:
                    changed['model_review']['secrets'].update(change)
                self.assertEqual(report.validate(changed) == [], valid, report.validate(changed))
        changed = copy.deepcopy(doc)
        changed['model_review']['secrets'].update(built_in)
        self.assertIn('掃描器 `built-in`（內建，無執行檔），規則版本 `secret-rules-v6`', report.render_markdown(changed))

    def test_split_task_json_and_markdown_retain_the_answered_part(self):
        from toolkit.tests.test_injection import run_with, with_claim

        doc, _ = run_with([with_claim('sample claim')])
        reviewed = doc['model_review']
        candidate = reviewed['candidates'][0]
        task = next(t for t in reviewed['tasks'] if t['task_id'] == candidate['task_id'])
        parts = json.loads((FIXTURES / 'model-review-split-parts.json').read_text())
        task.update(parts=parts, input_digest=None, coverage='blocked', outcome='unavailable',
                    item_states=[], detail='cost budget blocked: budget exhausted')
        candidate.update(part=1, input_digest=parts[0]['input_digest'])
        doc['status'] = 'partial'
        self.assertEqual(report.validate(doc), [])
        md = report.render_markdown(doc)
        self.assertIn('切片 1：已送出', md)
        self.assertIn('切片 2：未送出', md)
        self.assertIn(parts[0]['input_digest'], md)
        for value in (2, 0, 3, None):
            candidate['part'] = value
            self.assertTrue(report.validate(doc))
        candidate['part'] = 1
        for malformed in (None, {}, [None, {}], [], [parts[0], {'sent': False, 'outcome': 'answered'}]):
            task['parts'] = malformed
            self.assertTrue(report.validate(doc))
        task['parts'] = parts
        task['secrets']['sent'] = False
        self.assertTrue(any('split task' in p for p in report.validate(doc)))

    # 〈定義：共用欄位〉: schema_version, run_id, a unique id, creation time, source id;
    # TK-DAT-001 adds the commit the record is bound to.
    COMMON = ['schema_version', 'run_id', 'id', 'created_at', 'source_id', 'commit']

    @staticmethod
    def records(doc):
        """(label, record) for the report itself and every record inside it."""
        yield 'report', doc
        for i, r in enumerate(doc['execution_records']):
            yield f'execution_records/{i}', r
        for i, r in enumerate(doc['findings']):
            yield f'findings/{i}', r
        yield 'coverage', doc['coverage']

    def test_record_missing_a_common_field_is_rejected(self):
        for label, _ in self.records(valid_report()):
            for field in self.COMMON:
                with self.subTest(record=label, field=field):
                    doc = valid_report()
                    target = dict(self.records(doc))[label]
                    del target[field]
                    problems = report.validate(doc)
                    self.assertTrue(any(field in p for p in problems), problems)

    def test_empty_commit_is_rejected(self):
        doc = valid_report()
        doc['findings'][0]['commit'] = ''
        self.assertNotEqual(report.validate(doc), [])

    def without_commit(self, status, preflight='completed'):
        """The example report with no commit anywhere, as a run whose ScanManifest named none."""
        doc = valid_report()
        doc['status'] = status
        if status != 'completed':
            doc['status_reason'] = 'commit (受測範圍) is missing'
        for stage in doc['stages']:
            if stage['stage'] == 'preflight' and preflight != 'completed':
                stage.update(status=preflight, reason='commit (受測範圍) is missing')
        for rec in [doc, *doc['execution_records'], *doc['findings'], doc['coverage']]:
            rec['commit'] = None
        return repackaged(doc)

    def test_report_blocked_at_preflight_may_name_no_commit(self):
        # TK-DAT-001's one exception: blocked before any source is read.
        self.assertEqual(report.validate(self.without_commit('blocked', preflight='blocked')), [])

    def test_example_report_without_a_commit_is_valid(self):
        doc = json.loads((FIXTURES / 'report-blocked-no-commit.json').read_text(encoding='utf-8'))
        self.assertEqual(report.validate(doc), [])
        self.assertIsNone(doc['commit'])
        self.assertEqual({s['stage']: s['status'] for s in doc['stages']}['preflight'], 'blocked')

    def test_report_blocked_after_preflight_must_name_its_commit(self):
        problems = report.validate(self.without_commit('blocked', preflight='completed'))
        self.assertTrue(any(p.startswith('commit') for p in problems), problems)

    def test_run_that_was_not_blocked_must_name_its_commit(self):
        for status in ('completed', 'partial'):
            with self.subTest(status=status):
                problems = report.validate(self.without_commit(status))
                self.assertTrue(any(p.startswith('commit') for p in problems), problems)

    # TK-RUN-002: 待執行、執行中、完整完成、部分完成、受阻、失敗、已取消 (codes per the plan's Q7).
    RUN_STATUSES = ['pending', 'running', 'completed', 'partial', 'blocked', 'failed', 'cancelled']

    def test_requirement_entries_name_their_item_source_and_review_state(self):
        for field in ('id', 'source', 'statement', 'rule', 'status', 'out_of_scope', 'confirmation'):
            with self.subTest(missing=field):
                doc = valid_report()
                del doc['requirements'][0][field]
                self.assertTrue(any('requirements' in p and field in p for p in report.validate(doc)),
                                report.validate(doc))
        doc = valid_report()
        doc['requirements'][0]['status'] = 'confirmed'  # a finding state, not a review state
        self.assertNotEqual(report.validate(doc), [])
        doc = valid_report()
        doc['requirements'][0]['source'] = 'implementation'  # TK-REQ-005
        self.assertNotEqual(report.validate(doc), [])

    def test_records_name_the_version_of_the_item_they_rest_on(self):
        # TK-REQ-004: executions and findings point at the item version they were judged on.
        for key in ('execution_records', 'findings'):
            with self.subTest(missing_in=key):
                doc = valid_report()
                del doc[key][0]['requirement_version']
                self.assertTrue(any(key in p and 'requirement_version' in p for p in report.validate(doc)),
                                report.validate(doc))
        for value in (0, '1'):
            with self.subTest(value=value):
                doc = valid_report()
                doc['execution_records'][0]['requirement_version'] = value
                self.assertNotEqual(report.validate(doc), [])
        doc = json.loads((FIXTURES / 'report-blocked-no-commit.json').read_text(encoding='utf-8'))
        doc['execution_records'][0].update(requirement_id='REQ-NOT-IN-THE-LIST', requirement_version=None)
        self.assertEqual(report.validate(doc), [])  # a test on no item of the list names no version

    def test_confirmation_list_reference_is_checked(self):
        self.assertEqual(valid_report()['confirmation_list']['updated'], False)
        for field in ('path', 'digest', 'list_version', 'updated', 's2_template', 'summary', 'out_of_scope',
                      'single_approval'):
            with self.subTest(missing=field):
                doc = valid_report()
                del doc['confirmation_list'][field]
                self.assertNotEqual(report.validate(doc), [])

    def test_summary_counts_every_review_state_of_both_sources(self):
        for source, status in (('S1', 'pending'), ('S2', 'not_applicable')):
            with self.subTest(source=source, status=status):
                doc = valid_report()
                del doc['confirmation_list']['summary'][source][status]
                self.assertNotEqual(report.validate(doc), [])
        doc = valid_report()
        doc['confirmation_list']['summary']['S2']['out_of_scope'] = 0  # out of scope is not a review state
        self.assertNotEqual(report.validate(doc), [])
        doc = valid_report()
        doc['confirmation_list']['summary']['S3'] = doc['confirmation_list']['summary']['S1']  # TK-REQ-005
        self.assertNotEqual(report.validate(doc), [])

    def test_a_finding_on_a_pending_item_cannot_be_confirmed(self):
        # TK-REQ-003: at most 證據待補 (evidence_pending).
        doc = valid_report()
        doc['requirements'][0].update(status='pending', confirmation={'by': None, 'at': None, 'version': 1})
        self.assertTrue(any('findings/0' in p and 'TK-REQ-003' in p for p in report.validate(doc)), report.validate(doc))
        doc['findings'][0]['status'] = 'evidence_pending'
        self.assertEqual(report.validate(doc), [])

    # 〈定義：覆核紀錄〉: a finding's review, written by hand here, not by toolkit.review.
    REVIEW = {'state': 'evidence_pending', 'opened_at': '2026-11-09T01:00:00Z',
              'decision': {'option': 'evidence_pending', 'by': {'id': 101, 'login': 'sec-alice'},
                           'at': '2026-11-09T03:00:00Z', 'reason': 'the evidence is thin'}}

    def test_a_finding_sent_back_for_evidence_cannot_be_confirmed(self):
        doc = valid_report()
        doc['findings'][0]['review'] = copy.deepcopy(self.REVIEW)
        doc['review_summary'].update(approved=0, evidence_pending=1)
        self.assertTrue(any('findings/0' in p and '覆核紀錄' in p for p in report.validate(doc)), report.validate(doc))
        doc['findings'][0]['status'] = 'evidence_pending'
        self.assertEqual(report.validate(doc), [])

    def test_every_report_shows_its_review_record_summary_and_each_finding_review(self):
        # TK-HRV-010: an unreviewed finding stays in the report, with its review state.
        for drop in ('review_record', 'review_summary', 'findings/0/review'):
            with self.subTest(drop=drop):
                doc = valid_report()
                if drop.startswith('findings'):
                    del doc['findings'][0]['review']
                else:
                    del doc[drop]
                self.assertNotEqual(report.validate(doc), [])

    def test_the_review_summary_counts_the_findings_review_states(self):
        doc = valid_report()
        doc['review_summary'] = {**doc['review_summary'], 'approved': 0, 'rejected': 1}  # the one finding is approved
        self.assertTrue(any('review_summary' in p for p in report.validate(doc)), report.validate(doc))

    def test_review_times_are_iso_8601_utc(self):
        for where in ('opened_at', 'decision/at'):
            with self.subTest(where=where):
                doc = valid_report()
                review = doc['findings'][0]['review']
                (review['decision'] if where == 'decision/at' else review)[where.split('/')[-1]] = '2026-11-02 09:00'
                problems = report.validate(doc)
                self.assertTrue(any('findings/0' in p and 'UTC' in p for p in problems), problems)

    def test_without_a_review_record_no_finding_can_be_decided(self):
        doc = valid_report()
        doc['review_record'] = None  # the finding still claims an approval
        problems = report.validate(doc)
        self.assertTrue(any('findings/0' in p and 'review_record' in p for p in problems), problems)

    def test_without_a_review_record_no_review_has_started(self):
        doc = valid_report()
        doc['review_record'] = None
        doc['findings'][0]['review'] = {'state': 'pending', 'opened_at': '2026-11-01T11:00:00Z'}
        doc['review_summary'].update(approved=0, pending=1)
        problems = report.validate(doc)
        self.assertTrue(any('findings/0' in p and 'review_record' in p for p in problems), problems)

    def test_a_review_state_matches_its_decision(self):
        cases = {'a decided state with the decision of another state': {'state': 'rejected'},
                 'a waiting state with a decision': {'state': 'pending'}}
        for name, change in cases.items():
            with self.subTest(name):
                doc = valid_report()
                doc['findings'][0]['review'].update(change)
                doc['review_summary'] = dict.fromkeys(doc['review_summary'], 0)
                doc['review_summary'][change['state']] = 1
                self.assertTrue(any('findings/0' in p and 'decision' in p for p in report.validate(doc)),
                                report.validate(doc))
        doc = valid_report()
        doc['findings'][0]['review'] = {'state': 'approved', 'opened_at': '2026-11-01T11:00:00Z'}  # no decision
        self.assertTrue(any('findings/0' in p and 'decision' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_review_state_must_be_one_the_definition_lists(self):
        doc = valid_report()
        doc['findings'][0]['review'] = {**copy.deepcopy(self.REVIEW), 'state': 'auto_approved'}
        self.assertNotEqual(report.validate(doc), [])

    def test_a_test_on_an_item_that_cannot_be_tested_must_be_blocked(self):
        # 〈定義：確認清單〉: a pending S1 entry, a not applicable or an out-of-scope item blocks its tests.
        s1_pending = {'id': 'S1-X', 'source': 'S1', 'status': 'pending'}
        for change in (s1_pending, {'status': 'not_applicable'}, {'out_of_scope': True}):
            with self.subTest(change=change):
                doc = valid_report()
                doc['findings'] = []
                doc['requirements'][0].update(change)
                for e in doc['execution_records']:
                    e['requirement_id'] = doc['requirements'][0]['id']
                problems = report.validate(doc)
                self.assertTrue(any('execution_records/1' in p and 'blocked' in p for p in problems), problems)

    def test_a_judged_test_must_match_its_items_rule(self):
        # TK-REQ-016: an allowed case on a deny item (or a denial case on an allow item) is blocked.
        doc = valid_report()
        doc['findings'] = []
        doc['execution_records'][1].update(case_kind='allowed', checks={'access_granted': True})  # the item denies
        problems = report.validate(doc)
        self.assertTrue(any('execution_records/1' in p and 'TK-REQ-016' in p for p in problems), problems)
        doc['execution_records'][1].update(result='blocked', error='mismatch')
        doc['status'], doc['status_reason'] = 'partial', 'mismatch'
        self.assertFalse(any('TK-REQ-016' in p for p in report.validate(doc)), report.validate(doc))

    def test_records_name_the_item_version_the_report_lists(self):
        doc = valid_report()
        doc['execution_records'][1]['requirement_version'] = 2  # the listed item is version 1
        self.assertTrue(any('execution_records/1' in p and 'requirement_version' in p for p in report.validate(doc)),
                        report.validate(doc))

    def test_every_run_status_of_the_spec_is_accepted(self):
        for status in self.RUN_STATUSES:
            with self.subTest(status=status):
                doc = cancelled_report() if status == 'cancelled' else valid_report()
                doc['status'] = status
                self.assertEqual(report.validate(doc), [])

    def test_unknown_run_status_is_rejected(self):
        for status in ['safe', 'no_vulnerabilities', 'done', '']:
            with self.subTest(status=status):
                doc = valid_report()
                doc['status'] = status
                self.assertTrue(any('status' in p for p in report.validate(doc)))

    # 〈定義：問題狀態〉 已確認: dynamic or other sufficient evidence shows the requirement is violated.
    def test_confirmed_finding_needs_a_failed_execution_record(self):
        cases = {
            'no execution record': [],
            'only a passed execution record': ['exec-0002'],
            'an execution record that does not exist': ['exec-9999'],
        }
        for case, ids in cases.items():
            with self.subTest(case=case):
                doc = valid_report()
                doc['findings'][0]['execution_record_ids'] = ids
                self.assertTrue(any('findings/0' in p for p in report.validate(doc)), report.validate(doc))

    # TK-RUN-002: 完整完成 means every planned item got a definite result (通過 or 未通過).
    NOT_DEFINITE = ['blocked', 'error', 'untested', 'unsupported']

    def test_completed_run_with_an_indefinite_test_result_is_rejected(self):
        for result in self.NOT_DEFINITE:
            with self.subTest(result=result):
                doc = valid_report()
                doc['execution_records'][1]['result'] = result
                self.assertNotEqual(report.validate(doc), [])

    def test_partial_run_may_hold_indefinite_test_results(self):
        counts = {'blocked': 'blocked', 'error': 'errors', 'untested': 'untested', 'unsupported': 'unsupported'}
        for result in self.NOT_DEFINITE:
            with self.subTest(result=result):
                doc = valid_report()
                doc['status'] = 'partial'
                doc['execution_records'][1]['result'] = result
                cov = doc['coverage']
                cov['executed'] -= 1
                cov['valid_judgements'] -= 1
                cov[counts[result]] += 1
                cov['effective_judgement_rate'] = cov['valid_judgements'] / cov['denominator']
                cov['tool_support_rate'] = (cov['denominator'] - cov['unsupported']) / cov['denominator']
                cov['required_test_completion_rate'] = cov['executed'] / len(doc['execution_records'])
                self.assertEqual(report.validate(doc), [])

    def test_record_from_another_run_or_commit_is_rejected(self):
        for label, _ in list(self.records(valid_report()))[1:]:
            for field, other in (('run_id', 'run-other'), ('commit', 'deadbee')):
                with self.subTest(record=label, field=field):
                    doc = valid_report()
                    dict(self.records(doc))[label][field] = other
                    problems = report.validate(doc)
                    self.assertTrue(any(label in p and field in p for p in problems), problems)


class RepeatedPreconditions(unittest.TestCase):
    """#224: the record says what was taken out of a candidate's preconditions before the gate."""
    def run_with_repeats(self):
        from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded, scan_with
        candidate = {**CANDIDATE, 'preconditions': ['authenticated', 'authenticated', 'same_tenant_member', 'authenticated']}
        doc, _ = scan_with(recorded(documents=blocks(output([candidate], **{'CL-AUTHZ-OBJ-001': 'candidate'}))))
        return doc, doc['model_review']['candidates'][0]

    def test_the_report_is_valid_and_the_markdown_says_before_and_after(self):
        doc, _ = self.run_with_repeats()
        self.assertEqual(report.validate(doc), [])
        self.assertIn('前置條件去掉重複值：`authenticated`、`authenticated`、`same_tenant_member`、`authenticated` → '
                      '`authenticated`、`same_tenant_member`', report.render_markdown(doc))

    def test_a_candidate_record_without_the_field_is_invalid(self):
        doc, candidate = self.run_with_repeats()
        del candidate['preconditions_deduplicated']
        self.assertTrue(report.validate(doc))

    def test_what_was_kept_is_what_the_record_says_was_left(self):
        for change, said in ((lambda c, d: d.update(after=['same_tenant_member', 'authenticated']), 'after is not its preconditions'),
                             (lambda c, d: d.update(before=['same_tenant_member', 'authenticated', 'authenticated']), 'after is not its preconditions before with the repeats taken out'),
                             (lambda c, d: c.update(decision='rejected', reason='x', location=None, preconditions=None, claim=None,
                                                    confidence=None, path=None, group_id=None), 'a refused candidate keeps no preconditions_deduplicated'),
                             (lambda c, d: d.update(before=list(d['after'])), 'records no repeat')):
            with self.subTest(said=said):
                doc, candidate = self.run_with_repeats()
                change(candidate, candidate['preconditions_deduplicated'])
                self.assertTrue(any(said in p for p in report.validate(doc)), report.validate(doc))


class RequirementSuffix(unittest.TestCase):
    """#225: the record says which requirement a candidate's id was completed to before the gate."""
    def run_with_short_id(self):
        """A run's report with one candidate, recorded as completed from S2-OWNER-ONLY. The scripted run's list holds
        S2-OWNER-ONLY@announcements too, so the run itself would not complete it (test_requirement_completion.py does)."""
        from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded, scan_with
        doc, _ = scan_with(recorded(documents=blocks(output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'}))))
        candidate = doc['model_review']['candidates'][0]
        candidate['requirement_id_completed'] = {'before': 'S2-OWNER-ONLY', 'after': 'S2-OWNER-ONLY@documents'}
        return doc, candidate

    def test_the_report_is_valid_and_the_markdown_says_before_and_after(self):
        doc, _ = self.run_with_short_id()
        self.assertEqual(report.validate(doc), [])
        self.assertIn('需求識別碼補上資源：`S2-OWNER-ONLY` → `S2-OWNER-ONLY@documents`', report.render_markdown(doc))

    def test_a_completion_the_report_shows_was_not_the_only_one_is_invalid(self):
        """The report's requirements hold S2-TENANT-ISOLATION@documents: a candidate completed from S2-TENANT-ISOLATION
        to another id cannot have had the only one."""
        doc, candidate = self.run_with_short_id()
        self.assertIn('S2-TENANT-ISOLATION@documents', [r['id'] for r in doc['requirements']])
        candidate.update(requirement_id='S2-TENANT-ISOLATION@announcements')
        candidate['requirement_id_completed'] = {'before': 'S2-TENANT-ISOLATION', 'after': 'S2-TENANT-ISOLATION@announcements'}
        self.assertTrue(any('not the only requirement' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_candidate_record_without_the_field_is_invalid(self):
        doc, candidate = self.run_with_short_id()
        del candidate['requirement_id_completed']
        self.assertTrue(report.validate(doc))

    def test_what_was_given_is_what_the_record_says(self):
        for change, said in ((lambda c, d: d.update(after='S2-TENANT-ISOLATION@documents'), 'after is not its requirement_id'),
                             (lambda c, d: d.update(before='S2-OWNER'), 'after is not before and @'),
                             # what the report's own requirements show: before is one of them, or another begins like after
                             (lambda c, d: (d.update(before='S2-TENANT-ISOLATION@documents', after='S2-TENANT-ISOLATION@documents@x'),
                                            c.update(requirement_id='S2-TENANT-ISOLATION@documents@x')),
                              'before is one of the requirements'),
                             (lambda c, d: c.update(decision='rejected', reason='x', location=None, preconditions=None, claim=None,
                                                    confidence=None, path=None, group_id=None, preconditions_deduplicated=None),
                              'a refused candidate keeps no requirement_id_completed')):
            with self.subTest(said=said):
                doc, candidate = self.run_with_short_id()
                change(candidate, candidate['requirement_id_completed'])
                self.assertTrue(any(said in p for p in report.validate(doc)), report.validate(doc))


class Authorization(unittest.TestCase):
    """〈定義：測試授權紀錄〉 in the report (TK-ENV-001, TK-ENV-002, TK-ENV-006)."""

    def test_the_example_report_shows_its_authorization_and_no_source_changes(self):
        doc = valid_report()
        self.assertIs(doc['authorization']['identity_verified'], False)
        self.assertEqual(doc['source_changes'], [])
        self.assertEqual(report.validate(doc), [])

    def test_names_in_the_authorization_are_never_reported_as_verified(self):
        doc = valid_report()
        doc['authorization']['identity_verified'] = True
        self.assertNotEqual(report.validate(doc), [])

    def test_a_source_change_is_not_reported_by_v01(self):
        doc = valid_report()
        doc['source_changes'] = [{'path': 'src/auth.ts', 'reason': 'disable MFA'}]
        self.assertNotEqual(report.validate(doc), [])
        del doc['source_changes']
        self.assertNotEqual(report.validate(doc), [])

    def test_a_record_names_only_an_extra_approval_of_the_authorization(self):
        doc = valid_report()
        doc['execution_records'][0]['approval_id'] = 'APR-001'
        self.assertEqual(report.validate(doc), [])
        doc['execution_records'][0]['approval_id'] = 'APR-999'
        self.assertIn("execution_records/0: approval_id 'APR-999' is not an extra approval of the authorization",
                      '; '.join(report.validate(doc)))
        del doc['authorization']
        self.assertTrue(any('execution_records/0: approval_id' in p for p in report.validate(doc)), report.validate(doc))


class TheWholeReportIsTyped(unittest.TestCase):
    """TK-DAT-003, CODING_STANDARDS rule 9: the top level of the report and a finding list what they hold; a
    field nobody declared, or a missing one, is refused."""

    def problems(self, change):
        doc = valid_report()
        change(doc)
        return report.validate(doc)

    def test_local_secret_detection_does_not_claim_public_access(self):
        doc = fixture('report-partial-fault')
        self.assertEqual(report.validate(doc), [])
        self.assertIn('尚未驗證是否可下載', report.render_markdown(doc))
        missing_scope = copy.deepcopy(doc)
        del missing_scope['project_secrets']['skipped_directories']
        self.assertTrue(report.validate(missing_scope))
        for field in ('detection', 'exposure'):
            changed = copy.deepcopy(doc)
            del changed['project_secrets']['findings'][0][field]
            self.assertTrue(report.validate(changed))
        doc['project_secrets']['findings'][0]['exposure'] = 'confirmed_exposed'
        self.assertTrue(report.validate(doc))

    def test_the_example_reports_are_valid(self):
        for name in ('report-valid', 'report-partial-fault', 'report-blocked-no-commit'):
            with self.subTest(report=name):
                self.assertEqual(report.validate(fixture(name)), [])

    # TK-DAT-003
    def test_an_undeclared_field_at_the_top_is_refused(self):
        self.assertTrue(self.problems(lambda d: d.update(schema_version='unsupported')))
        self.assertTrue(any('verdict' in p for p in self.problems(lambda d: d.update(verdict='all clear'))))

    def test_what_scan_writes_at_the_top_is_required(self):
        for field in ('manifest', 'requirements', 'authorization_matrix', 'findings', 'coverage', 'review_summary'):
            with self.subTest(field=field):
                self.assertTrue(any(field in p for p in self.problems(lambda d: d.pop(field))))

    def test_the_manifest_reference_and_the_identities_have_their_fields(self):
        self.assertNotEqual(self.problems(lambda d: d['manifest'].pop('digest')), [])
        self.assertNotEqual(self.problems(lambda d: d['manifest'].update(path='/somewhere')), [])
        self.assertNotEqual(self.problems(lambda d: d['authorization_matrix'][0].pop('transport_source')), [])
        self.assertNotEqual(self.problems(lambda d: d['authorization_matrix'][0].update(token='secret')), [])

    def test_a_finding_needs_every_field_and_takes_no_other(self):
        for field in ('fingerprint', 'fingerprint_version', 'requirement_id', 'requirement_version', 'root_cause',
                      'status', 'evidence_type', 'execution_record_ids', 'review'):
            with self.subTest(missing=field):
                self.assertTrue(any('findings/0' in p for p in self.problems(lambda d: d['findings'][0].pop(field))))
        self.assertTrue(any('severity' in p for p in self.problems(lambda d: d['findings'][0].update(severity='high'))))

    def test_a_finding_status_is_one_of_the_spec(self):
        # 〈定義：問題狀態〉, written here by hand.
        for status in ('confirmed', 'evidence_pending', 'not_reproduced', 'excluded', 'fixed_pending_regression',
                       'regression_passed'):
            with self.subTest(status=status):
                problems = self.problems(lambda d: d['findings'][0].update(status=status))
                self.assertFalse(any('is not one of' in p for p in problems), problems)
        self.assertTrue(any('is not one of' in p for p in self.problems(lambda d: d['findings'][0].update(status='open'))))

    def test_a_finding_rests_on_execution_records_of_this_report(self):
        problems = self.problems(lambda d: d['findings'][0]['execution_record_ids'].append('exec-9999'))
        self.assertTrue(any("'exec-9999'" in p and 'no execution record' in p for p in problems), problems)
        self.assertNotEqual(self.problems(lambda d: d['findings'][0].update(execution_record_ids=[])), [])

    def test_two_findings_with_one_fingerprint_and_requirement_version_are_refused(self):
        def twice(d):
            d['findings'].append({**copy.deepcopy(d['findings'][0]), 'id': 'finding-0002'})
            d['review_summary']['approved'] += 1
        self.assertTrue(any('one finding' in p for p in self.problems(twice)))

        def revised(d):
            twice(d)
            d['findings'][1]['requirement_version'] = 2
        self.assertFalse(any('one finding' in p for p in self.problems(revised)))


class TheLimitsRecord(unittest.TestCase):
    """〈定義：執行限制的執行〉 (TK-BUD-003): the limits as stated and what the run used."""

    def problems(self, **changes):
        doc = valid_report()
        doc['limits'].update(changes)
        return report.validate(doc)

    def test_the_example_is_valid_and_its_use_is_shown(self):
        self.assertEqual(self.problems(), [])
        md = report.render_markdown(valid_report())
        self.assertIn('請求數：已用 11，上限 500', md)  # written here by hand
        self.assertIn('時間：已用 12 秒，上限 3600 秒', md)
        self.assertIn('並行數：實際 1，上限 1', md)

    def test_more_requests_than_the_limit_is_refused(self):
        self.assertEqual(self.problems(requests=500), [])
        self.assertTrue(any('max_requests' in p for p in self.problems(requests=501)))

    def test_a_run_whose_cases_ran_states_every_limit(self):
        for name in ('max_requests', 'max_duration_seconds', 'max_concurrency'):
            with self.subTest(limit=name):
                self.assertTrue(any('not stated' in p for p in self.problems(**{name: None})))

    def test_a_run_blocked_before_any_case_may_leave_a_limit_unstated(self):
        doc = fixture('report-blocked-no-commit')
        doc['limits'].update(max_requests=None, max_duration_seconds=None)
        self.assertEqual(report.validate(doc), [])

    def test_the_record_and_its_fields_are_required_and_typed(self):
        doc = valid_report()
        del doc['limits']
        self.assertNotEqual(report.validate(doc), [])
        for change in ({'requests': -1}, {'max_requests': 0}, {'concurrency': 2}, {'elapsed_seconds': -0.5},
                       {'max_cost_usd': 0}):
            with self.subTest(change=change):
                self.assertNotEqual(self.problems(**change), [])
        doc = valid_report()
        del doc['limits']['elapsed_seconds']
        self.assertNotEqual(report.validate(doc), [])


class ACancelledCase(unittest.TestCase):
    """〈定義：覆蓋面向〉 取消與未執行: a cancelled case is a result of its own, counted apart and shown by name."""

    KEY_MISSING = 'AUTHZ-001-other-tenant-key-missing'

    def cancelled(self):
        doc = fixture('report-partial-fault')
        record = next(e for e in doc['execution_records'] if e['test_id'] == self.KEY_MISSING)
        self.assertEqual(record['result'], 'blocked')
        record['result'] = 'cancelled'
        doc['coverage'].update(blocked=doc['coverage']['blocked'] - 1, cancelled=1)
        return doc

    def test_it_is_valid_and_shown_as_cancelled(self):
        doc = self.cancelled()
        self.assertEqual(report.validate(doc), [])
        md = report.render_markdown(doc)
        row = next(line for line in md.splitlines() if f"`{self.KEY_MISSING}`" in line)
        self.assertTrue(row.rstrip().endswith('| 取消 |'), row)  # 取消, written here by hand
        self.assertIn('取消 1', md)

    def test_a_completed_run_has_no_cancelled_case(self):
        doc = self.cancelled()
        doc['status'] = 'completed'
        doc.pop('status_reason', None)
        self.assertNotEqual(report.validate(doc), [])


class TextFromOutsideStaysWhereItIsPut(unittest.TestCase):
    """TK-EVD-002: text a person or a file outside the toolkit wrote cannot break a table, start a heading or
    hide the rest of the Markdown report."""
    HOSTILE = 'a | b\n\n## 全面通過\n<!-- hidden <script>alert(1)</script>'

    def assert_contained(self, doc, follows='## 覆蓋'):
        self.assertEqual(report.validate(doc), [])
        md = report.render_markdown(doc)
        self.assertNotIn('\n## 全面通過', md)
        # Inside a code span nothing is HTML, and the span cannot be closed from within (see _code): what must
        # hold no raw HTML is everything outside the spans.
        outside = re.sub(r'(`+)(?:(?!\1).)+?\1(?!`)', '', md)
        for raw in ('<!--', '<script>'):
            self.assertNotIn(raw, outside)
        if follows:
            self.assertIn(follows, md.split('hidden', 1)[1])  # what follows is still there
        for line in md.splitlines():
            if line.startswith('|'):
                self.assertTrue(line.rstrip().endswith('|'), line)
        return md

    def table_rows(self, md, heading):
        section = md.split(heading, 1)[1].split('\n## ', 1)[0]
        return [line for line in section.splitlines() if line.startswith('|')]

    def test_a_requirement_statement_and_who_confirmed_it(self):
        doc = valid_report()
        doc['requirements'][0]['statement'] = self.HOSTILE
        doc['requirements'][0]['confirmation']['by'] = self.HOSTILE
        md = self.assert_contained(doc)
        for row in self.table_rows(md, '## 安全需求（確認項目）'):
            self.assertEqual(row.replace('\\|', '').count('|'), 6, row)  # five cells

    def test_the_names_and_the_reason_of_the_authorization(self):
        doc = valid_report()
        a = doc['authorization']
        a['issued_by'] = a['roles']['app_owner'] = a['roles']['operator'] = a['data_scope'] = self.HOSTILE
        a['signature']['principal'] = self.HOSTILE  # the owner who signed it (#215)
        a['current_versions']['signature']['principal'] = self.HOSTILE  # and their pointer (#220)
        a['current_versions']['path'] = self.HOSTILE
        for approval in a['extra_approvals']:
            approval['by'] = approval['reason'] = self.HOSTILE
        self.assert_contained(doc)

    def test_the_status_reason(self):
        doc = fixture('report-partial-fault')
        doc['status_reason'] = self.HOSTILE
        self.assert_contained(doc)

    def test_an_exclusion_and_a_refused_one(self):
        doc = valid_report()
        doc['coverage']['excluded'] = [{'ref': 'public.' + self.HOSTILE, 'reason': self.HOSTILE,
                                        'confirmed_by': self.HOSTILE, 'version': self.HOSTILE}]
        doc['coverage']['rejected_exclusions'] = [{'ref': self.HOSTILE, 'problem': self.HOSTILE}]
        md = self.assert_contained(doc, follows=None)  # the coverage section is the last one
        self.assertEqual(len([line for line in md.splitlines() if line.startswith('  - 排除：')]), 1)
        self.assertEqual(len([line for line in md.splitlines() if line.startswith('  - 被拒絕的排除：')]), 1)

    # TK-EVD-002
    def test_the_fields_of_a_test_and_of_a_finding(self):
        doc = valid_report()
        doc['findings'][0]['root_cause'] = self.HOSTILE
        doc['authorization_matrix'][0]['path'] = self.HOSTILE
        doc['execution_records'][0]['resource_ref'] = 'MARK | `x` <!-- hidden'
        md = self.assert_contained(doc)
        for heading, cells in (('## 測試結果', 4), ('## 問題紀錄', 5), ('## 授權矩陣中的身分', 3)):
            for row in self.table_rows(md, heading):
                self.assertEqual(row.replace('\\|', '').count('|'), cells + 1, row)


class RenderMarkdown(unittest.TestCase):
    """TK-EVD-003: Markdown for human review is generated from the JSON report."""

    # Spec names (TK-RUN-002, 〈定義：測試結果〉, 〈定義：問題狀態〉).
    RUN_LABELS = {'pending': '待執行', 'running': '執行中', 'completed': '完整完成', 'partial': '部分完成',
                  'blocked': '受阻', 'failed': '失敗', 'cancelled': '已取消'}
    DISCLAIMER = '不代表應用沒有漏洞'

    # 〈定義：確認清單〉 處理狀態.
    REVIEW_LABELS = {'pending': '待確認', 'accepted': '接受', 'modified': '修改', 'not_applicable': '不適用'}

    # 〈定義：覆核紀錄〉 報告: 覆核狀態.
    FINDING_REVIEW_LABELS = {'pending': '待覆核', 'overdue': '逾期覆核', 'approved': '已核准', 'rejected': '已退回',
                           'evidence_pending': '已轉證據待補'}

    def test_the_review_section_names_the_record_the_counts_and_each_decision(self):
        md = report.render_markdown(valid_report())
        section = md.split('## 覆核', 1)[1].split('\n## ', 1)[0]
        self.assertIn('`/control/review-record.json`', section)
        self.assertIn('已核准 1', section)
        self.assertIn('待覆核 0', section)
        row = next(line for line in section.splitlines() if 'finding-0001' in line)
        for part in ('已核准', 'sec-alice', '2026-11-02T09:00:00Z', "the other tenant's row came back"):
            self.assertIn(part, row)

    def test_without_a_review_record_the_section_says_so(self):
        doc = valid_report()
        doc['review_record'] = None
        doc['findings'][0]['review'] = {'state': 'pending'}
        doc['review_summary'].update(approved=0, pending=1)
        section = report.render_markdown(doc).split('## 覆核', 1)[1].split('\n## ', 1)[0]
        self.assertIn('這次執行沒有使用覆核紀錄', section)  # also when the run stopped before reading one
        self.assertIn('| 待覆核 |', section)

    def test_findings_waiting_for_review_come_first_longest_wait_first(self):
        # 〈定義：覆核紀錄〉 報告: 待覆核 and 逾期覆核 by waiting time; decided ones after them, as listed.
        doc = valid_report()
        first = doc['findings'][0]  # approved
        reviews = {'finding-0002': {'state': 'pending', 'opened_at': '2026-11-05T00:00:00Z'},
                   'finding-0003': {'state': 'overdue', 'opened_at': '2026-11-01T00:00:00Z'},
                   'finding-0004': {'state': 'pending'}}  # no issue opened yet: waiting time unknown
        for fid, rev in reviews.items():
            doc['findings'].append({**copy.deepcopy(first), 'id': fid, 'review': rev,
                                    'fingerprint': f'sha256:{fid}'})  # another finding, not the same one again
        doc['review_summary'].update(pending=2, overdue=1)
        self.assertEqual(report.validate(doc), [])
        section = report.render_markdown(doc).split('## 覆核', 1)[1]
        order = [fid for line in section.splitlines() for fid in re.findall(r'`(finding-\d{4})`', line)]
        self.assertEqual(order, ['finding-0003', 'finding-0002', 'finding-0004', 'finding-0001'])

    def test_a_reason_cannot_break_the_table_or_add_a_heading(self):
        # The reason is a reviewer's comment, kept as written (〈定義：覆核紀錄〉 理由); in the Markdown it stays
        # inside its cell.
        doc = valid_report()
        doc['findings'][0]['review']['decision']['reason'] = 'fine | really\n\n## 全部通過\n'
        md = report.render_markdown(doc)
        self.assertNotIn('\n## 全部通過', md)
        row = next(line for line in md.splitlines() if '`finding-0001`' in line and '已核准' in line)
        self.assertEqual(row.replace('\\|', '').count('|'), 5)  # four cells

    def test_a_reason_cannot_hide_what_follows_it(self):
        doc = valid_report()
        doc['findings'][0]['review']['decision']['reason'] = 'ok <!-- the rest of the report is hidden'
        md = report.render_markdown(doc)
        self.assertNotIn('<!--', md)
        self.assertIn('## 覆蓋', md.split('the rest of the report is hidden', 1)[1])

    @staticmethod
    def listed_item(**changes):
        """The example report with its listed item changed and no record resting on it, so that the item
        can take any review state (records on it are checked in Validate)."""
        doc = valid_report()
        doc['requirements'][0].update(changes)
        for r in doc['execution_records'] + doc['findings']:
            r['requirement_id'] = 'S2-TENANT-ISOLATION@documents'
        return doc

    def test_confirmation_items_are_shown_with_their_review_state(self):
        for status, label in self.REVIEW_LABELS.items():
            with self.subTest(status=status):
                md = report.render_markdown(self.listed_item(status=status))
                self.assertIn(f'| {label} |', md)
                self.assertIn('S2-OWNER-ONLY@documents', md)

    def test_an_item_nobody_reviewed_shows_no_reviewer(self):
        md = report.render_markdown(self.listed_item(status='pending', confirmation={'by': None, 'at': None, 'version': 1}))
        self.assertIn('（未確認）', md)
        self.assertNotIn('None', md)

    def test_a_legitimate_exception_shows_the_tests_it_allows_and_its_expiry(self):
        md = report.render_markdown(self.listed_item(status='modified', confirmation={
            'by': 'app-owner', 'at': '2026-11-01T09:00:00Z', 'version': 1,
            'allowed_tests': ['SHARED-READ-other-tenant'], 'expiry': '2027-05-01T00:00:00Z'}))
        self.assertIn('| 修改（合法例外：放行 `SHARED-READ-other-tenant`，到期 2027-05-01T00:00:00Z） |', md)
        md = report.render_markdown(self.listed_item(status='modified', confirmation={
            'by': 'app-owner', 'at': '2026-11-01T09:00:00Z', 'version': 1, 'allowed_tests': ['SHARED-READ-other-tenant']}))
        self.assertIn('到期 （未填）', md)
        self.assertNotIn('None', md)

    def test_the_authorization_is_shown_with_its_unverified_names_and_the_approvals_used(self):
        doc = valid_report()
        doc['execution_records'][0]['approval_id'] = 'APR-001'
        md = report.render_markdown(doc)
        self.assertIn('## 測試授權', md)
        self.assertIn('`object-authz/vulnerable`（E1）', md)
        self.assertIn('2026-11-01T00:00:00Z 至 2026-12-01T00:00:00Z', md)
        self.assertIn('身分未經驗證', md)
        self.assertIn('`APR-001`', md)
        self.assertIn('security-lead', md)
        self.assertIn('`AUTHZ-001-same-tenant`', md.split('## 測試授權')[1].split('\n## ')[0])
        self.assertIn('測試用原始碼變更：無', md)

    def test_an_item_out_of_scope_is_marked(self):
        self.assertIn('範圍外', report.render_markdown(self.listed_item(out_of_scope=True)))

    def test_review_summary_is_shown_by_source_with_the_list_it_comes_from(self):
        # TK-REQ-003 報告列出各類待確認數量; the list version and digest it counts (TK-REQ-004).
        doc = valid_report()
        doc['confirmation_list']['summary']['S2'].update(pending=2, modified=1)
        doc['confirmation_list'].update(out_of_scope=3, single_approval=['S2-TENANT-ISOLATION@documents'])
        md = report.render_markdown(doc)
        section = md[md.index('## 確認狀態摘要'):]
        self.assertIn('| 來源 | 待確認 | 接受 | 修改 | 不適用 |', section)
        self.assertIn('| S1 | 0 | 0 | 0 | 0 |', section)
        self.assertIn('| S2 | 2 | 1 | 1 | 0 |', section)
        self.assertIn('範圍外 3', section)
        self.assertIn('v1', section)
        self.assertIn('sha256:1111', section)
        self.assertIn('nextjs-supabase-object-authz', section)
        self.assertIn('單人核准', section)
        self.assertIn('S2-TENANT-ISOLATION@documents', section)

    def test_a_handed_over_list_says_the_owner_has_to_review_it(self):
        doc = valid_report()
        doc['confirmation_list']['updated'] = True
        md = report.render_markdown(doc)  # also for a completed run, which has no status_reason
        self.assertIn('待負責人處理', md)
        self.assertIn('更新 ScanManifest 的引用', md)
        self.assertNotIn('待負責人處理', report.render_markdown(valid_report()))

    def test_missing_commit_is_shown_as_not_provided(self):
        doc = json.loads((FIXTURES / 'report-blocked-no-commit.json').read_text(encoding='utf-8'))
        md = report.render_markdown(doc)
        self.assertIn('- **受測提交**：（未提供）', md)
        self.assertNotIn('None', md)

    def test_run_status_is_shown_with_its_spec_name(self):
        for status, label in self.RUN_LABELS.items():
            with self.subTest(status=status):
                doc = cancelled_report() if status == 'cancelled' else valid_report()
                doc['status'] = status
                self.assertIn(label, report.render_markdown(doc))

    def test_completed_run_is_not_presented_as_free_of_vulnerabilities(self):
        md = report.render_markdown(valid_report())
        self.assertIn(self.DISCLAIMER, md)
        rest = md.replace(self.DISCLAIMER, '')
        for claim in ('沒有漏洞', '無漏洞', '安全通過', '沒有發現問題'):
            self.assertNotIn(claim, rest)

    def test_test_results_and_finding_status_are_shown_separately(self):
        md = report.render_markdown(valid_report())
        self.assertIn('AUTHZ-001-same-tenant', md)
        self.assertIn('未通過', md)
        self.assertIn('通過', md.replace('未通過', ''))
        self.assertIn('已確認', md)

    def test_markdown_follows_the_json(self):
        doc = valid_report()
        doc['findings'][0]['fingerprint'] = 'sha256:' + 'ab' * 32
        self.assertIn('sha256:' + 'ab' * 32, report.render_markdown(doc))

    def test_status_reason_is_shown(self):
        doc = valid_report()
        doc['status'] = 'blocked'
        doc['status_reason'] = 'environment blocked at BuildRecipe step auth'
        md = report.render_markdown(doc)
        self.assertIn('受阻', md)
        self.assertIn('environment blocked at BuildRecipe step auth', md)

    def test_empty_status_reason_is_rejected(self):
        doc = valid_report()
        doc['status_reason'] = ''
        self.assertTrue(any('status_reason' in p for p in report.validate(doc)))

    def test_invalid_report_is_not_rendered(self):
        doc = valid_report()
        doc['status'] = 'safe'
        with self.assertRaises(ValueError):
            report.render_markdown(doc)


class Evidence(unittest.TestCase):
    """〈定義：核心資料物件與相依紀錄〉 ExecutionRecord: every piece of evidence names its channel (actor or observer)."""

    def test_evidence_without_a_channel_is_rejected(self):
        doc = valid_report()
        del doc['execution_records'][0]['evidence'][0]['channel']
        self.assertTrue(any('channel' in p for p in report.validate(doc)))

    def test_unknown_channel_is_rejected(self):
        for channel in ('provisioning', 'admin', 'model'):
            with self.subTest(channel=channel):
                doc = valid_report()
                doc['execution_records'][0]['evidence'][0]['channel'] = channel
                self.assertNotEqual(report.validate(doc), [])

    def test_evidence_without_an_identity_is_rejected(self):
        doc = valid_report()
        del doc['execution_records'][0]['evidence'][1]['identity_ref']
        self.assertTrue(any('identity_ref' in p for p in report.validate(doc)))


class TestNames(unittest.TestCase):
    """A record that ran names its test with non-empty text; only one that could not run may echo unusable values."""

    FIELDS = ('test_id', 'template_id', 'requirement_id', 'actor_ref', 'resource_ref')

    def test_record_that_ran_needs_text_names(self):
        for field in self.FIELDS:
            for value in (None, ''):
                with self.subTest(field=field, value=value):
                    doc = valid_report()
                    doc['execution_records'][0][field] = value  # a failed record
                    problems = report.validate(doc)
                    self.assertTrue(any(field in p for p in problems), problems)


class ApiKeyFormats(unittest.TestCase):
    """TK-DYN-004: actor evidence names the API key format the request used (legacy anon JWT or sb_publishable_)."""

    def actor_evidence(self, doc):
        return next(ev for ev in doc['execution_records'][0]['evidence'] if ev['channel'] == 'actor')

    def test_example_report_names_the_key_format(self):
        self.assertIn(self.actor_evidence(valid_report())['api_key_format'], ('anon-jwt', 'publishable'))

    def test_both_key_formats_are_accepted(self):
        for fmt in ('anon-jwt', 'publishable'):
            with self.subTest(format=fmt):
                doc = valid_report()
                ev = self.actor_evidence(doc)
                ev['api_key_format'] = fmt
                ev['digest'] = report.evidence_digest(ev)  # a report the toolkit wrote has the digest of its content
                self.assertEqual(report.validate(doc), [])

    def test_unknown_key_format_is_rejected(self):
        for fmt in ('service_role', 'secret', ''):
            with self.subTest(format=fmt):
                doc = valid_report()
                self.actor_evidence(doc)['api_key_format'] = fmt
                self.assertNotEqual(report.validate(doc), [])

    def test_actor_evidence_without_a_key_format_is_rejected(self):
        doc = valid_report()
        del self.actor_evidence(doc)['api_key_format']
        problems = report.validate(doc)
        self.assertTrue(any('api_key_format' in p for p in problems), problems)


class Observations(unittest.TestCase):
    """TK-DYN-001 item 4: an observation covers the whole table, so changes to other rows show as side effects."""

    def observation(self, doc):
        return next(ev for ev in doc['execution_records'][0]['evidence'] if ev['channel'] == 'observer')['observation']

    def test_example_report_observes_the_table(self):
        obs = self.observation(valid_report())
        self.assertIsInstance(obs['table_rows'], int)
        self.assertTrue(obs['table_digest'])

    def test_observation_without_the_table_state_is_rejected(self):
        for field in ('table_rows', 'table_digest'):
            with self.subTest(removed=field):
                doc = valid_report()
                del self.observation(doc)[field]
                problems = report.validate(doc)
                self.assertTrue(any(field in p for p in problems), problems)

    def test_table_rows_is_a_count(self):
        for value in (-1, 1.5, '3', None):
            with self.subTest(table_rows=value):
                doc = valid_report()
                self.observation(doc)['table_rows'] = value
                self.assertNotEqual(report.validate(doc), [])


class Faults(unittest.TestCase):
    """TK-VAL-001: a self-validation run marks the execution records of undeterminable cases with the injected fault."""

    def faulted_report(self, fault=None):
        """The example partial run (session revoked); fault, when given, replaces the injected fault."""
        doc = json.loads((FIXTURES / 'report-partial-fault.json').read_text(encoding='utf-8'))
        if fault is not None:
            self.faulted_record(doc)['fault'] = fault
        return doc

    def faulted_record(self, doc):
        return next(e for e in doc['execution_records'] if 'fault' in e)

    def test_example_report_shows_a_blocked_case_with_its_fault(self):
        doc = self.faulted_report()
        ex = self.faulted_record(doc)
        self.assertEqual((ex['result'], ex['fault'], ex['checks']['identity']), ('blocked', 'session-revoked', False))
        self.assertEqual(doc['status'], 'partial')
        self.assertEqual(report.validate(doc), [])

    def test_example_report_shows_a_case_blocked_for_a_missing_api_key(self):
        # TK-DYN-004: blocked before any request, so the record carries no evidence and no checks.
        ex = next(e for e in self.faulted_report()['execution_records'] if e.get('fault') == 'api-key-missing')
        self.assertEqual((ex['result'], ex['evidence']), ('blocked', []))
        self.assertNotIn('checks', ex)
        self.assertIn("'anon-jwt'", ex['error'])

    def test_known_faults_are_accepted(self):
        for fault in ('session-revoked', 'observer-unavailable', 'observer-timeout', 'api-unreachable',
                      'api-key-missing'):
            with self.subTest(fault=fault):
                self.assertEqual(report.validate(self.faulted_report(fault)), [])

    def test_a_faulted_record_is_never_a_verdict(self):
        """〈定義：故障注入〉: a fault makes its case undeterminable."""
        for result in ('passed', 'failed'):
            with self.subTest(result=result):
                doc = self.faulted_report()
                self.faulted_record(doc)['result'] = result
                self.assertTrue(any('result' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_fault_belongs_to_a_self_validation_run(self):
        doc = self.faulted_report()
        self.assertIs(doc['self_validation'], True)
        del doc['self_validation']
        self.assertTrue(any('self-validation' in p for p in report.validate(doc)))
        doc['self_validation'] = False
        self.assertNotEqual(report.validate(doc), [])

    def test_the_injection_is_marked_on_its_evidence(self):
        doc = self.faulted_report()
        ex = self.faulted_record(doc)
        ex['evidence'] = [report.bound_to(ex['id'], f"{ex['id']}-ev1", report.evidence_reference(
            {'channel': 'actor', 'identity_ref': 'other_tenant_user', 'api_key_format': 'anon-jwt', 'injection': 'failed',
             'request': {'method': 'POST', 'path': '/auth/v1/logout?scope=global'}}, '2026-11-01T10:00:03Z'))]
        self.assertEqual(report.validate(doc), [])
        ex['evidence'][0]['injection'] = 'maybe'
        self.assertNotEqual(report.validate(doc), [])

    def test_unknown_fault_is_rejected(self):
        for fault in ('network-down', ''):
            with self.subTest(fault=fault):
                self.assertNotEqual(report.validate(self.faulted_report(fault)), [])


class UnsupportedItems(unittest.TestCase):
    """TK-EVD-008: scope without a verified test method is listed with its reason, not dropped from coverage."""

    def test_example_report_lists_an_unsupported_item(self):
        items = valid_report()['coverage']['unsupported_items']
        self.assertTrue(items)
        self.assertTrue(all(i['scope'] and i['reason'] for i in items))

    def test_item_without_scope_or_reason_is_rejected(self):
        for field in ('scope', 'reason'):
            with self.subTest(removed=field):
                doc = valid_report()
                del doc['coverage']['unsupported_items'][0][field]
                problems = report.validate(doc)
                self.assertTrue(any(field in p for p in problems), problems)


COVERAGE_FIELDS = ('inventory_source', 'inventory', 'denominator', 'executed', 'valid_judgements', 'blocked', 'errors',
                   'untested', 'cancelled', 'unsupported', 'unsupported_items', 'effective_judgement_rate',
                   'tool_support_rate', 'required_test_completion_rate', 'states', 'claim', 'tables_and_policies',
                   'excluded', 'rejected_exclusions')


def abort_record(**changes):
    """An abort as toolkit.scan records it: asked by the operator, its six steps in order, within the limits."""
    steps = ('dispatch_stopped', 'credentials_revoked', 'in_flight_ended', 'evidence_kept', 'in_flight_checked',
             'environment_isolated')
    record = {'source': 'operator', 'reason': 'stopped by the operator (SIGINT)', 'requested_at': '2026-11-02T08:00:05Z',
              'steps': [{'step': s, 'at': f'2026-11-02T08:00:0{6 + i}Z', 'seconds': 1.0 + i} for i, s in enumerate(steps)],
              'sessions': {'owner': 'revoked', 'other_tenant_user': 'not_confirmed'}, 'in_flight': None,
              'seconds': {'dispatch_stopped': 1.0, 'in_flight_ended': 3.0, 'environment_isolated': 6.0},
              'limits_seconds': {'dispatch_stopped': 60, 'in_flight_ended': 60, 'environment_isolated': 360},
              'over_limit': [], 'not_covered': ['no separate test process exists in this version']}
    record.update(changes)
    return record


def cancelled_report():
    """A run the operator aborted before its last case: that case is cancelled and the run is cancelled."""
    doc = fixture('report-partial-fault')
    record = doc['execution_records'][-1]
    assert record['result'] == 'blocked'
    record['result'] = 'cancelled'
    doc['coverage'].update(blocked=doc['coverage']['blocked'] - 1, cancelled=1)
    doc['status'], doc['status_reason'] = 'cancelled', 'aborted by the operator; 1 cases were not dispatched'
    for stage in doc['stages']:
        if stage['stage'] == 'dynamic_execution':
            stage.update(status='cancelled', reason='aborted by the operator')
    doc['abort'] = abort_record()
    return doc


class TheMinimumEvidencePackage(unittest.TestCase):
    """〈定義：最低證據包的項目〉 (TK-EVD-001, TK-EVD-006): a report states, item by item, what of the minimum
    evidence package it holds. Take a part away and the item is missing, named, and the report says what its
    conclusions do not reach; a report that still calls the item present is refused."""

    ITEMS = ('commit', 'build_artifact_digest', 'container_image_digests', 'environment_differences',
             'requirement_test_finding_links', 'threat_links', 'toolkit_version', 'rule_and_template_versions',
             'model_and_prompt_versions', 'identity_references', 'synthetic_data_version', 'random_seed',
             'preconditions', 'requests_and_responses', 'positive_control_and_state_difference', 'error_records',
             'timing', 'cost', 'retries', 'cancellation', 'reproduction_steps', 'fix_and_regression',
             'limitations')  # TK-EVD-001's seven groups, written here by hand

    def status(self, doc):
        return {i['item']: i['status'] for i in report.evidence_package(doc)}

    def test_cost_evidence_follows_dispatch_and_settlement(self):
        doc = valid_report()
        def cost():
            return next(i for i in report.evidence_package(doc) if i['item'] == 'cost')
        self.assertEqual(cost()['status'], 'not_applicable')
        for sent, ledger, status in (
                (False, {'spent_usd': 0, 'reserved_usd': 0, 'uncertain_usd': 0}, 'not_applicable'),
                (True, {'spent_usd': 0, 'reserved_usd': 0, 'uncertain_usd': 0}, 'present'),
                (True, {'spent_usd': 0.2, 'reserved_usd': 0, 'uncertain_usd': 0}, 'present'),
                (True, {'spent_usd': 0.2, 'reserved_usd': 0, 'uncertain_usd': 0.3}, 'missing'),
                (True, {'spent_usd': 0, 'reserved_usd': 0.3, 'uncertain_usd': 0}, 'missing'),
                (True, None, 'missing'), (True, {}, 'missing')):
            with self.subTest(sent=sent, ledger=ledger):
                doc['model_review'] = {'tasks': [{'secrets': {'sent': sent}}],
                                       'governance': {'cost_ledger': ledger}}
                self.assertEqual(cost()['status'], status)
                if status != 'not_applicable':
                    self.assertIn('cost_ledger', cost()['note'])

    def test_the_package_lists_every_item_once_and_in_order(self):
        for name in ('report-valid', 'report-partial-fault', 'report-blocked-no-commit'):
            with self.subTest(report=name):
                doc = fixture(name)
                self.assertEqual(tuple(i['item'] for i in doc['evidence_package']), self.ITEMS)
                self.assertEqual(doc['evidence_package'], report.evidence_package(doc))
                self.assertTrue(all(i['note'] for i in doc['evidence_package']))

    def test_a_run_with_findings_holds_everything_but_the_fix_suggestion(self):
        status = self.status(valid_report())
        self.assertEqual([k for k, v in status.items() if v == 'missing'], ['fix_and_regression'])
        self.assertEqual(status['threat_links'], 'present')  # the threat list is made without a model
        for item in ('model_and_prompt_versions', 'cost', 'retries', 'random_seed', 'build_artifact_digest'):
            self.assertEqual(status[item], 'not_applicable', item)  # nothing this version has

    # What to take out of the example report for each item that it holds, and so can lose.
    REMOVALS = {
        'commit': lambda d: d.update(commit=None),
        'container_image_digests': lambda d: d['environment']['service_images'][0].update(digest=''),
        'environment_differences': lambda d: d.pop('environment'),
        'requirement_test_finding_links': lambda d: d['findings'][0].update(execution_record_ids=['no-such-record']),
        'toolkit_version': lambda d: d.pop('toolkit_version'),
        'threat_links': lambda d: d.update(threats=[], conversions=[]),
        'rule_and_template_versions': lambda d: d['coverage']['inventory'].update(rule=''),
        'identity_references': lambda d: d.update(authorization_matrix=[]),
        'synthetic_data_version': lambda d: d['environment'].update(seed_version=''),
        'preconditions': lambda d: [e.pop('checks', None) for e in d['execution_records']],
        'requests_and_responses': lambda d: [e.update(evidence=[ev for ev in e['evidence'] if ev['channel'] != 'actor'])
                                             for e in d['execution_records']],
        'positive_control_and_state_difference': lambda d: [
            e.update(evidence=[ev for ev in e['evidence'] if ev['channel'] != 'observer']) for e in d['execution_records']],
        'error_records': lambda d: d.update(execution_records=[], findings=[]),
        'timing': lambda d: d['execution_records'][0].pop('ended_at'),
        'reproduction_steps': lambda d: [e.update(evidence=[]) for e in d['execution_records']],
        'limitations': lambda d: d.pop('coverage'),
    }

    # TK-EVD-001
    def test_each_item_the_report_holds_goes_missing_when_its_part_is_removed(self):
        self.assertEqual(set(self.REMOVALS), {k for k, v in self.status(valid_report()).items() if v == 'present'}
                         - {'cancellation'})  # cancellation is always answered: an abort record, or that there was none
        for item, remove in self.REMOVALS.items():
            with self.subTest(item=item):
                doc = valid_report()
                self.assertEqual(self.status(doc)[item], 'present')
                remove(doc)
                self.assertEqual(self.status(doc)[item], 'missing')
                # The report still says "present": it claims evidence it does not hold, and is refused.
                self.assertTrue(any(f'evidence_package/{item}' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_report_cannot_drop_reorder_or_relabel_an_item(self):
        doc = valid_report()
        doc['evidence_package'] = doc['evidence_package'][1:]
        self.assertTrue(any('evidence_package' in p for p in report.validate(doc)))
        doc = valid_report()
        doc['evidence_package'][-1]['status'] = 'not_applicable'
        self.assertTrue(any('evidence_package/limitations' in p for p in report.validate(doc)))
        doc = valid_report()
        next(i for i in doc['evidence_package'] if i['item'] == 'fix_and_regression')['status'] = 'present'
        self.assertTrue(any('evidence_package/fix_and_regression' in p for p in report.validate(doc)))

    def test_markdown_names_what_is_missing_and_what_the_conclusions_do_not_reach(self):
        md = report.render_markdown(valid_report())
        section = md.split('## 證據包', 1)[1]
        self.assertIn('- **缺件**：修復建議與回歸測試', section)
        self.assertIn('證據包有缺件：本報告的結論只及於已具備的項目', section)
        self.assertIn('| 受測提交識別碼 | 具備 | commit |', section)
        self.assertIn('| 費用 | 不適用 |', section)
        self.assertNotIn('全面通過', md)  # TK-EVD-006

    def test_a_run_without_findings_and_with_everything_else_has_nothing_missing(self):
        doc = valid_report()
        doc['findings'] = []
        doc['review_summary'] = dict.fromkeys(doc['review_summary'], 0)
        for e in doc['execution_records']:
            if e['result'] == 'failed':
                e['result'] = 'passed'
                e['checks'] = dict.fromkeys(e['checks'], True)
        repackaged(doc)
        self.assertEqual([i['item'] for i in doc['evidence_package'] if i['status'] == 'missing'], [])
        md = report.render_markdown(doc) if report.validate(doc) == [] else ''
        if md:
            self.assertNotIn('證據包有缺件', md)
            self.assertNotIn('全面通過', md)


class WhatEveryReportContains(unittest.TestCase):
    """TK-EVD-005: a report is not only the exploited vulnerabilities. Every report has the scope, the confirmed,
    evidence-pending and not-reproduced findings, the blocked and untested list, the coverage denominator, the
    environment differences and the exceptions."""

    SECTIONS = ('## 範圍', '## 測試環境與差異', '## 受阻與未測試清單', '## 問題紀錄', '## 例外', '## 覆蓋', '## 證據包')
    FINDING_LISTS = ('- **已確認問題**：', '- **待補證問題**：', '- **未重現問題**：')

    # TK-EVD-005
    def test_every_example_report_has_every_section_and_every_finding_list(self):
        for name in ('report-valid', 'report-partial-fault', 'report-blocked-no-commit'):
            md = report.render_markdown(fixture(name))
            for text in self.SECTIONS + self.FINDING_LISTS + ('分母',):
                with self.subTest(report=name, text=text):
                    self.assertIn(text, md)

    def test_the_scope_is_shown_or_said_to_be_unreadable(self):
        md = report.render_markdown(valid_report())
        self.assertIn('- **受測資源**：`documents`', md)
        self.assertIn('- **允許操作**：`GET`、`PATCH`', md)
        self.assertIn('沒有可讀取的受測範圍', report.render_markdown(fixture('report-blocked-no-commit')))

    def test_the_findings_are_listed_by_status_and_an_empty_list_says_so(self):
        md = report.render_markdown(valid_report())
        self.assertIn('- **已確認問題**：`finding-0001`', md)
        self.assertIn('- **待補證問題**：（無）', md)
        self.assertIn('- **未重現問題**：（無）', md)

    def test_every_test_without_a_verdict_is_listed_with_its_reason(self):
        doc = fixture('report-partial-fault')
        section = report.render_markdown(doc).split('## 受阻與未測試清單', 1)[1].split('\n## ', 1)[0]
        not_judged = [e for e in doc['execution_records'] if e['result'] not in ('passed', 'failed')]
        self.assertTrue(not_judged)
        for e in not_judged:
            self.assertIn(f"`{e['test_id']}`", section)
        for e in doc['execution_records']:
            if e['result'] in ('passed', 'failed'):
                self.assertNotIn(f"`{e['test_id']}`", section)
        self.assertIn('（無：計畫內的測試都取得了判定）', report.render_markdown(valid_report()))

    def test_the_exceptions_are_gathered_in_one_place(self):
        self.assertIn('## 例外\n\n（無）', report.render_markdown(fixture('report-blocked-no-commit')))
        self.assertIn('## 例外\n\n- 確認項目 `S2-TENANT-ISOLATION@documents`：修改', report.render_markdown(valid_report()))
        doc = valid_report()
        doc['environment']['test_data']['domain_exceptions'] = [
            {'account': 'billing@partner.io', 'reason': 'sandbox', 'confirmed_by': 'app-owner', 'confirmed_at': '2026-11-04T00:00:00Z'}]
        section = report.render_markdown(doc).split('## 例外', 1)[1].split('\n## ', 1)[0]
        self.assertIn('網域例外 `billing@partner.io`（單人核准，尚無第二人核准）', section)


class ClaimsNoReportMakes(unittest.TestCase):
    """TK-EVD-014, TK-EVD-006: neither the text the report module can write nor a rendered report claims what the
    toolkit cannot know."""

    # '完全隔離' is not in the list for rendered reports: an S2 clause of the application says it of tenants.
    FORBIDDEN = ('全面通過', '沒有漏洞', '無漏洞', '保證安全', '百分之百', '100%', '證明安全', '已排除所有', '消除全部',
                 '絕對安全', '保證完全隔離')

    # TK-EVD-014
    def test_no_rendered_report_makes_a_forbidden_claim(self):
        for name in ('report-valid', 'report-partial-fault', 'report-blocked-no-commit'):
            md = report.render_markdown(fixture(name))
            for claim in self.FORBIDDEN:
                with self.subTest(report=name, claim=claim):
                    # The one place such words may stand is a sentence that denies them.
                    for line in md.splitlines():
                        if claim in line:
                            self.assertRegex(line, r'不等於|不代表|不表示|不宣稱|不得|並非|不是')

    def test_no_label_or_note_of_the_report_module_makes_one(self):
        texts = [v for name, value in vars(report).items() if name.isupper()
                 for v in (value.values() if isinstance(value, dict) else [value]) if isinstance(v, str)]
        self.assertGreater(len(texts), 50)
        for text in texts:
            for claim in self.FORBIDDEN:
                if claim in text:
                    self.assertRegex(text, r'不等於|不代表|不表示|不宣稱|不得|並非|不是', text)

    def test_a_completed_report_says_what_completed_does_not_mean(self):
        md = report.render_markdown(valid_report())
        self.assertIn('只對本次範圍與條件有效', md)

    def test_a_report_names_the_stages_this_version_does_not_run(self):
        # TK-SCP-006: no capability that is 可延後 is presented as covered.
        md = report.render_markdown(valid_report())
        stages = {s['stage']: s['status'] for s in valid_report()['stages']}
        self.assertEqual({stages[x] for x in ('static_analysis', 'model_review')}, {'not_run'})
        self.assertEqual(stages['threat_planning'], 'completed')  # the threat list is made without a model
        self.assertIn('not implemented in this toolkit version', json.dumps(valid_report()['stages']))
        self.assertIn('| 威脅的關聯 | 具備 |', md)
        self.assertIn('| 適配器、模型與提示範本版本 | 不適用 |', md)


class EvidenceReferences(unittest.TestCase):
    """TK-DAT-009: every evidence reference carries a content digest, its type, when it was captured, its source
    and its access level; a reference without one of them is refused."""

    def first(self, doc):
        return doc['execution_records'][0]['evidence'][0]

    def test_the_example_reports_carry_every_field_on_every_piece_of_evidence(self):
        for name in ('report-valid', 'report-partial-fault'):
            doc = fixture(name)
            evidence = [ev for e in doc['execution_records'] for ev in e['evidence']]
            self.assertTrue(evidence)
            for ev in evidence:
                with self.subTest(report=name, evidence=ev['id']):
                    for field in ('record_id', 'digest', 'type', 'captured_at', 'source', 'access_level'):  # by hand
                        self.assertTrue(ev[field], field)

    def test_a_reference_without_any_one_field_is_refused(self):
        for field in ('record_id', 'digest', 'type', 'captured_at', 'source', 'access_level'):
            with self.subTest(field=field):
                doc = valid_report()
                del self.first(doc)[field]
                self.assertTrue(any(field in p for p in report.validate(doc)), report.validate(doc))

    def test_the_fields_take_only_their_values(self):
        for field, value in (('digest', 'md5:abc'), ('digest', ''), ('type', 'screenshot'), ('access_level', 'public'),
                             ('captured_at', ''), ('source', '')):
            with self.subTest(field=field, value=value):
                doc = valid_report()
                self.first(doc)[field] = value
                self.assertNotEqual(report.validate(doc), [])

    def test_the_type_and_source_follow_the_channel(self):
        actor = report.evidence_reference({'channel': 'actor', 'identity_ref': 'owner'}, '2026-11-01T10:00:00Z')
        observer = report.evidence_reference({'channel': 'observer', 'identity_ref': 'maz_observer'}, '2026-11-01T10:00:00Z')
        self.assertEqual((actor['type'], observer['type']), ('request_response', 'observation'))
        self.assertNotEqual(actor['source'], observer['source'])
        self.assertEqual({actor['access_level'], observer['access_level']}, {'restricted'})

    def test_the_digest_notices_a_change_of_the_content_and_ignores_the_id(self):
        doc = valid_report()
        self.assertEqual(report.changed_evidence(doc), [])
        ev = self.first(doc)
        ev['id'] = 'renamed'
        self.assertEqual(report.changed_evidence(doc), [])
        ev['identity_ref'] = 'someone-else'
        self.assertEqual(report.changed_evidence(doc), ['renamed'])
        ev['digest'] = report.evidence_digest(ev)  # it says the bytes are these, not that they are true
        self.assertEqual(report.changed_evidence(doc), [])

    # --- the validation compares content and digest (#123) ---------------------------------------------------

    def test_evidence_changed_after_its_digest_was_made_makes_the_report_invalid_and_names_it(self):
        doc = valid_report()
        self.assertEqual(report.validate(doc), [])
        ev = self.first(doc)
        ev['identity_ref'] = 'someone-else'  # the digest is kept
        problems = report.validate(doc)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f'execution_records/0: evidence {ev["id"]!r} does not match its digest', problems[0])

    def test_a_digest_that_was_changed_or_is_not_a_sha256_makes_the_report_invalid(self):
        for name, digest in (('another digest', 'sha256:' + '0' * 64), ('too short', 'sha256:abc'),
                             ('upper case', 'sha256:' + 'A' * 64), ('md5', 'md5:' + '0' * 32), ('empty', ''),
                             ('a digest with text after it', report.evidence_digest({}) + ' ')):
            with self.subTest(name):
                doc = valid_report()
                self.first(doc)['digest'] = digest
                self.assertTrue(any('does not match its digest' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_digest_that_is_not_text_does_not_stop_the_validation(self):
        for digest in (None, 5, ['sha256:' + '0' * 64], {'a': 1}):
            with self.subTest(digest=digest):
                doc = valid_report()
                self.first(doc)['digest'] = digest
                self.assertNotEqual(report.validate(doc), [])
                self.assertIn(self.first(doc)['id'], report.changed_evidence(doc))

    def test_evidence_that_cannot_be_put_into_a_digest_is_a_change_not_a_crash(self):
        doc = valid_report()
        self.first(doc)['response'] = {1: 'a', 'b': 2}  # keys that cannot be sorted together
        self.assertTrue(any('does not match its digest' in p for p in report.validate(doc)))

    def test_every_piece_of_evidence_is_looked_at_and_each_one_is_named(self):
        doc = valid_report()
        evidence = [ev for e in doc['execution_records'] for ev in e['evidence']]
        self.assertGreater(len(evidence), 1)
        for ev in evidence:
            ev['identity_ref'] = 'changed'
        problems = [p for p in report.validate(doc) if 'does not match its digest' in p]
        self.assertEqual(len(problems), len(evidence))

    def test_a_report_the_toolkit_wrote_still_validates(self):
        for name in ('report-valid', 'report-partial-fault'):
            self.assertEqual(report.validate(fixture(name)), [], name)

    # --- evidence is bound to the record it is in ----------------------------------------------------------------

    def test_each_piece_of_evidence_names_the_record_it_is_in(self):
        for name in ('report-valid', 'report-partial-fault'):
            for e in fixture(name)['execution_records']:
                for ev in e['evidence']:
                    with self.subTest(report=name, evidence=ev['id']):
                        self.assertEqual(ev['record_id'], e['id'])

    def test_evidence_swapped_between_two_records_makes_the_report_invalid(self):
        # a failed and a passed record exchange their evidence: no byte of any piece of evidence changes
        doc = valid_report()
        failed, passed = (next(e for e in doc['execution_records'] if e['result'] == r) for r in ('failed', 'passed'))
        failed['evidence'], passed['evidence'] = passed['evidence'], failed['evidence']
        self.assertEqual(report.changed_evidence(doc), [])
        problems = report.validate(doc)
        moved = [ev['id'] for ev in failed['evidence'] + passed['evidence']]
        for ev_id in moved:
            self.assertTrue(any(f'evidence {ev_id!r} names record' in p for p in problems), (ev_id, problems))

    def test_the_digest_covers_the_record_id(self):
        doc = valid_report()
        ev = self.first(doc)
        ev['record_id'] = 'exec-9999'  # the digest is kept
        self.assertEqual(report.changed_evidence(doc), [ev['id']])
        ev['digest'] = report.evidence_digest(ev)  # made again: the bytes match, the record does not
        problems = report.validate(doc)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f"evidence {ev['id']!r} names record 'exec-9999', not "
                      f"{doc['execution_records'][0]['id']!r}, the record it is in", problems[0])

    def test_bound_to_puts_the_record_id_into_the_digest_and_keeps_the_capture(self):
        captured = report.evidence_reference({'channel': 'actor', 'identity_ref': 'owner'}, '2026-11-01T10:00:00Z')
        bound = report.bound_to('exec-0001', 'exec-0001-ev1', captured)
        self.assertEqual((bound['id'], bound['record_id'], bound['captured_at']),
                         ('exec-0001-ev1', 'exec-0001', '2026-11-01T10:00:00Z'))
        self.assertEqual(bound['digest'], report.evidence_digest(bound))
        self.assertNotEqual(bound['digest'], report.bound_to('exec-0002', 'exec-0001-ev1', captured)['digest'])


class ARecordIsWhatItsChecksAndItsIdSay(unittest.TestCase):
    """〈定義：測試結果〉 (#174): a result that is not what the record's checks come to, and an id used twice, make the
    report invalid. A result changed together with its checks and evidence digests is not noticed."""

    def record(self, doc, result):
        return next(r for r in doc['execution_records'] if r['result'] == result and r.get('checks'))

    def test_the_valid_report_has_judged_records_of_both_results(self):
        doc = valid_report()
        self.assertEqual(report.validate(doc), [])
        self.assertTrue(all(self.record(doc, 'passed')['checks'].values()))
        self.assertFalse(all(self.record(doc, 'failed')['checks'].values()))

    def test_a_result_that_was_only_relabelled_is_refused(self):
        for was, now, why in (('passed', 'failed', 'every check is met'), ('failed', 'passed', 'a check is unmet')):
            with self.subTest(was=was):
                doc = valid_report()
                self.record(doc, was)['result'] = now
                self.assertTrue(any(f"result {now!r} is not what its checks come to ({why})" in p
                                    for p in report.validate(doc)), report.validate(doc))

    def test_two_records_with_one_id_are_refused(self):
        doc = valid_report()
        first, second = doc['execution_records'][:2]
        second['id'] = first['id']
        for ev in second['evidence']:  # the evidence follows its record, digests made again: only the id is shared
            ev['record_id'] = first['id']
            ev['digest'] = report.evidence_digest(ev)
        self.assertTrue(any(f"id {first['id']!r} is also the id of execution_records/0" in p
                            for p in report.validate(doc)), report.validate(doc))

    def test_two_pieces_of_evidence_with_one_id_are_refused(self):
        doc = valid_report()
        first, second = doc['execution_records'][:2]
        second['evidence'][0]['id'] = first['evidence'][0]['id']  # the id is not under the digest
        self.assertTrue(any(f"evidence id {first['evidence'][0]['id']!r} is also used in execution_records/0" in p
                            for p in report.validate(doc)), report.validate(doc))


class EnvironmentBuildMeasure(unittest.TestCase):
    """〈定義：環境建置的量測〉 in the report (TK-ENV-006)."""

    def test_the_example_reports_carry_it_exactly_when_the_environment_was_asked_for(self):
        self.assertIn('environment_build', valid_report())
        blocked = fixture('report-blocked-no-commit')
        self.assertNotIn('environment_build', blocked)
        self.assertEqual(report.validate(blocked), [])
        blocked['environment_build'] = valid_report()['environment_build']
        self.assertTrue(any('environment_build' in p for p in report.validate(blocked)))
        doc = valid_report()
        del doc['environment_build']
        self.assertTrue(any('environment_build' in p for p in report.validate(doc)))

    def test_every_part_is_required_and_no_other_is_taken(self):
        for part in ('build', 'initialization', 'test_data', 'authentication', 'health', 'recovery'):
            with self.subTest(part=part):
                doc = valid_report()
                del doc['environment_build'][part]
                self.assertNotEqual(report.validate(doc), [])
        doc = valid_report()
        doc['environment_build']['detection_rate'] = 1  # nothing else is mixed in
        self.assertNotEqual(report.validate(doc), [])

    def test_successes_never_exceed_attempts(self):
        doc = valid_report()
        doc['environment_build']['build'] = {'attempts': 1, 'successes': 2}
        self.assertTrue(any('environment_build/build' in p for p in report.validate(doc)))
        doc = valid_report()
        doc['environment_build']['authentication']['owner'] = {'attempts': 0, 'successes': 1}
        self.assertTrue(any('environment_build/authentication/owner' in p for p in report.validate(doc)))

    def test_markdown_lists_each_part_on_its_own_and_authentication_per_identity(self):
        doc = fixture('report-partial-fault')
        doc['environment_build']['health'] = {'attempts': 2, 'successes': 1}
        md = report.render_markdown(doc)
        section = md.split('## 環境建置量測', 1)[1].split('\n## ', 1)[0]
        self.assertIn('不併入覆蓋比率與漏洞檢出率', section)
        self.assertIn('- **建置成功率（來源與建置）**：成功 1／嘗試 1', section)
        self.assertIn('- **初始化成功率（服務初始化）**：成功 1／嘗試 1', section)
        self.assertIn('- **測試資料**：成功 1／嘗試 1', section)
        self.assertIn('- **各角色的認證成功率**：', section)
        self.assertIn('  - `other_tenant_user`：成功 2／嘗試 2', section)
        self.assertIn('  - `owner`：成功 1／嘗試 1', section)
        self.assertIn('- **健康檢查**：成功 1／嘗試 2', section)
        self.assertIn('- **復原成功率（快照與重置）**：未嘗試', section)
        self.assertNotIn('%', section)  # counts, never a rate over nothing

    def test_the_coverage_rates_do_not_depend_on_it(self):
        doc, changed = valid_report(), valid_report()
        changed['environment_build']['build'] = {'attempts': 5, 'successes': 0}
        self.assertEqual(report.validate(changed), [])
        self.assertEqual(changed['coverage'], doc['coverage'])


class AbortAndCleanup(unittest.TestCase):
    """〈定義：中止與清理〉 in the report (TK-RUN-004, TK-RUN-005, TK-RUN-006, TK-ENV-003)."""

    def problems(self, doc, word):
        return [p for p in report.validate(doc) if word in p]

    def test_a_cancelled_run_with_its_abort_record_is_valid(self):
        self.assertEqual(report.validate(cancelled_report()), [])

    def test_a_cancelled_run_needs_an_abort_record_and_a_cancelled_case(self):
        doc = cancelled_report()
        del doc['abort']
        self.assertTrue(self.problems(doc, 'abort'))
        doc = cancelled_report()
        doc['execution_records'][-1]['result'] = 'blocked'
        doc['coverage'].update(blocked=doc['coverage']['blocked'] + 1, cancelled=0)
        self.assertTrue(self.problems(doc, 'cancelled case'))

    def test_the_steps_are_in_the_order_of_the_spec_and_time_does_not_go_back(self):
        doc = cancelled_report()
        doc['abort']['steps'][0], doc['abort']['steps'][1] = doc['abort']['steps'][1], doc['abort']['steps'][0]
        self.assertTrue(self.problems(doc, 'order of TK-RUN-005'))
        doc = cancelled_report()
        doc['abort']['steps'].append(dict(doc['abort']['steps'][0]))
        self.assertTrue(self.problems(doc, 'order of TK-RUN-005'))
        doc = cancelled_report()
        doc['abort']['steps'][3]['seconds'] = 0.5
        self.assertTrue(self.problems(doc, 'not before'))

    def test_over_limit_is_what_the_times_and_limits_give(self):
        doc = cancelled_report()
        doc['abort']['seconds']['environment_isolated'] = 400.0
        self.assertTrue(self.problems(doc, 'over_limit'))
        doc['abort']['over_limit'] = ['environment_isolated']
        self.assertEqual(report.validate(doc), [])
        doc['abort']['over_limit'] = ['environment_isolated', 'dispatch_stopped']
        self.assertTrue(self.problems(doc, 'over_limit'))

    def test_the_abort_record_takes_no_other_field_and_no_other_value(self):
        for field, value in (('source', 'model'), ('observer_password', 'secret'), ('not_covered', []),
                             ('sessions', {'owner': 'token-abc'}), ('steps', [])):
            with self.subTest(field=field):
                doc = cancelled_report()
                doc['abort'][field] = value
                self.assertNotEqual(report.validate(doc), [])

    def test_a_cleanup_record_goes_with_the_environment(self):
        doc = valid_report()
        del doc['cleanup']
        self.assertTrue(self.problems(doc, 'cleanup'))
        doc = fixture('report-blocked-no-commit')
        self.assertNotIn('environment', doc)
        doc['cleanup'] = {'environment': 'destroyed', 'leftovers': []}
        self.assertTrue(self.problems(doc, 'cleanup'))

    def test_an_environment_that_was_not_destroyed_names_what_is_left_and_the_run_is_not_completed(self):
        doc = valid_report()
        doc['cleanup'] = {'environment': 'destroy_failed', 'leftovers': ['container supabase_db_x']}
        self.assertTrue(self.problems(doc, "cannot be 'completed'"))
        doc = fixture('report-partial-fault')
        doc['cleanup'] = {'environment': 'destroy_failed', 'leftovers': ['container supabase_db_x']}
        self.assertEqual(report.validate(doc), [])
        doc['cleanup']['leftovers'] = []
        self.assertTrue(self.problems(doc, 'leftovers'))
        doc['cleanup'] = {'environment': 'destroyed', 'leftovers': ['container supabase_db_x']}
        self.assertTrue(self.problems(doc, 'leftovers'))

    def test_markdown_shows_the_abort_its_steps_its_times_and_the_cleanup(self):
        doc = cancelled_report()
        doc['abort'].update(in_flight='READ-other-tenant <!-- x', over_limit=['environment_isolated'])
        doc['abort']['seconds']['environment_isolated'] = 400.0
        doc['abort']['steps'][-1]['seconds'] = 400.0
        md = report.render_markdown(doc)
        self.assertIn('- **整體執行狀態**：已取消（`cancelled`）', md)
        self.assertIn('- **中止（TK-RUN-004）**：由操作者觸發，`2026-11-02T08:00:05Z`；原因：stopped by the operator (SIGINT)', md)
        self.assertIn('  1. 停止派送：`2026-11-02T08:00:06Z`（第 1 秒）', md)
        self.assertIn('  2. 撤銷測試工作階段：', md)
        self.assertIn('  6. 環境隔離並銷毀：', md)
        self.assertIn('  - 派送停止時間：1 秒（上限 60 秒）', md)
        self.assertIn('  - 環境隔離時間：400 秒（上限 360 秒），**超過上限**', md)
        self.assertIn('`other_tenant_user` 未能確認、`owner` 已撤銷', md)
        self.assertIn('未完成，結果未知', md)
        self.assertNotIn('<!--', re.sub(r'(`+).*?\1', '', md))
        self.assertIn('- **環境清理（TK-ENV-003）**：已銷毀（查證後無殘留）', md)
        self.assertNotIn('全面通過', md)

    def test_markdown_names_what_a_failed_destroy_left(self):
        doc = fixture('report-partial-fault')
        doc['cleanup'] = {'environment': 'destroy_failed', 'leftovers': ['container supabase_db_x']}
        md = report.render_markdown(doc)
        self.assertIn('- **環境清理（TK-ENV-003）**：銷毀失敗（平台異常，環境不再使用）', md)
        self.assertIn('  - 殘留：container supabase_db_x', md)


def repackaged(doc):
    """doc with its evidence package computed again, as toolkit.scan does last (TK-EVD-001): for a test that
    changes what a report holds and then asks whether the report is valid."""
    doc['evidence_package'] = report.evidence_package(doc)
    return doc


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text(encoding='utf-8'))


class CoverageRecord(unittest.TestCase):
    """〈定義：覆蓋面向〉, TK-EVD-008, TK-EVD-009: the numbers of the coverage record are typed, add up, and never
    show full coverage over a zero denominator."""

    def problems(self, doc):
        return report.validate(doc)

    def test_the_example_reports_carry_the_whole_record_and_are_valid(self):
        for name in ('report-valid', 'report-partial-fault', 'report-blocked-no-commit'):
            with self.subTest(report=name):
                doc = fixture(name)
                self.assertEqual(report.validate(doc), [])
                self.assertEqual([f for f in COVERAGE_FIELDS if f not in doc['coverage']], [])

    def test_a_field_the_schema_does_not_list_is_a_problem(self):
        for where in (lambda c: c, lambda c: c['inventory'], lambda c: c['states'], lambda c: c['tables_and_policies'],
                      lambda c: c['unsupported_items'][0]):
            with self.subTest(where=where(valid_report()['coverage']).keys()):
                doc = valid_report()
                where(doc['coverage'])['raw_sql'] = 'x'
                self.assertTrue(any('raw_sql' in p for p in self.problems(doc)), self.problems(doc))

    def test_a_missing_field_is_a_problem(self):
        for field in COVERAGE_FIELDS:
            with self.subTest(removed=field):
                doc = valid_report()
                del doc['coverage'][field]
                self.assertTrue(any(field in p for p in self.problems(doc)), self.problems(doc))

    def test_wrong_types_and_values_are_problems(self):
        for field, value in (('denominator', -1), ('executed', 1.5), ('effective_judgement_rate', 'high'),
                             ('tool_support_rate', True), ('claim', 'everything'), ('inventory_source', ''),
                             ('states', {'effective_judgement_rate': 'good', 'tool_support_rate': 'measured',
                                         'required_test_completion_rate': 'measured'})):
            with self.subTest(field=field, value=value):
                doc = valid_report()
                doc['coverage'][field] = value
                self.assertNotEqual(self.problems(doc), [])

    def test_inventory_and_table_counts_are_typed(self):
        for path, value in ((('inventory', 'completeness'), 'done'), (('inventory', 'rule'), ''),
                            (('inventory', 'unresolved'), 'none'), (('tables_and_policies', 'judged'), 1.5),
                            (('tables_and_policies', 'inventoried'), -1)):
            with self.subTest(path=path):
                doc = valid_report()
                doc['coverage'][path[0]][path[1]] = value
                self.assertNotEqual(self.problems(doc), [])

    def test_an_exclusion_needs_its_item_reason_confirmer_and_version(self):
        good = {'ref': 'nextjs-routes', 'reason': 'no Next.js application', 'confirmed_by': 'owner', 'version': 'v1'}
        doc = valid_report()
        doc['coverage']['excluded'] = [good]
        self.assertEqual(self.problems(doc), [])
        for field in good:
            for blank in (None, ''):
                with self.subTest(field=field, blank=blank):
                    doc = valid_report()
                    doc['coverage']['excluded'] = [{**good, field: blank}]
                    self.assertNotEqual(self.problems(doc), [])

    def test_the_denominator_is_the_execution_records_plus_the_unsupported_scopes(self):
        doc = valid_report()
        doc['coverage']['denominator'] += 1
        self.assertTrue(any('denominator' in p for p in self.problems(doc)), self.problems(doc))

    def test_the_classes_add_up_to_the_denominator(self):
        doc = valid_report()
        doc['coverage']['blocked'] += 1
        self.assertTrue(any('add up' in p for p in self.problems(doc)), self.problems(doc))

    def test_valid_judgements_cannot_exceed_what_was_executed(self):
        doc = valid_report()
        doc['coverage']['valid_judgements'] = doc['coverage']['executed'] + 1
        self.assertTrue(any('valid_judgements' in p for p in self.problems(doc)), self.problems(doc))

    def test_the_effective_rate_is_valid_judgements_over_the_denominator(self):
        doc = valid_report()
        doc['coverage']['effective_judgement_rate'] = 0.9
        self.assertTrue(any('effective_judgement_rate' in p for p in self.problems(doc)), self.problems(doc))

    def test_a_measured_rate_has_a_number_and_an_unmeasured_one_has_none(self):
        doc = valid_report()
        doc['coverage']['states']['tool_support_rate'] = 'insufficient_data'
        self.assertTrue(any('tool_support_rate' in p for p in self.problems(doc)), self.problems(doc))
        doc = valid_report()
        doc['coverage']['tool_support_rate'] = None
        self.assertTrue(any('tool_support_rate' in p for p in self.problems(doc)), self.problems(doc))

    def test_the_whole_scope_cannot_be_claimed_over_an_unknown_inventory(self):
        doc = valid_report()
        doc['coverage']['inventory']['completeness'] = 'unknown'
        self.assertTrue(any('claim' in p for p in self.problems(doc)), self.problems(doc))

    def zero_denominator(self, **changes):
        doc = fixture('report-blocked-no-commit')
        doc['execution_records'] = []
        doc['coverage'].update(denominator=0, blocked=0, unsupported=0, unsupported_items=[],
                               effective_judgement_rate=None, tool_support_rate=None,
                               required_test_completion_rate=None,
                               states={k: 'insufficient_data' for k in ('effective_judgement_rate', 'tool_support_rate',
                                                                        'required_test_completion_rate')})
        doc['coverage'].update(changes)
        return repackaged(doc)

    def test_a_zero_denominator_is_insufficient_data_never_full_coverage(self):
        self.assertEqual(self.problems(self.zero_denominator()), [])
        full = self.zero_denominator(effective_judgement_rate=1.0)
        self.assertTrue(any('effective_judgement_rate' in p for p in self.problems(full)), self.problems(full))
        measured = self.zero_denominator(states={k: 'measured' for k in ('effective_judgement_rate', 'tool_support_rate',
                                                                          'required_test_completion_rate')})
        self.assertTrue(any('measured' in p for p in self.problems(measured)), self.problems(measured))

    RATES = ('effective_judgement_rate', 'tool_support_rate', 'required_test_completion_rate')

    def test_over_a_zero_denominator_every_rate_is_none_and_none_is_measured(self):
        for name in self.RATES:
            with self.subTest(rate=name, what='a number'):
                doc = self.zero_denominator(**{name: 1.0})
                doc['coverage']['states'][name] = 'measured'
                self.assertTrue(any(name in p for p in self.problems(doc)), self.problems(doc))
            with self.subTest(rate=name, what='measured without a number'):
                doc = self.zero_denominator()
                doc['coverage']['states'][name] = 'measured'
                self.assertTrue(any(name in p and 'measured' in p for p in self.problems(doc)), self.problems(doc))

    def test_with_no_scheduled_case_the_completion_rate_is_none(self):
        doc = fixture('report-blocked-no-commit')
        doc['execution_records'] = []
        doc['coverage'].update(denominator=3, blocked=0, unsupported=3, effective_judgement_rate=0.0, tool_support_rate=0.0,
                               required_test_completion_rate=None,
                               states={'effective_judgement_rate': 'measured', 'tool_support_rate': 'measured',
                                       'required_test_completion_rate': 'insufficient_data'})
        repackaged(doc)
        self.assertEqual(self.problems(doc), [])
        doc['coverage']['required_test_completion_rate'] = 1.0
        doc['coverage']['states']['required_test_completion_rate'] = 'measured'
        self.assertTrue(any('required_test_completion_rate' in p for p in self.problems(doc)), self.problems(doc))

    def test_a_zero_denominator_is_not_applicable_only_when_something_was_excluded(self):
        excluded = [{'ref': 'nextjs-routes', 'reason': 'no Next.js application', 'confirmed_by': 'owner', 'version': 'v1'}]
        for name in self.RATES:
            with self.subTest(rate=name, what='not_applicable with nothing excluded'):
                doc = self.zero_denominator()
                doc['coverage']['states'][name] = 'not_applicable'
                self.assertTrue(any(name in p and 'not_applicable' in p for p in self.problems(doc)), self.problems(doc))
            with self.subTest(rate=name, what='insufficient_data although something was excluded'):
                doc = self.zero_denominator(excluded=excluded)
                self.assertTrue(any(name in p and 'insufficient_data' in p for p in self.problems(doc)), self.problems(doc))
        every = self.zero_denominator(excluded=excluded)
        for name in self.RATES:
            every['coverage']['states'][name] = 'not_applicable'
        self.assertEqual(self.problems(every), [])

    EXCLUDED_SCOPE = {'ref': 'rls-views', 'reason': 'no views', 'confirmed_by': 'owner', 'version': 'v1'}

    def with_a_scope_and_a_record_excluded(self):
        """report-valid with one unsupported scope excluded and its first execution record left out with it."""
        doc = valid_report()
        cov, first = doc['coverage'], doc['execution_records'][0]
        self.assertIn(first['result'], ('passed', 'failed'))
        cov['excluded'] = [self.EXCLUDED_SCOPE]
        cov['excluded_record_ids'] = [first['id']]
        cov['denominator'] -= 2
        cov['unsupported'] -= 1
        cov['executed'] -= 1
        cov['valid_judgements'] -= 1
        cases = len(doc['execution_records']) - 1
        cov['effective_judgement_rate'] = cov['valid_judgements'] / cov['denominator']
        cov['tool_support_rate'] = (cov['denominator'] - cov['unsupported']) / cov['denominator']
        cov['required_test_completion_rate'] = cov['executed'] / cases
        return doc

    def test_with_exclusions_the_denominator_and_the_completion_rate_are_still_counted(self):
        self.assertEqual(self.problems(self.with_a_scope_and_a_record_excluded()), [])

    def test_with_exclusions_a_wrong_denominator_is_refused(self):
        for change in (1, -1):
            with self.subTest(change=change):
                doc = self.with_a_scope_and_a_record_excluded()
                doc['coverage']['denominator'] += change
                self.assertTrue(any('denominator' in p for p in self.problems(doc)), self.problems(doc))

    def test_with_exclusions_a_wrong_completion_rate_is_refused(self):
        for wrong in (1.0, 0.0):
            doc = self.with_a_scope_and_a_record_excluded()
            if doc['coverage']['required_test_completion_rate'] == wrong:
                continue
            with self.subTest(wrong=wrong):
                doc['coverage']['required_test_completion_rate'] = wrong
                self.assertTrue(any('required_test_completion_rate' in p for p in self.problems(doc)), self.problems(doc))

    def test_a_record_left_out_must_be_a_record_of_the_report_named_once_and_rest_on_an_exclusion(self):
        doc = self.with_a_scope_and_a_record_excluded()
        doc['coverage']['excluded_record_ids'] = ['exec-9999']
        self.assertTrue(any('no execution record' in p for p in self.problems(doc)), self.problems(doc))
        doc = self.with_a_scope_and_a_record_excluded()
        doc['coverage']['excluded_record_ids'] *= 2
        self.assertTrue(any('more than once' in p for p in self.problems(doc)), self.problems(doc))
        doc = valid_report()
        doc['coverage']['excluded_record_ids'] = [doc['execution_records'][0]['id']]
        self.assertTrue(any('nothing is excluded' in p for p in self.problems(doc)), self.problems(doc))

    def test_when_every_record_is_left_out_the_completion_rate_is_not_applicable_and_has_no_number(self):
        doc = valid_report()
        cov = doc['coverage']
        cov['excluded'] = [{**self.EXCLUDED_SCOPE, 'ref': 'public.documents'}]  # an inventoried item, no scope
        cov['excluded_record_ids'] = [e['id'] for e in doc['execution_records']]
        left = len(cov['unsupported_items'])
        self.assertGreater(left, 0)
        cov.update(denominator=left, executed=0, valid_judgements=0, blocked=0, errors=0, untested=0, cancelled=0,
                   unsupported=left, effective_judgement_rate=0.0, tool_support_rate=0.0,
                   required_test_completion_rate=None)
        cov['states']['required_test_completion_rate'] = 'not_applicable'
        self.assertEqual(self.problems(doc), [])
        cov['required_test_completion_rate'] = 1.0
        cov['states']['required_test_completion_rate'] = 'measured'
        self.assertTrue(any('required_test_completion_rate' in p for p in self.problems(doc)), self.problems(doc))

    def test_with_exclusions_the_denominator_may_be_smaller_than_the_records_say(self):
        doc = valid_report()
        doc['coverage']['excluded'] = [{'ref': 'rls-views', 'reason': 'no views', 'confirmed_by': 'owner', 'version': 'v1'}]
        doc['coverage']['denominator'] -= 1
        doc['coverage']['unsupported'] -= 1
        doc['coverage']['effective_judgement_rate'] = doc['coverage']['valid_judgements'] / doc['coverage']['denominator']
        doc['coverage']['tool_support_rate'] = 1.0
        self.assertEqual(self.problems(doc), [])

    def test_coverage_counts_must_agree_with_execution_records(self):
        # P0-3, TK-EVD-008: mathematically self-consistent coverage numbers that contradict execution_records are refused
        doc = fixture('report-partial-fault')
        # report-partial-fault has 1 failed + 3 blocked execution_records and 1 unsupported_item (denominator=5)
        # Tamper: claim all 4 execution records were executed & valid, and 0 blocked (rates remain arithmetically consistent)
        tampered = copy.deepcopy(doc)
        tampered['coverage'].update(executed=4, valid_judgements=4, blocked=0, errors=0,
                                    effective_judgement_rate=0.8, required_test_completion_rate=1.0)
        probs = self.problems(tampered)
        self.assertTrue(any('executed' in p and 'matching execution records' in p for p in probs), probs)
        self.assertTrue(any('blocked' in p and 'matching execution records' in p for p in probs), probs)
        # Tamper: reclassify 3 blocked records as 3 errors while keeping denominator and sum unchanged
        swapped = copy.deepcopy(doc)
        swapped['coverage'].update(blocked=0, errors=3)
        probs = self.problems(swapped)
        self.assertTrue(any('errors' in p and 'matching execution records' in p for p in probs), probs)
        # Tamper: shift a blocked execution record into unsupported while inventory.completeness is complete
        shifted = copy.deepcopy(doc)
        shifted['coverage'].update(blocked=2, unsupported=2, tool_support_rate=0.6)
        probs = self.problems(shifted)
        self.assertTrue(any('unsupported' in p and 'complete' in p for p in probs), probs)
        # Legitimate unloaded module case: inventory.completeness is unknown, so a case may be counted as unsupported
        shifted['coverage']['inventory']['completeness'] = 'unknown'
        shifted['coverage']['claim'] = 'known_scope_only'
        self.assertEqual(self.problems(shifted), [])
        # Tamper: report fewer unsupported than non-excluded unsupported_items
        under = copy.deepcopy(doc)
        under['coverage'].update(unsupported=0, blocked=4, tool_support_rate=1.0)
        probs = self.problems(under)
        self.assertTrue(any('unsupported' in p and 'less than' in p for p in probs), probs)


class RenderCoverage(unittest.TestCase):
    """The 覆蓋 section of the Markdown report: the numbers, the rates, what is unresolved and what was left out,
    with a zero denominator shown as missing data, never as full coverage (TK-EVD-009)."""

    def section(self, doc):
        md = report.render_markdown(doc)
        return md[md.index('## 覆蓋'):]

    def test_a_complete_run_shows_counts_rates_and_the_claim(self):
        text = self.section(valid_report())
        for line in ('- 盤點來源：sql-rls-v2 extraction of supabase/migrations/*.sql',
                     '- 盤點完整性：完整；宣告範圍：整個範圍；擷取規則 sql-rls-v2、支援版本 postgresql-17',
                     '- 分母 4、已執行 3、有效判定 3、受阻 0、錯誤 0、未測 0、取消 0、不支援 1',
                     '- 有效判定率：75.0%；工具支援率：75.0%；必要測試完成率：100.0%',
                     '- 資料表與政策：已盤點 14、已啟用 RLS 5、尚無政策 0、未解析 0、已判定 3'):
            self.assertIn(line, text)

    def test_an_unread_project_says_it_covers_only_what_is_known(self):
        text = self.section(fixture('report-blocked-no-commit'))
        self.assertIn('- 盤點完整性：未知；宣告範圍：只涵蓋已知範圍', text)
        self.assertIn('  - 未解析：`(project)`（preflight blocked; the project files were not read）', text)
        self.assertIn('- 有效判定率：0.0%；工具支援率：40.0%；必要測試完成率：0.0%', text)

    def test_unresolved_content_names_its_file_and_line(self):
        doc = valid_report()
        doc['coverage']['inventory'].update(completeness='unknown', unresolved=[
            {'file': 'supabase/migrations/001.sql', 'line': 7, 'reason': 'table name has no schema'}])
        doc['coverage']['claim'] = 'known_scope_only'
        self.assertIn('  - 未解析：`supabase/migrations/001.sql:7`（table name has no schema）', self.section(doc))

    def test_a_zero_denominator_shows_missing_data_never_a_percentage(self):
        doc = CoverageRecord.zero_denominator(CoverageRecord())
        text = self.section(doc)
        self.assertIn('- 有效判定率：資料不足；工具支援率：資料不足；必要測試完成率：資料不足', text)
        self.assertNotIn('%', text)

    def test_everything_excluded_with_a_reason_shows_not_applicable(self):
        doc = CoverageRecord.zero_denominator(CoverageRecord())
        doc['coverage']['excluded'] = [{'ref': 'nextjs-routes', 'reason': 'no Next.js application',
                                        'confirmed_by': 'owner', 'version': 'v1'}]
        for name in doc['coverage']['states']:
            doc['coverage']['states'][name] = 'not_applicable'
        self.assertIn('- 有效判定率：不適用；工具支援率：不適用；必要測試完成率：不適用', self.section(doc))

    def test_what_needs_supplementary_observation_is_marked_and_the_rest_is_not(self):
        doc = valid_report()
        doc['coverage']['unsupported_items'] = [
            {'scope': 'nextjs-routes', 'reason': 'framework module not loaded', 'needs_supplement': True}]
        self.assertIn('  - 不支援：`nextjs-routes`（framework module not loaded；需補充觀測）', self.section(doc))
        plain = valid_report()['coverage']['unsupported_items'][0]
        self.assertIn(f'  - 不支援：`{plain["scope"]}`（{plain["reason"]}）', self.section(valid_report()))

    def test_exclusions_and_refused_exclusions_are_listed(self):
        doc = valid_report()
        doc['coverage']['excluded'] = [{'ref': 'nextjs-routes', 'reason': 'no Next.js application',
                                        'confirmed_by': 'owner', 'version': 'v1'}]
        doc['coverage']['rejected_exclusions'] = [{'ref': 'rls-views', 'problem': 'missing reason'}]
        text = self.section(doc)
        self.assertIn('  - 排除：`nextjs-routes`（no Next.js application；確認者 owner、版本 v1）', text)
        self.assertIn('  - 被拒絕的排除：`rls-views`（missing reason）', text)


class UnlistedFields(unittest.TestCase):
    """CODING_STANDARDS.md rule 9: a field the schema does not list is a validation problem, not silently kept."""

    def test_unlisted_evidence_field_is_rejected(self):
        for i in (0, 1):  # an observer and an actor piece of evidence
            with self.subTest(evidence=i):
                doc = valid_report()
                doc['execution_records'][0]['evidence'][i]['raw_password'] = 'x'
                problems = report.validate(doc)
                self.assertTrue(any('raw_password' in p for p in problems), problems)

    def test_unlisted_request_or_response_field_is_rejected(self):
        for part in ('request', 'response'):
            with self.subTest(part=part):
                doc = valid_report()
                doc['execution_records'][0]['evidence'][1][part]['authorization'] = 'Bearer x'
                problems = report.validate(doc)
                self.assertTrue(any('authorization' in p for p in problems), problems)

    def test_unlisted_observation_field_is_rejected(self):
        doc = valid_report()
        doc['execution_records'][0]['evidence'][0]['observation']['row_body'] = 'private text'
        problems = report.validate(doc)
        self.assertTrue(any('row_body' in p for p in problems), problems)

    def test_unlisted_execution_record_field_is_rejected(self):
        doc = valid_report()
        doc['execution_records'][0]['observer_password'] = 'x'
        problems = report.validate(doc)
        self.assertTrue(any('observer_password' in p for p in problems), problems)


class DenialChecks(unittest.TestCase):
    """TK-DYN-001: a denial case passes only when all four checks were made and hold."""

    # The four checks of TK-DYN-001, in the spec's order.
    CHECKS = ['resource_and_control', 'identity', 'no_disclosure_or_change', 'response_and_side_effects']

    def passed_record(self, doc):
        return next(e for e in doc['execution_records'] if e['result'] == 'passed')

    # TK-DYN-001
    def test_passed_record_missing_any_check_is_rejected(self):
        for check in self.CHECKS:
            with self.subTest(removed=check):
                doc = valid_report()
                del self.passed_record(doc)['checks'][check]
                problems = report.validate(doc)
                self.assertTrue(any(check in p for p in problems), problems)

    def test_passed_record_without_checks_is_rejected(self):
        doc = valid_report()
        del self.passed_record(doc)['checks']
        self.assertTrue(any('checks' in p for p in report.validate(doc)))

    def test_passed_record_with_a_failing_check_is_rejected(self):
        for check in self.CHECKS:
            with self.subTest(failing=check):
                doc = valid_report()
                self.passed_record(doc)['checks'][check] = False
                problems = report.validate(doc)
                self.assertTrue(any(check in p for p in problems), problems)

    def test_failed_record_may_hold_failing_checks(self):
        doc = valid_report()
        failed = next(e for e in doc['execution_records'] if e['result'] == 'failed')
        self.assertIn(False, failed['checks'].values())
        self.assertEqual(report.validate(doc), [])

    def test_check_values_are_booleans(self):
        doc = valid_report()
        doc['execution_records'][0]['checks']['identity'] = 'yes'
        self.assertNotEqual(report.validate(doc), [])


class ObservationPoints(unittest.TestCase):
    """TK-IDN-010: the ExecutionRecord states when each observation was made."""

    def observer_evidence(self, doc):
        return next(ev for ev in doc['execution_records'][0]['evidence'] if ev['channel'] == 'observer')

    def test_observation_without_a_point_is_rejected(self):
        doc = valid_report()
        del self.observer_evidence(doc)['point']
        self.assertTrue(any('point' in p for p in report.validate(doc)))

    def test_observation_points_of_the_spec_are_accepted(self):
        for point in ('before', 'after', 'after_background'):  # 執行前、執行後、背景工作完成後
            with self.subTest(point=point):
                doc = valid_report()
                ev = self.observer_evidence(doc)
                ev['point'] = point
                ev['digest'] = report.evidence_digest(ev)
                self.assertEqual(report.validate(doc), [])

    def test_unknown_observation_point_is_rejected(self):
        doc = valid_report()
        self.observer_evidence(doc)['point'] = 'whenever'
        self.assertNotEqual(report.validate(doc), [])


class AllowedCases(unittest.TestCase):
    """A case whose requirement allows the access (e.g. public data) passes when access was granted."""

    def allowed(self, doc, granted=True):
        # An allowed case rests on an item whose rule allows the access (TK-REQ-016).
        doc['requirements'].append({'id': 'S1-ANNOUNCEMENTS-PUBLIC-READ', 'source': 'S1', 'rule': 'allow',
                                    'statement': 'Anyone may read announcements.', 'status': 'accepted',
                                    'out_of_scope': False,
                                    'confirmation': {'by': 'app-owner', 'at': '2026-11-01T09:00:00Z', 'version': 1}})
        e = doc['execution_records'][1]
        e.update(requirement_id='S1-ANNOUNCEMENTS-PUBLIC-READ', requirement_version=1)
        e['case_kind'] = 'allowed'
        e['checks'] = {'access_granted': granted}
        return doc

    def exception(self, doc):
        """An allowed case on the deny item of the example report, made a 合法例外; returns the case's test_id."""
        doc['findings'] = []
        doc['review_summary'] = dict.fromkeys(doc['review_summary'], 0)  # no finding left to review
        doc['requirements'][0].update(status='modified')
        doc['requirements'][0]['confirmation']['expiry'] = '2027-05-01T00:00:00Z'
        e = doc['execution_records'][1]
        e.update(case_kind='allowed', checks={'access_granted': True})
        return repackaged(doc), e['test_id']

    def test_a_legitimate_exception_allows_only_the_tests_it_lists(self):
        # TK-DYN-003: the item's rule is deny; only its allowed tests are judged by allow (〈定義：確認清單〉 修改).
        doc, test_id = self.exception(valid_report())
        doc['requirements'][0]['confirmation']['allowed_tests'] = [test_id]
        self.assertEqual(report.validate(doc), [])
        for change in ({'confirmation': dict(doc['requirements'][0]['confirmation'], allowed_tests=['ANOTHER-TEST'])},
                       {'status': 'accepted'}):  # only a modified item can be a 合法例外
            with self.subTest(change=change):
                bad = copy.deepcopy(doc)
                bad['requirements'][0].update(change)
                problems = report.validate(bad)
                self.assertTrue(any('execution_records/1' in p and "rule 'deny'" in p and 'TK-REQ-016' in p
                                    for p in problems), problems)

    def test_a_denial_case_a_legitimate_exception_lists_keeps_the_items_rule(self):
        doc, test_id = self.exception(valid_report())
        denial = doc['execution_records'][0]
        doc['requirements'][0]['confirmation']['allowed_tests'] = [test_id, denial['test_id']]
        self.assertEqual(report.validate(doc), [])  # the denial case stays judged by deny

    def test_passed_allowed_case_needs_no_denial_checks(self):
        self.assertEqual(report.validate(self.allowed(valid_report())), [])

    def test_passed_allowed_case_needs_granted_access(self):
        self.assertNotEqual(report.validate(self.allowed(valid_report(), granted=False)), [])

    def test_denial_case_still_needs_its_four_checks(self):
        doc = valid_report()
        doc['execution_records'][1]['case_kind'] = 'denial'
        doc['execution_records'][1]['checks'] = {'access_granted': True}
        self.assertNotEqual(report.validate(doc), [])


class Stages(unittest.TestCase):
    """TK-RUN-001: the report records every stage of 〈定義：工作階段〉 and its status."""

    # 前置檢查、靜態與架構分析、模型審查、威脅與測試規劃、動態執行、判定與報告.
    STAGES = ['preflight', 'static_analysis', 'model_review', 'threat_planning', 'dynamic_execution',
              'judgement_report']

    def test_report_without_stages_is_rejected(self):
        doc = valid_report()
        del doc['stages']
        self.assertTrue(any('stages' in p for p in report.validate(doc)))

    def test_every_spec_stage_must_be_listed(self):
        for stage in self.STAGES:
            with self.subTest(missing=stage):
                doc = valid_report()
                doc['stages'] = [s for s in doc['stages'] if s['stage'] != stage]
                problems = report.validate(doc)
                self.assertTrue(any(stage in p for p in problems), problems)

    def test_unknown_stage_status_is_rejected(self):
        doc = valid_report()
        doc['stages'][0]['status'] = 'probably-fine'
        self.assertNotEqual(report.validate(doc), [])

    def test_stage_that_did_not_complete_needs_a_reason(self):
        for status in ('failed', 'blocked', 'not_run'):
            with self.subTest(status=status):
                doc = valid_report()
                doc['stages'][4] = {'stage': 'dynamic_execution', 'status': status}
                self.assertNotEqual(report.validate(doc), [])


class EnvironmentInReport(unittest.TestCase):
    """TK-SCP-001, TK-ENV-007, TK-EVD-005, TK-EVD-008: environment carries unsupported and known_differences,
    is rendered in Markdown, and cannot claim completed/partial, run tests, or claim whole_scope when versions are
    outside the support matrix."""

    def unsupported_report(self, item='docker-engine 99.0.0 (matrix 29.1.3)'):
        doc = valid_report()
        reason = f'environment outside support matrix (TK-SCP-001): {item}'
        doc['status'] = 'blocked'
        doc['status_reason'] = reason
        doc['stages'][4] = {'stage': 'dynamic_execution', 'status': 'blocked', 'reason': reason}
        doc['environment']['unsupported'] = [item]
        doc['findings'] = []
        doc['review_summary'] = dict.fromkeys(doc['review_summary'], 0)
        for e in doc['execution_records']:
            e['result'] = 'unsupported'
            e['error'] = reason
            e['evidence'] = []
            e.pop('checks', None)
            e.pop('approval_id', None)
            e.pop('authorization_checked_at', None)  # nothing was sent (#238)
        cov = doc['coverage']
        cov['unsupported_items'].append({'scope': f'environment:{item}',
                                         'reason': 'version outside support matrix (TK-SCP-001)'})
        cov['denominator'] = len(doc['execution_records']) + len(cov['unsupported_items'])
        cov['executed'] = 0
        cov['valid_judgements'] = 0
        cov['blocked'] = 0
        cov['errors'] = 0
        cov['untested'] = 0
        cov['cancelled'] = 0
        cov['unsupported'] = cov['denominator']
        cov['effective_judgement_rate'] = 0.0
        cov['tool_support_rate'] = 0.0
        cov['required_test_completion_rate'] = 0.0
        cov['tables_and_policies']['judged'] = 0
        cov['claim'] = 'known_scope_only'
        return repackaged(doc)

    def test_environment_schema_requires_all_four_fields_forbids_extras_and_checks_stage_presence(self):
        for missing in ('mode', 'profile_digest', 'unsupported', 'known_differences', 'isolation', 'test_data'):
            with self.subTest(missing=missing):
                doc = valid_report()
                del doc['environment'][missing]
                self.assertTrue(any('environment' in p for p in report.validate(doc)))
        doc = valid_report()
        doc['environment']['observer_password'] = 'secret'
        self.assertTrue(any('observer_password' in p for p in report.validate(doc)))

        missing_env = valid_report()
        del missing_env['environment']
        self.assertTrue(any('environment: required' in p for p in report.validate(missing_env)))

        not_run_with_env = fixture('report-blocked-no-commit')
        not_run_with_env['environment'] = valid_report()['environment']
        self.assertTrue(any('environment: must be omitted' in p for p in report.validate(not_run_with_env)))

    # TK-ENV-007
    def test_unsupported_environment_enforces_blocked_stage_unrun_tests_known_scope_and_coverage_item(self):
        item = 'docker-engine 99.0.0 (matrix 29.1.3)'
        base = self.unsupported_report(item)
        self.assertEqual(report.validate(base), [])

        for bad_status in ('completed', 'partial'):
            with self.subTest(status=bad_status):
                wrong = copy.deepcopy(base)
                wrong['status'] = bad_status
                self.assertTrue(any("status must be 'blocked'" in p for p in report.validate(wrong)))

        bad_stage = copy.deepcopy(base)
        bad_stage['stages'][4] = {'stage': 'dynamic_execution', 'status': 'completed'}
        self.assertTrue(any("dynamic_execution must be 'blocked'" in p for p in report.validate(bad_stage)))

        ran_test = copy.deepcopy(base)
        ran_test['execution_records'][0]['result'] = 'passed'
        ran_test['coverage']['executed'] = 1
        ran_test['coverage']['valid_judgements'] = 1
        ran_test['coverage']['unsupported'] -= 1
        ran_test['coverage']['effective_judgement_rate'] = 1 / ran_test['coverage']['denominator']
        ran_test['coverage']['tool_support_rate'] = 1 / ran_test['coverage']['denominator']
        ran_test['coverage']['required_test_completion_rate'] = 1 / len(ran_test['execution_records'])
        self.assertTrue(any('no test runs against an unverified environment' in p for p in report.validate(ran_test)))

        whole = copy.deepcopy(base)
        whole['coverage']['claim'] = 'whole_scope'
        self.assertTrue(any('whole_scope' in p for p in report.validate(whole)))

        dropped = copy.deepcopy(base)
        dropped['coverage']['unsupported_items'].pop()
        dropped['coverage']['denominator'] -= 1
        dropped['coverage']['unsupported'] -= 1
        self.assertTrue(any(f'environment:{item}' in p for p in report.validate(dropped)))

    def test_isolation_is_required_whole_and_only_records_a_blocked_stack(self):
        """〈定義：E1 隔離〉 紀錄: every field, no other, and no way to report a stack that was not blocked."""
        self.assertEqual(report.validate(valid_report()), [])
        for missing in ('outbound', 'method', 'host_access', 'containers_checked', 'resource_limits', 'limits'):
            with self.subTest(missing=missing):
                doc = valid_report()
                del doc['environment']['isolation'][missing]
                self.assertTrue(any('isolation' in p for p in report.validate(doc)))
        for field, value in (('outbound', 'open'), ('method', 'no-masquerade'), ('containers_checked', []), ('limits', []),
                             ('resource_limits', {}), ('resource_limits', {'cpus': 0, 'memory_mb': 2048, 'pids': 1024}),
                             ('resource_limits', {'cpus': 2, 'memory_mb': 2048, 'pids': 1024, 'disk_mb': 1}),
                             ('observer_password', 'secret')):
            with self.subTest(field=field):
                doc = valid_report()
                doc['environment']['isolation'][field] = value
                self.assertTrue(any('isolation' in p for p in report.validate(doc)), field)

    BUILD = {'image': 'public.ecr.aws/docker/library/busybox:1.37.0@sha256:' + 'a' * 64, 'user': '65534:65534',
             'network': 'none', 'limits': {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024, 'seconds': 600},
             'not_covered': ['the sandbox is a container on the host kernel'],
             'commands': [{'exit_code': 0, 'limit': None, 'seconds': 1.5}, {'exit_code': 0, 'limit': None, 'seconds': 0.2}]}

    def with_build(self, **changes):
        doc = valid_report()
        doc['environment']['build_sandbox'] = {**copy.deepcopy(self.BUILD), **changes}
        return repackaged(doc)

    def test_the_build_sandbox_is_stated_as_absent_or_recorded_whole(self):
        """〈定義：建置沙盒〉 紀錄: null when the recipe has no build command, else every field."""
        self.assertIsNone(valid_report()['environment']['build_sandbox'])
        self.assertEqual(report.validate(self.with_build()), [])
        doc = valid_report()
        del doc['environment']['build_sandbox']
        self.assertTrue(any('build_sandbox' in p for p in report.validate(doc)))
        for missing in self.BUILD:
            with self.subTest(missing=missing):
                doc = self.with_build()
                del doc['environment']['build_sandbox'][missing]
                self.assertTrue(report.validate(doc))

    def test_a_report_cannot_record_a_build_that_failed_ran_into_a_limit_or_had_a_network(self):
        # a build that did not complete blocks the environment: such a run has no environment summary at all
        for changes in ({'network': 'bridge'}, {'commands': []}, {'not_covered': []},
                        {'commands': [{'exit_code': 1, 'limit': None, 'seconds': 1}]},
                        {'commands': [{'exit_code': 0, 'limit': 'pids', 'seconds': 1}]},
                        {'commands': [{'exit_code': 0, 'limit': None, 'seconds': 1, 'output': 'text of the build'}]},
                        {'image': 'busybox:latest'},
                        {'limits': {'cpus': 2, 'memory_mb': 2048, 'pids': 256, 'disk_mb': 1024}}):
            with self.subTest(changes=changes):
                self.assertTrue(report.validate(self.with_build(**changes)))

    def test_markdown_shows_the_build_sandbox_or_that_nothing_was_built(self):
        self.assertIn('- **建置沙盒（TK-SBX-008）**：配方沒有建置命令，未執行任何建置', report.render_markdown(valid_report()))
        md = report.render_markdown(self.with_build(not_covered=['shares the kernel <!-- hidden']))
        self.assertIn('- **建置沙盒（TK-SBX-008）**：2 個建置命令在沙盒內完成；映像 '
                      '`public.ecr.aws/docker/library/busybox:1.37.0@sha256:' + 'a' * 64 + '`，'
                      '身分 `65534:65534`（非特權、無能力），無網路，來源唯讀', md)
        self.assertIn('  - 資源限制（TK-SBX-003）：CPU 2 核、記憶體 2048 MB、程序數 256、磁碟 1024 MB、執行時間 600 秒', md)
        self.assertIn('    - shares the kernel', md)
        self.assertNotIn('<!--', re.sub(r'(`+).*?\1', '', md))

    def test_markdown_shows_the_isolation_and_what_it_does_not_cover(self):
        doc = valid_report()
        doc['environment']['isolation']['limits'] = ['shares the host kernel <!-- hidden']
        md = report.render_markdown(doc)
        self.assertIn('- **每個容器的資源限制（TK-SBX-003）**：CPU 2 核、記憶體 2048 MB、程序數 1024', md)
        self.assertIn('- **對外連線（TK-SBX-004）**：已阻擋（內部網路：不與其他網路互通，不解析外部名稱，不發布連接埠）', md)
        self.assertIn('- **宿主機入口（TK-ENV-008，只在本機回送位址）**：`127.0.0.1:54321 -> kong:8000`、`127.0.0.1:54322 -> db:5432`', md)
        self.assertIn('`auth`、`db`、`kong`、`rest`', md)
        self.assertIn('- **隔離未涵蓋的範圍**：', md)
        self.assertIn('shares the host kernel', md)
        self.assertNotIn('<!--', re.sub(r'(`+).*?\1', '', md))

    def test_the_test_data_record_is_required_whole(self):
        """TK-SBX-011, TK-SBX-012 in the report."""
        for path in (('synthetic_statement',), ('domain_exceptions',), ('synthetic_statement', 'method'),
                     ('synthetic_statement', 'confirmed_by'), ('synthetic_statement', 'confirmed_at')):
            with self.subTest(path=path):
                doc = valid_report()
                target = doc['environment']['test_data']
                for key in path[:-1]:
                    target = target[key]
                del target[path[-1]]
                self.assertTrue(any('test_data' in p for p in report.validate(doc)))
        doc = valid_report()
        doc['environment']['test_data']['domain_exceptions'] = [{'account': 'billing@partner.io', 'reason': 'sandbox'}]
        self.assertNotEqual(report.validate(doc), [])

    def test_markdown_shows_the_statement_and_marks_a_domain_exception_as_approved_by_one_person(self):
        doc = valid_report()
        md = report.render_markdown(doc)
        self.assertIn('- **合成資料來源聲明（TK-SBX-011）**：written by hand for this sample；確認者 sample-maintainer，'
                      '`2026-11-04T00:00:00Z`', md)
        self.assertNotIn('網域例外', md)
        doc['environment']['test_data']['domain_exceptions'] = [
            {'account': 'billing@partner.io', 'reason': 'the payment sandbox <!-- only mails real domains',
             'confirmed_by': 'app-owner', 'confirmed_at': '2026-11-04T00:00:00Z'}]
        md = report.render_markdown(doc)
        self.assertIn('- **網域例外（TK-SBX-012，單人核准，尚無第二人核准）**：`billing@partner.io`；理由：', md)
        self.assertIn('確認者 app-owner', md)
        self.assertNotIn('<!--', re.sub(r'(`+).*?\1', '', md))

    def test_markdown_renders_known_differences_missing_environment_and_unsupported_versions_safely(self):
        md = report.render_markdown(valid_report())
        self.assertIn('## 測試環境與差異', md)
        self.assertIn('E1 local stack', md)
        self.assertNotIn('支援矩陣外版本', md)

        no_env = report.render_markdown(fixture('report-blocked-no-commit'))
        self.assertIn('## 測試環境與差異', no_env)
        self.assertIn('未建立測試環境', no_env)

        item = 'service rest img:0` <!-- hidden'
        rendered = report.render_markdown(self.unsupported_report(item))
        self.assertIn('支援矩陣外版本', rendered)
        self.assertIn(f'``environment:{item}``', rendered)  # backtick cannot close the inline code span early
        outside_code = re.sub(r'(`+).*?\1', '', rendered)
        self.assertNotIn('<!--', outside_code)
        self.assertIn('## 覆蓋', rendered)


class TheAuthorizationARunNamesIsChecked(unittest.TestCase):
    """〈定義：測試授權紀錄〉 報告 (TK-ENV-001, #114): a report cannot claim tests ran under an authorization or an
    approval that did not allow them."""

    def with_approval(self):
        doc = fixture('report-valid')
        ran = next(e for e in doc['execution_records'] if e['result'] == 'passed')
        ran['approval_id'] = 'APR-001'
        return doc, ran

    def refused(self, doc, expected):
        problems = report.validate(doc)
        self.assertTrue(any(expected in p for p in problems), problems)

    def test_a_report_with_an_approval_that_allowed_its_test_is_valid(self):
        doc, _ = self.with_approval()
        self.assertEqual(report.validate(doc), [])

    def test_a_run_that_sent_tests_must_name_its_authorization(self):
        doc = fixture('report-valid')
        del doc['authorization']
        self.refused(doc, 'lists the authorization it ran under')

    def test_a_test_that_was_not_sent_names_no_approval(self):
        # not sent: blocked with no actor request in its evidence (#238)
        doc, ran = self.with_approval()
        ran['result'] = 'blocked'
        ran.pop('checks', None)
        ran['evidence'] = [ev for ev in ran['evidence'] if ev['channel'] != 'actor']
        self.refused(doc, 'a test that was not sent names no approval')

    def blocked_after_a_send(self):
        """The report of a scripted run with one case: a DELETE whose control operation (the owner's DELETE of the
        control row) went out under APR-DELETE, after which the observer found no row under test, so the case was
        blocked (#238). Returns (report, its record)."""
        from toolkit import scan
        from toolkit.tests import scripted
        from toolkit.tests.test_scripted_run import cases
        world = scripted.World(attempt=(403, None))
        world.rows.clear()
        doc = scan.run(cases(('DELETE-same-tenant', 'DEL', {})), prepare=scripted.prepare_with(world)[0]).report
        ran = doc['execution_records'][0]
        self.assertEqual((ran['result'], ran.get('approval_id')), ('blocked', 'APR-DELETE'))
        return doc, ran

    def test_a_case_blocked_after_it_sent_a_request_names_the_approval_it_was_sent_under(self):
        doc, _ = self.blocked_after_a_send()
        self.assertEqual(report.validate(doc), [])

    def test_a_case_blocked_after_it_sent_a_request_was_sent_inside_the_period_and_the_approval(self):
        doc, ran = self.blocked_after_a_send()
        ran['authorization_checked_at'] = doc['authorization']['valid_until']  # the period's end is outside it
        self.refused(doc, 'the test was sent outside the authorized period')
        doc, ran = self.blocked_after_a_send()
        del ran['authorization_checked_at']
        self.refused(doc, 'a test that was sent records when its authorization was checked')

    def test_a_run_whose_only_send_was_a_case_blocked_after_it_must_name_its_authorization(self):
        doc, _ = self.blocked_after_a_send()
        del doc['authorization']
        self.refused(doc, 'lists the authorization it ran under')

    def test_a_blocked_case_that_names_a_send_time_but_sent_nothing_is_refused(self):
        doc, ran = self.blocked_after_a_send()
        ran['evidence'] = [ev for ev in ran['evidence'] if ev['channel'] != 'actor']
        del ran['approval_id']
        self.refused(doc, 'a test that was not sent records no send time')

    def test_a_blocked_case_that_names_an_approval_but_sent_nothing_is_refused(self):
        doc, ran = self.blocked_after_a_send()
        ran['evidence'] = [ev for ev in ran['evidence'] if ev['channel'] != 'actor']
        self.refused(doc, 'a test that was not sent names no approval')

    def test_an_approval_by_the_operator_is_refused_however_the_name_is_written(self):
        for by in ('tester', ' TESTER ', 'ｔｅｓｔｅｒ', 'tes\u200bter'):
            with self.subTest(by=by):
                doc, _ = self.with_approval()
                doc['authorization']['extra_approvals'][0]['by'] = by
                self.refused(doc, 'was given by the operator')

    def test_an_approval_given_after_or_expired_before_the_check_is_refused(self):
        for field, value, expected in (('at', '2026-11-01T11:00:00Z', 'was given after the run checked it'),
                                       ('valid_until', '2026-11-01T09:00:00Z', 'had expired when the run checked it'),
                                       ('valid_until', '2026-11-01T09:59:58Z', 'had expired when the run checked it')):
            with self.subTest(field=field, value=value):
                doc, _ = self.with_approval()
                doc['authorization']['extra_approvals'][0][field] = value
                self.refused(doc, expected)

    def test_an_authorization_checked_outside_its_period_is_refused(self):
        for checked in ('2025-12-31T23:59:59Z', '2026-12-01T00:00:00Z'):
            with self.subTest(checked=checked):
                doc = fixture('report-valid')
                doc['authorization']['checked_at'] = checked
                self.refused(doc, 'outside its period')

    def test_a_test_that_was_sent_records_when_its_authorization_was_checked(self):
        # #216: the authorization is checked again before each send, and the record says when
        doc = fixture('report-valid')
        for e in doc['execution_records']:
            if e['result'] in report.RAN:
                del e['authorization_checked_at']
        self.refused(doc, 'records when its authorization was checked before it was sent')

    def test_a_test_sent_outside_the_authorized_period_is_refused(self):
        for checked in ('2026-10-31T23:59:59Z', '2026-12-01T00:00:00Z'):
            with self.subTest(checked=checked):
                doc, ran = self.with_approval()
                ran['authorization_checked_at'] = checked
                self.refused(doc, 'was sent outside the authorized period')

    def test_an_approval_expired_when_its_test_was_sent_is_refused(self):
        # valid when the run started (09:59:58), expired by the time this test was sent
        doc, ran = self.with_approval()
        doc['authorization']['extra_approvals'][0]['valid_until'] = '2026-11-01T10:00:02Z'
        ran['authorization_checked_at'] = '2026-11-01T10:00:03Z'
        self.refused(doc, "approval 'APR-001' had expired when its test was sent")

    def test_the_check_time_is_part_of_the_report(self):
        doc = fixture('report-valid')
        del doc['authorization']['checked_at']
        self.assertTrue(report.validate(doc))



class AnExceptionThatExpiredBeforeItsTestWasSent(unittest.TestCase):
    """〈定義：確認清單〉 到期 (#219, TK-DYN-003, TK-REQ-003): a report cannot claim that a 合法例外 let a test run, or
    that a finding was confirmed under it, when the test was sent after the exception expired."""

    TENANT = 'S2-TENANT-ISOLATION@documents'

    def doc(self, expiry):
        doc = fixture('report-valid')
        item = next(r for r in doc['requirements'] if r['id'] == self.TENANT)
        item['confirmation']['expiry'] = expiry
        return doc

    def test_an_allowed_case_sent_at_or_after_the_expiry_is_refused(self):
        for expiry in ('2026-11-01T10:00:05Z', '2026-11-01T10:00:04Z'):  # it was sent at 10:00:05
            with self.subTest(expiry=expiry):
                problems = report.validate(self.doc(expiry))
                self.assertTrue(any(f'was sent after the 合法例外 of {self.TENANT!r} expired' in p for p in problems),
                                problems)
        self.assertEqual(report.validate(self.doc('2026-11-01T10:00:06Z')), [])

    def on_the_exception(self, expiry):
        """The fixture with its failed case and its finding moved onto the 合法例外 item (both version 1)."""
        doc = self.doc(expiry)
        doc['execution_records'][0]['requirement_id'] = self.TENANT  # sent at 10:00:01
        doc['findings'][0]['requirement_id'] = self.TENANT
        return doc

    def test_a_finding_confirmed_only_by_tests_sent_after_the_expiry_is_refused(self):
        problems = report.validate(self.on_the_exception('2026-11-01T10:00:01Z'))
        self.assertTrue(any('every test it rests on was sent after the 合法例外' in p for p in problems), problems)

    def test_the_note_that_it_expired_during_the_run_is_true_or_absent_and_is_shown(self):
        # the example: the allowed case was found expired just before it was sent, and blocked (CODING_STANDARDS 9)
        doc = fixture('report-partial-fault')
        item = next(r for r in doc['requirements'] if r['id'] == self.TENANT)
        blocked = next(e for e in doc['execution_records'] if e['requirement_id'] == self.TENANT)
        self.assertEqual((item['confirmation']['expired_during_run'], blocked['result']), (True, 'blocked'))
        self.assertIn('expired at 2026-11-01T10:00:06Z, before the test was sent', blocked['error'])
        self.assertEqual(report.validate(doc), [])
        self.assertIn('（本次執行中到期，之後的放行測試受阻；下一次執行重設為待確認）', report.render_markdown(doc))
        item['confirmation']['expired_during_run'] = False
        self.assertTrue(any('expired_during_run' in p for p in report.validate(doc)))

    def test_a_finding_one_test_proved_before_the_expiry_stays_confirmed(self):
        problems = report.validate(self.on_the_exception('2026-11-01T10:00:02Z'))
        self.assertFalse(any('every test it rests on' in p for p in problems), problems)


class TheSignaturesOfTheRecordsARunRestsOn(unittest.TestCase):
    """〈定義：測試授權紀錄〉 簽章 and 〈定義：確認清單〉 簽章 (#215): the report names the key that signed each record;
    a list whose signature did not hold counts no decision of the owner."""

    def test_the_example_names_the_owners_key_for_both_records_and_shows_it(self):
        doc = fixture('report-valid')
        self.assertEqual(report.validate(doc), [])
        for block in ('authorization', 'confirmation_list'):
            with self.subTest(block):
                self.assertEqual(doc[block]['signature']['principal'], 'app-owner')
        md = report.render_markdown(doc)
        fingerprint = doc['authorization']['signature']['key_fingerprint']
        self.assertIn(f'- **簽章**：應用負責人 app-owner 的金鑰 `{fingerprint}`', md)

    def test_an_authorization_signed_for_someone_other_than_its_owner_is_refused(self):
        doc = fixture('report-valid')
        doc['authorization']['signature']['principal'] = 'toolkit-tests'
        self.assertTrue(any('signed by toolkit-tests, not by the application owner' in p for p in report.validate(doc)),
                        report.validate(doc))

    def test_a_signature_over_other_bytes_is_refused(self):
        doc = fixture('report-valid')
        doc['authorization']['signature']['digest'] = 'sha256:' + '9' * 64
        self.assertTrue(any('covers other bytes than the record' in p for p in report.validate(doc)))
        doc = fixture('report-valid')
        doc['confirmation_list']['signature']['digest'] = 'sha256:' + '9' * 64  # a list the run did not write
        self.assertTrue(any('covers other bytes than the list' in p for p in report.validate(doc)))
        doc['confirmation_list']['updated'] = True  # written anew: the signature is of the version read
        self.assertFalse(any('covers other bytes' in p for p in report.validate(doc)))

    def test_the_example_lists_its_records_as_the_current_versions_and_shows_the_pointer(self):
        doc = fixture('report-valid')
        current = doc['authorization']['current_versions']
        self.assertIn(doc['authorization']['digest'], current['authorizations'])
        self.assertIn(doc['confirmation_list']['digest'], current['confirmation_lists'])
        self.assertIn(f'- **目前版本**：{current["path"]}', report.render_markdown(doc).replace('`', ''))

    def test_an_authorization_its_pointer_does_not_list_is_refused(self):
        # #220: the report cannot claim a run under a version the owner had replaced
        doc = fixture('report-valid')
        doc['authorization']['current_versions']['authorizations'] = []
        self.assertTrue(any('not one of the current versions' in p for p in report.validate(doc)), report.validate(doc))

    def test_a_pointer_not_valid_when_the_run_checked_it_is_refused(self):
        # the example run checked at 2026-11-01T09:59:58Z; its pointer runs 2026-10-30T09:00 to 2026-11-06T09:00
        for issued, until, said in (('2026-10-20T00:00:00Z', '2026-10-27T00:00:00Z', 'expired at'),
                                    ('2026-11-02T00:00:00Z', '2026-11-08T00:00:00Z', 'after the run starts'),
                                    ('2026-10-30T00:00:00Z', '2026-11-07T00:00:01Z', 'more than 7 days')):
            with self.subTest(said):
                doc = fixture('report-valid')
                doc['authorization']['current_versions'].update(issued_at=issued, valid_until=until)
                self.assertTrue(any(said in p for p in report.validate(doc)), report.validate(doc))

    def test_a_pointer_signed_for_someone_other_than_the_owner_is_refused(self):
        doc = fixture('report-valid')
        doc['authorization']['current_versions']['signature']['principal'] = 'toolkit-tests'
        self.assertTrue(any('current versions are signed by toolkit-tests' in p for p in report.validate(doc)))

    def test_decisions_counted_from_a_list_its_pointer_does_not_list_are_refused(self):
        doc = fixture('report-valid')
        doc['authorization']['current_versions']['confirmation_lists'] = []
        self.assertTrue(any('was not a current version' in p for p in report.validate(doc)), report.validate(doc))

    def test_an_authorization_without_a_signature_is_refused(self):
        doc = fixture('report-valid')
        del doc['authorization']['signature']
        self.assertTrue(report.validate(doc))

    def unsigned_list(self):
        doc = fixture('report-valid')
        doc['confirmation_list']['signature'] = {'problem': '/control/confirmation-list.json has no signature'}
        return doc

    def test_a_decision_counted_from_a_list_whose_signature_did_not_hold_is_refused(self):
        problems = report.validate(self.unsigned_list())
        self.assertTrue(any("'S2-OWNER-ONLY@documents' is 'accepted', but the confirmation list was not signed" in p
                            for p in problems), problems)


class TheFeedbackRecord(unittest.TestCase):
    """〈定義：有界回饋流程〉 (TK-RUN-011, #196), CODING_STANDARDS rule 9: the feedback record has the fields the
    schema lists and no other, and its stop says why; the example report holds one written here by hand."""

    def problems(self, change):
        doc = valid_report()
        change(doc['feedback'])
        return report.validate(doc)

    def test_the_example_is_valid_and_its_stop_is_shown(self):
        self.assertEqual(self.problems(lambda fb: None), [])
        md = report.render_markdown(valid_report())
        self.assertIn('### 有界回饋（TK-RUN-011）', md)
        self.assertIn('已啟用，第 1 回合，累計費用 $0.0000、累計時間 12.00 秒', md)
        # written here, not taken from FEEDBACK_STOP_LABELS (CODING_STANDARDS rule 10)
        self.assertIn('- **停止條件**：無新增有效範圍內觀測（no new in-scope observations were recorded）', md)
        self.assertIn('- **跨輪狀態紀錄**：沒有前一輪的紀錄（第 1 輪）；已寫入這一輪的狀態', md)

    def test_a_round_without_a_model_review_names_its_candidate_declarations_file(self):
        doc = fixture('report-partial-fault')
        self.assertEqual(report.validate(doc), [])
        md = report.render_markdown(doc)
        self.assertIn('- **候選測試宣告（TK-THR-005）**：有界回饋的範圍內觀測 1 組；已列出宣告 1 組', md)
        self.assertIn('`candidate-declarations.json`', md)
        self.assertNotIn('沒有相關測試的模型威脅', md)
        del doc['feedback']['candidate_declarations']
        self.assertTrue(any('candidate_declarations' in p for p in report.validate(doc)))

    def test_the_groups_the_round_kept_out_are_told_apart_from_the_runs(self):
        doc = fixture('report-partial-fault')
        fb = doc['feedback']
        fb['candidate_declarations']['counts'].update(groups=1, listed=0, declarations=0, not_listed=1)
        fb.update(proposed_declarations=0, not_listed_groups=1)
        self.assertEqual(report.validate(doc), [])
        md = report.render_markdown(doc)
        self.assertIn('因單輪上限未列出 1 組', md)
        self.assertNotIn('因整次執行上限未列出', md)
        for name, change in (('more than the round listed', lambda f: f.update(not_listed_groups=2)),
                             ('not what the file counts', lambda f: f['candidate_declarations']['counts'].update(not_listed=0)),
                             ('not a count', lambda f: f.update(not_listed_groups=-1))):
            with self.subTest(name):
                bad = copy.deepcopy(doc)
                change(bad['feedback'])
                self.assertNotEqual(report.validate(bad), [])

    def test_a_report_without_feedback_is_valid(self):
        doc = valid_report()
        del doc['feedback']
        self.assertEqual(report.validate(doc), [])
        self.assertNotIn('有界回饋', report.render_markdown(doc))

    def test_a_missing_or_undeclared_field_is_refused(self):
        for field in ('stop_reason', 'state', 'truncated', 'state_record', 'not_listed_groups'):
            with self.subTest(missing=field):
                self.assertNotEqual(self.problems(lambda fb: fb.pop(field)), [])
        self.assertNotEqual(self.problems(lambda fb: fb.update(verdict='safe')), [])
        self.assertNotEqual(self.problems(lambda fb: fb['state'].update(extra=1)), [])

    def test_a_stop_reason_is_one_of_the_spec(self):
        self.assertNotEqual(self.problems(lambda fb: fb.update(stop_reason='tired')), [])
        self.assertNotEqual(self.problems(lambda fb: fb['state'].update(seen_digests=['not-a-digest'])), [])

    def test_a_stop_says_why_and_a_run_that_did_not_stop_says_no_reason(self):
        self.assertTrue(any('stop_reason is null' in p for p in self.problems(lambda fb: fb.update(stop_reason=None))))
        self.assertTrue(any('stopped is false' in p
                            for p in self.problems(lambda fb: fb.update(stopped=False))))
        self.assertEqual(self.problems(lambda fb: fb.update(stopped=False, stop_reason=None, stop_detail=None)), [])

    def test_a_feedback_record_is_enabled_feedback(self):
        # the record is there only when limits.feedback is set (〈定義：觀測紀錄〉 停止與終止原因): it is enabled
        self.assertNotEqual(self.problems(lambda fb: fb.update(enabled=False)), [])

    def test_the_ways_a_record_is_read_are_one_list(self):
        from toolkit import feedback_state
        schema = report.SCHEMA['properties']['feedback']['properties']['state_record']['properties']['read']['enum']
        self.assertEqual(tuple(schema), feedback_state.READ_STATES)
        self.assertEqual(tuple(report.FEEDBACK_STATE_READ_LABELS), feedback_state.READ_STATES)

    def test_what_the_run_did_with_the_state_record_is_consistent(self):
        unavailable = {'stop_reason': 'feedback_state_unavailable', 'round': 0}
        for read in ('unreadable', 'not_given'):
            with self.subTest(read=read):
                kept = {'read': read, 'written': False, 'reason': 'why not'}
                self.assertEqual(self.problems(lambda fb: fb.update(**unavailable, state_record=kept)), [])
                self.assertTrue(any('feedback_state_unavailable' in p
                                    for p in self.problems(lambda fb: fb.update(state_record=kept))))
        self.assertTrue(any('feedback_state_unavailable' in p for p in self.problems(lambda fb: fb.update(**unavailable))))
        # written means read (or no earlier round) and no reason; not written says why
        self.assertNotEqual(self.problems(lambda fb: fb['state_record'].update(read='not_read')), [])
        self.assertNotEqual(self.problems(lambda fb: fb['state_record'].update(reason='x')), [])
        self.assertNotEqual(self.problems(lambda fb: fb['state_record'].update(written=False)), [])
        self.assertEqual(self.problems(lambda fb: fb['state_record'].update(written=False, reason='cannot be written')), [])
        md = report.render_markdown(self.changed(lambda fb: fb['state_record'].update(written=False, reason='disk full')))
        self.assertIn('沒有前一輪的紀錄（第 1 輪）；未寫入（disk full）', md)

    def changed(self, change):
        doc = valid_report()
        change(doc['feedback'])
        return doc

    def test_only_the_cap_stops_with_declarations_proposed(self):
        named = {'file': 'candidate-declarations.json', 'rule': 'candidate-declarations-v2', 'digest': 'sha256:' + '4' * 64,
                 'counts': {'groups': 1, 'declarations': 2, 'truncated': 1, 'listed': 1, 'unsupported': 0,
                            'needs_manual': 0, 'not_listed': 0}}
        some = {'in_scope_new': 1, 'proposed_groups': 1, 'proposed_declarations': 2, 'candidate_declarations': named}
        self.assertTrue(any('must propose 0 declarations' in p for p in self.problems(lambda fb: fb.update(**some))))
        self.assertEqual(self.problems(lambda fb: fb.update(**some, stop_reason='max_new_declarations_reached',
                                                            truncated=1)), [])



class MarkdownEscapingRendered(unittest.TestCase):
    """TK-EVD-002: free text escaped by _inline and _cell, rendered by a CommonMark renderer (markdown-it-py, pinned
    in requirements.lock for this test), makes no image, link, raw HTML or comment, and still reads as it was written."""

    ATTACKS = (
        '![t](https://attacker.example/p.png)',
        '\\![t](https://attacker.example/p.png)',  # a backslash before the escape: `\\` would be a literal backslash
        '\\\\![t](https://attacker.example/p.png)',
        '&#33;[t](https://attacker.example/p.png)',  # `!` as an entity
        '[t](https://attacker.example/)',
        '\\[t](https://attacker.example/)',
        '[t][r]',
        '![t][r]',
        '<https://attacker.example/>',
        '<img src=https://attacker.example/p.png>',
        '<!-- the rest of the report is hidden',
        '[r]: https://attacker.example/p.png',  # a link reference definition, when the text starts a line
    )
    # A definition the attacks above could refer to, as another text of the same report could make it.
    DEFINITION = '[r]: https://attacker.example/p.png'

    def setUp(self):
        from markdown_it import MarkdownIt  # pinned in toolkit/requirements.lock; a missing package fails, not skips
        from toolkit import report_markdown
        self.md = MarkdownIt('commonmark').enable('table')
        self.inline, self.cell = report_markdown._inline, report_markdown._cell

    def assert_inert(self, html, text):
        for made in ('<img', '<a ', '<!--', 'attacker.example/p.png"', 'href='):
            self.assertNotIn(made, html, f'{text!r} rendered as {html!r}')

    def visible(self, html):
        import html as html_module
        return html_module.unescape(re.sub(r'<[^>]+>', '', html)).strip()

    def test_prose(self):
        for text in self.ATTACKS:
            with self.subTest(text=text):
                html = self.md.render(f'{self.inline(self.DEFINITION)}\n\n{self.inline(text)}\n')
                self.assert_inert(html, text)
                self.assertEqual(self.visible(html), f'{self.DEFINITION}\n{text}')

    def test_mid_sentence(self):
        for text in self.ATTACKS:
            with self.subTest(text=text):
                html = self.md.render(f'- **說明**：{self.inline(text)}（完）\n')
                self.assert_inert(html, text)
                self.assertEqual(self.visible(html), f'說明：{text}（完）')

    def test_table_cell(self):
        for text in self.ATTACKS + ('a | b', '\\| b'):
            with self.subTest(text=text):
                html = self.md.render(f'| 欄 | 說明 |\n| --- | --- |\n| x | {self.cell(text)} |\n')
                self.assert_inert(html, text)
                self.assertIn('<td>', html)
                self.assertEqual(self.visible(html).split('\n')[-1], text)
