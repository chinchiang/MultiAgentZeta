"""What is done with a finding that was not reproduced (TK-HRV-002, 〈定義：覆核紀錄〉 未重現問題處置, #195): over two
scripted runs and a platform that answers from a script. A candidate whose confirmed tests all passed is a
finding; a reviewer picks one of four options and says why; an exclusion takes counter-evidence and the approval
of a second person, never the mere fact that nothing was reproduced."""
import copy
import io
import json
import unittest
from datetime import datetime, timedelta, timezone

from toolkit import control, report, review
from toolkit.tests.test_confirmed_declarations import DENIED, LEAKED, Setup
from toolkit.tests.test_declaration_decisions import PROJECT
from toolkit.tests.test_review import FakePlatform, comment, labeled

SECURITY = {'id': 101, 'login': 'sec-alice'}
SECOND = {'id': 303, 'login': 'second-carol'}
OTHER = {'id': 202, 'login': 'dev-bob'}
ROLES = {'schema_version': '1', 'issued_by': 'app-owner', 'issued_at': '2026-11-09T00:00:00Z',
         'accounts': [{**SECURITY, 'roles': ['security']}, {**SECOND, 'roles': ['second_approver']}, {**OTHER, 'roles': []}]}
START = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
CANDIDATE = 'fp-candidate-v1'


def at(minutes):
    """A time of the platform, minutes after the review was opened."""
    return control.utc_text(START + timedelta(minutes=minutes))


class Disposition(Setup, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.decide('accept', self.read)
        self.m = self.manifest([self.declared(self.read)])
        self.rep, _ = self.second_run(self.m)  # the confirmed test passes
        self.path = self.work / 'control' / 'review-record.json'
        self.issue = 100
        self.reviewed = review.publish({'schema_version': '1', 'platform': 'fake', 'repo': 'owner/reviews', 'items': []},
                                     self.rep, self.platform(), at(0))
        self.save()

    def platform(self, events=(), comments=()):
        return FakePlatform(events={self.issue: list(events)}, comments={self.issue: list(comments)})

    def save(self):
        self.assertEqual(review.validate(self.reviewed), [])
        return control.write(self.path, self.reviewed, PROJECT, 'review record')

    def sync(self, events, comments):
        """The record after the platform reported these label events and comments; saved."""
        self.reviewed = review.sync(json.loads(self.path.read_text(encoding='utf-8')), ROLES, self.platform(events, comments))
        self.save()
        return self.reviewed['items'][0]

    def said(self, who, label, minute, reason='because'):
        """A comment and then the label, as the review asks: (event, comment)."""
        return (labeled(9000 + minute, who, f'not-reproduced:{label}', at(minute)),
                comment(minute, who, reason, at(minute - 1)))

    def next_run(self):
        """The finding in the report of a later run that references the review record."""
        m = copy.deepcopy(self.m)
        m['review_record'] = {'path': str(self.path), 'digest': control.file_digest(self.path)}
        rep, _ = self.second_run(m)
        return rep, self.finding(rep)

    def finding(self, rep):
        found = [f for f in rep['findings'] if f['fingerprint_version'] == CANDIDATE]
        self.assertEqual(len(found), 1)
        return found[0]

    def evidence(self, name='counter-evidence.md', text='the policy was replaced in migration 0007; see the diff'):
        file = self.work / 'control' / name
        file.write_text(text, encoding='utf-8')
        return file

    def register(self, file, issue=None):
        out, err = io.StringIO(), io.StringIO()
        code = review.main(['counter-evidence', '--record', str(self.path), '--project', str(PROJECT), '--issue',
                            str(issue or self.issue), '--evidence', str(file)], {}, None, out, err)
        return code, out.getvalue(), err.getvalue()

    # --- the finding ------------------------------------------------------------------------------------------

    def test_a_candidate_whose_confirmed_tests_all_passed_is_a_finding_that_waits_for_a_disposition(self):
        f = self.finding(self.rep)
        ex = next(e for e in self.rep['execution_records'] if e['test_id'] == self.read)
        self.assertEqual((f['status'], f['evidence_type'], f['execution_record_ids'], f['candidate_groups']),
                         ('not_reproduced', 'dynamic', [ex['id']], [self.group['group_id']]))
        self.assertEqual((f['requirement_id'], f['root_cause']), (self.group['requirement_id'], self.group['weakness']))
        self.assertEqual(f['review'], {'state': 'pending'})
        self.assertEqual(self.rep['review_summary'], {'pending': 1, 'overdue': 0, 'approved': 0, 'rejected': 0, 'evidence_pending': 0})
        text = report.render_markdown(self.rep)
        self.assertIn('「本次未重現」表示為候選列出並經確認的測試全部通過，不表示候選已排除', text)
        self.assertRegex(text, r'未重現問題.*' + f['id'])
        # the same candidate in a later run is the same finding: its review carries on
        again, _ = self.second_run(self.m)
        self.assertEqual(self.finding(again)['fingerprint'], f['fingerprint'])

    def test_a_run_that_did_not_try_the_candidate_to_the_end_says_nothing_of_the_kind(self):
        cases = (('a test failed', [self.declared(self.read)], LEAKED),
                 ('a declaration did not become a test', [self.declared(self.read), self.declared(self.ids[2])], DENIED),
                 ('no declaration names a candidate', [], DENIED))
        for name, tests, attempt in cases:
            with self.subTest(name):
                rep, _ = self.second_run(self.manifest(tests), attempt=attempt)
                self.assertEqual([f for f in rep['findings'] if f['fingerprint_version'] == CANDIDATE], [])
                self.assertNotIn('not_reproduced', [f['status'] for f in rep['findings']])

    def test_its_review_is_opened_as_a_disposition_with_the_five_labels(self):
        platform = self.platform()
        record = review.publish({'schema_version': '1', 'platform': 'fake', 'repo': 'o/r', 'items': []}, self.rep, platform, at(0))
        (number, title, body), = [c for c in platform.created if c[1].startswith('未重現問題處置')]
        self.assertEqual(title, f'未重現問題處置：{self.group["requirement_id"]}')
        for label in ('retest', 'evidence-pending', 'exclude', 'keep', 'approve-exclusion'):
            self.assertIn(f'`not-reproduced:{label}`', body)
        self.assertIn('改為已排除須有具體反證，不得只因未重現', body)
        self.assertIn(self.group['group_id'], body)
        item, = [i for i in record['items'] if i['review_type'] == 'not_reproduced']
        self.assertEqual((item['review_type'], item['fingerprint_version'], item['issue']), ('not_reproduced', CANDIDATE, number))

    # --- the four options -------------------------------------------------------------------------------------

    def test_each_of_the_three_options_that_keep_the_candidate_open(self):
        for label, option, state, status in (('retest', 'retest', 'retest', 'not_reproduced'),
                                             ('keep', 'keep', 'kept', 'not_reproduced'),
                                             ('evidence-pending', 'evidence_pending', 'evidence_pending', 'evidence_pending')):
            with self.subTest(label=label):
                self.setUp()
                event, note = self.said(SECURITY, label, 10, reason='retest with a tenant admin once the recipe has one')
                item = self.sync([event], [note])
                self.assertEqual([(d['option'], d['by'], d['reason']) for d in item['decisions']],
                                 [(option, SECURITY, 'retest with a tenant admin once the recipe has one')])
                rep, f = self.next_run()
                self.assertEqual((f['status'], f['review']['state'], f['review']['decision']['option']), (status, state, option))
                self.assertEqual(rep['review_summary'][state], 1)
                self.assertNotIn('exclusion', f['review'])
                self.assertIn(report.FINDING_REVIEW_LABELS[state], report.render_markdown(rep))

    def test_a_disposition_without_a_reason_or_without_one_of_the_options_changes_nothing(self):
        # TK-HRV-002 驗收: no reason, or no option, and nothing is recorded as decided
        event, _ = self.said(SECURITY, 'keep', 10)
        item = self.sync([event], [])  # the label and no comment
        self.assertEqual((item['decisions'], [(r['option'], r['problem']) for r in item['rejected']]), ([], [('keep', 'no_reason')]))
        item = self.sync([event], [comment(1, SECURITY, '   ', at(9))])  # an attempt is read once; blank is no reason anyway
        self.assertEqual(item['decisions'], [])
        for label in ('review:approve', 'review:reject', 'not-reproduced:close', 'wontfix'):  # no option of this review
            with self.subTest(label=label):
                item = self.sync([labeled(9100, SECURITY, label, at(20))], [comment(2, SECURITY, 'done', at(19))])
                self.assertEqual((item['decisions'], len(item['rejected'])), ([], 1))
        item = self.sync([], [comment(3, SECURITY, 'I would keep it as it is', at(30))])  # a reason and no option
        self.assertEqual(item['decisions'], [])
        _, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('not_reproduced', 'pending'))

    def test_only_an_account_with_the_role_disposes(self):
        item = self.sync(*zip(self.said(OTHER, 'keep', 10), self.said(SECOND, 'retest', 20)))
        self.assertEqual((item['decisions'], [(r['by'], r['problem']) for r in item['rejected']]),
                         ([], [(OTHER, 'no_role'), (SECOND, 'no_role')]))  # the second approver only approves exclusions

    # --- the exclusion ----------------------------------------------------------------------------------------

    def test_a_finding_with_no_counter_evidence_cannot_be_excluded(self):
        # TK-HRV-002 驗收: only the records that nothing was reproduced, however many, and no counter-evidence
        item = self.sync(*zip(self.said(SECURITY, 'exclude', 10, reason='five runs in a row reproduced nothing'),
                              self.said(SECOND, 'approve-exclusion', 20)))
        self.assertEqual(item['decisions'], [])
        self.assertEqual([(r['option'], r['problem']) for r in item['rejected']],
                         [('exclude', 'no_counter_evidence'), ('approve_exclusion', 'no_proposal')])
        _, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('not_reproduced', 'pending'))

    def proposed(self):
        file = self.evidence()
        self.assertEqual(self.register(file)[0], 0)
        return file, self.sync(*zip(self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced')))

    def test_an_exclusion_with_counter_evidence_waits_for_a_second_person(self):
        file, item = self.proposed()
        held = [{'path': str(file.resolve()), 'digest': control.file_digest(file), 'added_at': item['counter_evidence'][0]['added_at']}]
        self.assertEqual((item['counter_evidence'], item['decisions'][0]['counter_evidence']), (held, held))
        rep, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('not_reproduced', 'exclusion_proposed'))
        self.assertEqual(f['review']['exclusion'], {'proposed_by': SECURITY, 'proposed_at': at(10),
                                                    'reason': 'the policy the candidate names was replaced',
                                                    'counter_evidence': [{'path': held[0]['path'], 'digest': held[0]['digest']}]})
        self.assertIn('已提出排除、待第二人核准', report.render_markdown(rep))

    def test_the_approval_of_another_account_with_the_role_excludes_it(self):
        file, _ = self.proposed()
        item = self.sync(*zip(self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced'),
                              self.said(SECOND, 'approve-exclusion', 20, reason='read the migration; agreed')))
        self.assertEqual([(d['option'], d['by']) for d in item['decisions']], [('exclude', SECURITY), ('approve_exclusion', SECOND)])
        rep, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('excluded', 'excluded'))
        self.assertEqual((f['review']['decision']['by'], f['review']['exclusion']['proposed_by']), (SECOND, SECURITY))
        self.assertEqual(rep['review_summary']['excluded'], 1)
        text = report.render_markdown(rep)
        self.assertIn(f'反證檔：`{file.resolve()}`', text)
        self.assertIn('已排除（經第二人核准）', text)
        self.assertNotIn('problem', f['review'])

    def test_who_may_not_approve_an_exclusion(self):
        self.proposed()
        events = [self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced'),
                  self.said(SECURITY, 'approve-exclusion', 20), self.said(OTHER, 'approve-exclusion', 30)]
        item = self.sync(*zip(*events))
        self.assertEqual([d['option'] for d in item['decisions']], ['exclude'])
        self.assertEqual([(r['by'], r['problem']) for r in item['rejected']], [(SECURITY, 'self_approval'), (OTHER, 'no_role')])
        _, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('not_reproduced', 'exclusion_proposed'))

    def test_an_approval_counts_only_right_after_the_proposal(self):
        self.proposed()
        events = [self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced'),
                  self.said(SECURITY, 'keep', 20, reason='on reflection, keep it and retest nightly'),
                  self.said(SECOND, 'approve-exclusion', 30)]
        item = self.sync(*zip(*events))
        self.assertEqual([d['option'] for d in item['decisions']], ['exclude', 'keep'])
        self.assertEqual([(r['option'], r['problem']) for r in item['rejected']], [('approve_exclusion', 'no_proposal')])
        _, f = self.next_run()
        self.assertEqual((f['status'], f['review']['state']), ('not_reproduced', 'kept'))

    def test_counter_evidence_that_was_changed_or_is_gone_excludes_nothing(self):
        file, _ = self.proposed()
        self.sync(*zip(self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced'),
                       self.said(SECOND, 'approve-exclusion', 20)))
        for name, change, expect in (('changed', lambda: file.write_text('something else', encoding='utf-8'), 'was changed after it was registered'),
                                     ('gone', file.unlink, 'cannot be read')):
            with self.subTest(name):
                change()
                rep, f = self.next_run()
                self.assertEqual((f['status'], f['review']['state'], f['review']['decision']['option']),
                                 ('not_reproduced', 'exclusion_proposed', 'approve_exclusion'))
                self.assertIn(expect, f['review']['problem'])
                self.assertIn('排除未生效', report.render_markdown(rep))

    def test_what_is_not_counter_evidence_is_not_registered(self):
        before = self.path.read_bytes()
        inside = PROJECT / 'build-recipe.json'
        code, out, err = self.register(inside)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('is inside the sample source', err)
        # the output of a run: the report of the tests that reproduced nothing is no evidence that there is nothing
        code, _, err = self.register(self.work / 'report' / 'report.json')
        self.assertEqual(code, 1)
        self.assertIn('the output of a run is not counter-evidence', err)
        code, _, err = self.register(self.work / 'control' / 'no-such-file.md')
        self.assertEqual(code, 1)
        self.assertIn('is not a file', err)
        code, _, err = self.register(self.evidence(), issue=999)
        self.assertEqual(code, 1)
        self.assertIn('issue 999 is not the review of a finding that was not reproduced', err)
        self.assertEqual(self.path.read_bytes(), before)
        file = self.evidence('second.md')
        code, out, _ = self.register(file)
        self.assertEqual(code, 0)
        self.assertIn(control.file_digest(self.path), out)
        code, _, err = self.register(file)
        self.assertEqual(code, 1)
        self.assertIn('is registered for issue 100 already', err)

    def test_counter_evidence_is_not_registered_for_another_kind_of_review(self):
        failing, _ = self.second_run(self.m, attempt=LEAKED)  # a finding that was reproduced: 候選問題覆核
        self.reviewed = review.publish({'schema_version': '1', 'platform': 'fake', 'repo': 'o/r', 'items': []}, failing, self.platform(), at(0))
        self.assertNotIn('not_reproduced', {i['review_type'] for i in self.reviewed['items']})
        self.assertEqual(self.reviewed['items'][0]['review_type'], 'candidate_finding')  # on issue 100
        self.save()
        code, _, err = self.register(self.evidence())
        self.assertEqual(code, 1)
        self.assertIn('counter-evidence is registered for those only', err)

    # --- records nobody could have got from the tool ----------------------------------------------------------

    def excluded_record(self):
        self.proposed()
        self.sync(*zip(self.said(SECURITY, 'exclude', 10, reason='the policy the candidate names was replaced'),
                       self.said(SECOND, 'approve-exclusion', 20)))
        return self.reviewed

    def test_a_review_record_edited_into_an_exclusion_is_refused(self):
        good = self.excluded_record()
        item = lambda r: r['items'][0]  # noqa: E731
        for name, change, expect in (
                ('no counter-evidence on the proposal', lambda r: item(r)['decisions'][0].pop('counter_evidence'), 'names counter-evidence exactly when'),
                ('counter-evidence the item does not hold', lambda r: item(r).update(counter_evidence=[]), 'the item does not hold'),
                ('approved by the proposer', lambda r: item(r)['decisions'][1].update(by=SECURITY), 'cannot approve'),
                ('approved with no proposal before it', lambda r: item(r)['decisions'].pop(0), 'only right after it was proposed'),
                ('an option of another review', lambda r: item(r)['decisions'][0].update(option='approve'), 'is not one of a not_reproduced review'),
                ('another review type', lambda r: item(r).update(review_type='candidate_finding'), 'does not go with a finding of fingerprint version'),
                ('counter-evidence on a decision to keep', lambda r: item(r)['decisions'].append(
                    {**item(r)['decisions'][0], 'event_id': 1, 'option': 'keep'}), 'names counter-evidence exactly when')):
            with self.subTest(name):
                record = copy.deepcopy(good)
                change(record)
                self.assertTrue(any(expect in p for p in review.validate(record)), review.validate(record))
                # and a run that references it is blocked before anything starts
                control.write(self.path, record, PROJECT, 'review record')
                m = copy.deepcopy(self.m)
                m['review_record'] = {'path': str(self.path), 'digest': control.file_digest(self.path)}
                from toolkit import scan
                from toolkit.tests import scripted
                prepare, _ = scripted.prepare_with(scripted.World(attempt=DENIED))
                rep = scan.run(m, prepare=prepare).report
                self.assertEqual(rep['status'], 'blocked')
                self.assertIn('review record unusable', rep['status_reason'])

    def test_a_report_edited_into_an_exclusion_is_refused(self):
        self.excluded_record()
        excluded, _ = self.next_run()
        self.assertEqual(report.validate(excluded), [])
        f = lambda d: self.finding(d)  # noqa: E731
        plain = self.rep  # not reproduced, nobody decided
        for name, doc, change, expect in (
                ('excluded with no decision', plain, lambda d: f(d).update(status='excluded'), 'is not what its disposition'),
                ('excluded by its proposer', excluded, lambda d: f(d)['review']['decision'].update(by=SECURITY), 'an account other than the one that proposed'),
                ('excluded with no counter-evidence', excluded, lambda d: f(d)['review']['exclusion'].update(counter_evidence=[]), 'exclusion'),
                ('excluded with no proposal shown', excluded, lambda d: f(d)['review'].pop('exclusion'), 'exactly when an exclusion was proposed'),
                ('excluded with evidence that no longer holds', excluded, lambda d: f(d)['review'].update(problem='gone'), 'counter-evidence that still holds'),
                ('still not reproduced though excluded', excluded, lambda d: f(d).update(status='not_reproduced'), 'is not what its disposition'),
                ('confirmed', plain, lambda d: f(d).update(status='confirmed'), 'needs a failed execution record'),
                ('resting on no test', plain, lambda d: f(d).update(candidate_groups=[]), 'names its candidate group'),
                ('a summary that leaves the state out', excluded, lambda d: d['review_summary'].pop('excluded'), 'which it does not count')):
            with self.subTest(name):
                doc = copy.deepcopy(doc)
                change(doc)
                self.assertTrue(any(expect in p for p in report.validate(doc)), report.validate(doc))

    def test_no_other_finding_can_be_called_not_reproduced_or_excluded(self):
        failing, _ = self.second_run(self.m, attempt=LEAKED)
        for status in ('not_reproduced', 'excluded'):
            with self.subTest(status=status):
                doc = copy.deepcopy(failing)
                doc['findings'][0]['status'] = status
                self.assertTrue(any('only a candidate whose confirmed tests all passed' in p for p in report.validate(doc)),
                                report.validate(doc))

    def test_not_reproduced_and_new_candidate_declarations_in_same_run(self):
        # P0-B: a run that both produces a not_reproduced finding and proposes new candidate declarations must not crash
        from toolkit import adapters, scan
        from toolkit.tests import scripted
        from toolkit.tests.test_candidate_declarations import ANON, sample_map
        from toolkit.tests.test_model_review_path import CANDIDATE, DOCUMENTS, blocks, output
        other_candidate = {**CANDIDATE, 'requirement_id': ANON,
                           'claim': 'anonymous access path on documents'}
        adapter = adapters.Replay({DOCUMENTS: blocks(output(candidates=[other_candidate]))})
        prepare, _ = scripted.prepare_with(scripted.World(attempt=DENIED), declaration_map=sample_map())
        result = scan.run(copy.deepcopy(self.m), prepare=prepare, model=adapter)
        self.assertEqual(report.validate(result.report), [])
        self.assertTrue(any(f['status'] == 'not_reproduced' for f in result.report['findings']))
        self.assertIsNotNone(result.candidate_declarations)
        self.assertEqual(result.candidate_declarations['run_id'], result.report['run_id'])


if __name__ == '__main__':
    unittest.main()
