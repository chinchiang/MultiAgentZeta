"""Second approval of what relaxes the default (〈定義：第二人核准〉; TK-REQ-014, TK-SBX-012): through
review.sync / publish / approval for the record, and through scan.run() over a scripted stack for its effect."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from toolkit import confirmation, control, report, review, scan
from toolkit.tests import scripted
from toolkit.tests.test_review import FakePlatform, comment, labeled, relaxed_report
from toolkit.tests.test_scan import CONTROL, TENANT_ITEM, manifest_for_recipe_change, owner_wrote
from toolkit.tests.test_scripted_run import cases, run

OWNER = {'id': 301, 'login': 'app-owner'}
SECOND = {'id': 302, 'login': 'second-reader'}
SECURITY = {'id': 101, 'login': 'sec-alice'}
BOTH = {'id': 303, 'login': 'owner-and-security'}
OUTSIDER = {'id': 404, 'login': 'passer-by'}
ROLES = {'schema_version': '1', 'issued_by': 'head-of-security', 'issued_at': '2026-11-09T00:00:00Z',
         'accounts': [{**OWNER, 'roles': ['app_owner']}, {**SECOND, 'roles': ['second_approver']},
                      {**SECURITY, 'roles': ['security']}, {**BOTH, 'roles': ['app_owner', 'security']},
                      {**OUTSIDER, 'roles': []}]}
RELAXATION = review.relaxation('confirmation_item', 'S2-TENANT-ISOLATION@documents', 2, {'status': 'modified', 'reason': 'sharing'})
T = '2026-11-10T0{}:00:00Z'


def record(r=RELAXATION, opened_at='2026-11-09T01:00:00Z'):
    """A review record with the item of one relaxation, as publish leaves it."""
    return {'schema_version': '1', 'platform': 'fake', 'repo': 'owner/reviews',
            'items': [{'review_type': 'relaxation', **{k: r[k] for k in ('kind', 'subject', 'version', 'content_digest')},
                       'issue': 7, 'opened_at': opened_at, 'decisions': [], 'rejected': []}]}


def synced(*steps):
    """The record after these (account, label) steps, an hour apart, each with a comment of its account just before."""
    events = [labeled(9000 + i, who, f'relaxation:{label}', T.format(i + 1)) for i, (who, label) in enumerate(steps)]
    notes = [comment(i, who, f'{label} because of the sharing spec', T.format(i + 1)) for i, (who, label) in enumerate(steps)]
    out = review.sync(record(), ROLES, FakePlatform(events={7: events}, comments={7: notes}))
    assert review.validate(out) == [], review.validate(out)
    return out


def outcome(rec):
    item = rec['items'][0]
    return ([(d['option'], d['by']['login']) for d in item['decisions']],
            [(r['option'], r['by']['login'], r['problem']) for r in item['rejected']])


class ProposingAndApproving(unittest.TestCase):
    """TK-REQ-014: the owner proposes, security or the designated second approver decides, and never the
    account that proposed. All of it on the accounts the platform reported (TK-HRV-004)."""

    def test_the_owner_proposes_and_the_second_approver_approves(self):
        rec = synced((OWNER, 'propose'), (SECOND, 'approve'))
        self.assertEqual(outcome(rec), ([('propose', 'app-owner'), ('approve', 'second-reader')], []))
        approval = review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')
        self.assertEqual((approval['state'], approval['proposed_by'], approval['decision']['by']), ('approved', [OWNER], SECOND))
        self.assertEqual(approval['decision']['reason'], 'approve because of the sharing spec')
        self.assertIs(approval['overdue'], False)

    def test_security_may_approve_too(self):
        rec = synced((OWNER, 'propose'), (SECURITY, 'approve'))
        self.assertEqual(review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')['state'], 'approved')

    def test_the_account_that_proposed_cannot_approve_or_reject_it(self):
        for decision in ('approve', 'reject'):
            with self.subTest(decision=decision):
                rec = synced((BOTH, 'propose'), (BOTH, decision))  # it has both roles, and still may not
                self.assertEqual(outcome(rec), ([('propose', 'owner-and-security')], [(decision, 'owner-and-security', 'self_approval')]))
                self.assertEqual(review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')['state'], 'single_approval')

    def test_no_account_that_proposed_may_decide_even_after_another_proposal(self):
        rec = synced((BOTH, 'propose'), (OWNER, 'propose'), (BOTH, 'approve'), (SECOND, 'approve'))
        self.assertEqual(outcome(rec)[1], [('approve', 'owner-and-security', 'self_approval')])
        self.assertEqual(review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')['decision']['by'], SECOND)

    def test_an_account_that_decided_cannot_become_the_proposer_afterwards(self):
        rec = synced((OWNER, 'propose'), (BOTH, 'approve'), (BOTH, 'propose'))
        self.assertEqual(outcome(rec)[1], [('propose', 'owner-and-security', 'self_approval')])

    def test_a_decision_before_any_proposal_is_refused(self):
        rec = synced((SECOND, 'approve'), (OWNER, 'propose'))
        self.assertEqual(outcome(rec), ([('propose', 'app-owner')], [('approve', 'second-reader', 'no_proposal')]))

    # TK-HRV-004
    def test_each_step_needs_its_role(self):
        rec = synced((SECOND, 'propose'), (OUTSIDER, 'propose'), (OWNER, 'propose'), (OWNER, 'approve'), (OUTSIDER, 'approve'))
        self.assertEqual(outcome(rec), ([('propose', 'app-owner')], [
            ('propose', 'second-reader', 'no_role'), ('propose', 'passer-by', 'no_role'),
            ('approve', 'app-owner', 'no_role'), ('approve', 'passer-by', 'no_role')]))

    def test_a_step_without_a_comment_of_its_account_is_refused(self):
        events = [labeled(9001, OWNER, 'relaxation:propose', T.format(1))]
        rec = review.sync(record(), ROLES, FakePlatform(events={7: events}, comments={7: [comment(1, SECOND, 'fine by me', T.format(1))]}))
        self.assertEqual(outcome(rec), ([], [('propose', 'app-owner', 'no_reason')]))

    def test_a_rejection_stands_until_a_later_approval(self):
        rec = synced((OWNER, 'propose'), (SECOND, 'reject'))
        rejected = review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')
        self.assertEqual((rejected['state'], rejected['decision']['option']), ('rejected', 'reject'))
        rec = synced((OWNER, 'propose'), (SECOND, 'reject'), (SECURITY, 'approve'))
        self.assertEqual(review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')['state'], 'approved')

    def test_the_labels_of_a_finding_review_decide_nothing_on_a_relaxation(self):
        events = [labeled(9001, SECURITY, 'review:approve', T.format(1))]
        rec = review.sync(record(), ROLES, FakePlatform(events={7: events}, comments={7: [comment(1, SECURITY, 'ok', T.format(1))]}))
        self.assertEqual(outcome(rec), ([], []))

    def test_the_roles_record_takes_the_two_new_roles_and_no_other(self):
        self.assertEqual(review._schema_problems(review.ROLES_SCHEMA, ROLES), [])
        bad = copy.deepcopy(ROLES)
        bad['accounts'][0]['roles'] = ['approver']
        self.assertTrue(review._schema_problems(review.ROLES_SCHEMA, bad))


class TheApprovalIsOfTheContent(unittest.TestCase):
    """綁定放寬的完整內容: what was approved is what applies; anything changed afterwards is not approved."""

    def test_a_relaxation_no_record_item_names_is_a_single_approval_not_yet_opened(self):
        self.assertEqual(review.approval(None, RELAXATION, '2026-11-11T00:00:00Z'),
                         {'state': 'single_approval', 'issue': None, 'opened_at': None, 'review_due': None,
                          'overdue': False, 'proposed_by': []})
        self.assertEqual(review.approval({'items': []}, RELAXATION, '2026-11-11T00:00:00Z')['issue'], None)

    def test_changed_content_another_version_or_another_subject_is_not_what_was_approved(self):
        rec = synced((OWNER, 'propose'), (SECOND, 'approve'))
        for other in (review.relaxation('confirmation_item', 'S2-TENANT-ISOLATION@documents', 2, {'status': 'modified', 'reason': 'sharing, extended'}),
                      review.relaxation('confirmation_item', 'S2-TENANT-ISOLATION@documents', 3, {'status': 'modified', 'reason': 'sharing'}),
                      review.relaxation('confirmation_item', 'S2-OWNER-ONLY@documents', 2, {'status': 'modified', 'reason': 'sharing'}),
                      review.relaxation('domain_exception', 'S2-TENANT-ISOLATION@documents', 2, {'status': 'modified', 'reason': 'sharing'})):
            with self.subTest(other=other):
                self.assertEqual(review.approval(rec, other, '2026-11-11T00:00:00Z')['state'], 'single_approval')

    def test_the_digest_covers_every_part_of_the_content_and_not_its_key_order(self):
        base = {'status': 'modified', 'reason': 'r', 'expiry': '2027-01-01T00:00:00Z', 'allowed_tests': ['T1']}
        same = review.relaxation('confirmation_item', 'X', 1, dict(reversed(list(base.items()))))
        self.assertEqual(same, review.relaxation('confirmation_item', 'X', 1, base))
        for change in ({'expiry': '2028-01-01T00:00:00Z'}, {'allowed_tests': ['T1', 'T2']}, {'reason': 'other'}, {'status': 'not_applicable'}):
            self.assertNotEqual(review.relaxation('confirmation_item', 'X', 1, {**base, **change})['content_digest'], same['content_digest'])


class PeriodicReview(unittest.TestCase):
    """定期覆核: a single approval is listed with when it was opened and when its review is due."""

    def test_a_single_approval_is_due_thirty_days_after_its_issue_was_opened(self):
        rec = record(opened_at='2026-11-09T01:00:00Z')
        approval = review.approval(rec, RELAXATION, '2026-11-20T00:00:00Z')
        self.assertEqual((approval['state'], approval['issue'], approval['opened_at'], approval['review_due'], approval['overdue']),
                         ('single_approval', 7, '2026-11-09T01:00:00Z', '2026-12-09T01:00:00Z', False))
        self.assertIs(review.approval(rec, RELAXATION, '2026-12-09T01:00:00Z')['overdue'], False)  # on the hour: not yet
        self.assertIs(review.approval(rec, RELAXATION, '2026-12-09T01:00:01Z')['overdue'], True)

    def test_a_proposal_alone_does_not_end_the_single_approval(self):
        rec = synced((OWNER, 'propose'))
        approval = review.approval(rec, RELAXATION, '2027-01-01T00:00:00Z')
        self.assertEqual((approval['state'], approval['overdue'], approval['proposed_by']), ('single_approval', True, [OWNER]))

    def test_a_decided_relaxation_is_never_overdue(self):
        for decision in ('approve', 'reject'):
            rec = synced((OWNER, 'propose'), (SECOND, decision))
            self.assertIs(review.approval(rec, RELAXATION, '2030-01-01T00:00:00Z')['overdue'], False)


class PublishingRelaxations(unittest.TestCase):
    def test_each_relaxation_of_the_report_without_an_item_gets_an_issue(self):
        doc = relaxed_report()
        platform = FakePlatform()
        rec = review.publish({'schema_version': '1', 'platform': 'fake', 'repo': 'o/r', 'items': []}, doc, platform, '2026-11-09T01:00:00Z')
        self.assertEqual(review.validate(rec), [])
        item = next(i for i in rec['items'] if i['review_type'] == 'relaxation')
        r = doc['relaxations'][0]
        self.assertEqual({k: item[k] for k in ('kind', 'subject', 'version', 'content_digest')},
                         {k: r[k] for k in ('kind', 'subject', 'version', 'content_digest')})
        self.assertEqual((item['opened_at'], item['decisions'], item['rejected']), ('2026-11-09T01:00:00Z', [], []))
        number, title, body = next(c for c in platform.created if c[0] == item['issue'])
        self.assertEqual(title, '放寬預設的核准：確認項目 S2-TENANT-ISOLATION@documents')
        for label in ('`relaxation:propose`（提出）', '`relaxation:approve`（核准）', '`relaxation:reject`（退回）'):
            self.assertIn(label, body)
        self.assertIn('核准者不得是提出者', body)
        self.assertIn(r['content_digest'], body)
        again = review.publish(rec, doc, platform, '2026-11-10T01:00:00Z')
        self.assertEqual(len(again['items']), len(rec['items']))  # no second issue for the same content

    def test_changed_content_gets_an_issue_of_its_own(self):
        doc = relaxed_report()
        platform = FakePlatform()
        rec = review.publish({'schema_version': '1', 'platform': 'fake', 'repo': 'o/r', 'items': []}, doc, platform, '2026-11-09T01:00:00Z')
        doc['relaxations'][0]['content_digest'] = 'sha256:' + '6' * 64
        again = review.publish(rec, doc, platform, '2026-11-10T01:00:00Z')
        self.assertEqual(len([i for i in again['items'] if i['review_type'] == 'relaxation']), 2)


def reads(*ids):
    """Read attempts by another tenant's user; they rest on TENANT_ITEM, which the owner made a 合法例外."""
    return cases(*(('READ-other-tenant', name, {}) for name in ids))


def record_ref(doc, source):
    path = Path(tempfile.mkdtemp(dir=CONTROL)) / 'review-record.json'
    return {'path': str(path), 'digest': control.write(path, doc, source)}


def decided(r, decision, opened_at='2026-11-09T01:00:00Z'):
    """A review record in which the owner proposed the relaxation and the second approver decided it."""
    rec = record(r, opened_at)
    events = [labeled(9001, OWNER, 'relaxation:propose', T.format(1))]
    notes = [comment(1, OWNER, 'tenant B reads what alice shares', T.format(1))]
    if decision:
        events.append(labeled(9002, SECOND, f'relaxation:{decision}', T.format(2)))
        notes.append(comment(2, SECOND, f'{decision}: checked against the sharing spec', T.format(2)))
    rec = review.sync(rec, ROLES, FakePlatform(events={7: events}, comments={7: notes}))
    rec['platform'] = 'github'
    return rec


class RelaxationsInARun(unittest.TestCase):
    """What a run does with the second approval of the confirmation items it rests on."""

    def setUp(self):
        self.m = reads('R1', 'R2')
        self.source = self.m['target']['project']

    def scan(self, m=None):
        world = scripted.World(attempt=(403, []))
        rep, by_id, _ = run(m or self.m, world)
        return rep, by_id, world

    def relaxation(self, rep, subject=TENANT_ITEM):
        return next(r for r in rep['relaxations'] if r['subject'] == subject)

    def test_without_a_second_approval_the_relaxation_applies_and_is_listed_as_a_single_approval(self):
        rep, by_id, _ = self.scan()
        self.assertEqual([e['result'] for e in by_id.values()], ['passed', 'passed'])  # it applies
        r = self.relaxation(rep)
        self.assertEqual((r['kind'], r['approval']), ('confirmation_item', {
            'state': 'single_approval', 'issue': None, 'opened_at': None, 'review_due': None, 'overdue': False, 'proposed_by': []}))
        self.assertIn(TENANT_ITEM, rep['confirmation_list']['single_approval'])
        md = report.render_markdown(rep)
        self.assertIn('## 放寬預設的核准', md)
        self.assertIn(f'| 確認項目 | `{TENANT_ITEM}` | {r["version"]} | 單人核准，尚無第二人核准 | — | — | 未開立 |', md)
        self.assertIn(f'  - 確認項目 `{TENANT_ITEM}`：尚未開立工單，未開始計期', md)

    def test_only_what_relaxes_s2_is_listed(self):
        rep, _, _ = self.scan()
        listed = json.loads(Path(self.m['confirmation_list']['path']).read_text(encoding='utf-8'))
        expected = [i['item_id'] for i in listed['items'] if not i['out_of_scope'] and confirmation.relaxes(i)]
        self.assertEqual([r['subject'] for r in rep['relaxations']], expected)
        accepted = [i['item_id'] for i in listed['items'] if i['status'] == 'accepted']
        self.assertTrue(accepted)
        self.assertFalse(set(accepted) & {r['subject'] for r in rep['relaxations']})  # 接受不需要第二人核准
        self.assertFalse([i for i in listed['items'] if i['source'] == 'S1' and confirmation.relaxes(i)])

    def test_an_approved_relaxation_is_no_longer_a_single_approval(self):
        first, _, _ = self.scan()
        self.m['review_record'] = record_ref(decided(self.relaxation(first), 'approve'), self.source)
        rep, by_id, _ = self.scan()
        approval = self.relaxation(rep)['approval']
        self.assertEqual((approval['state'], approval['proposed_by'], approval['decision']['by'], approval['issue']),
                         ('approved', [OWNER], SECOND, 7))
        self.assertNotIn(TENANT_ITEM, rep['confirmation_list']['single_approval'])
        self.assertEqual([e['result'] for e in by_id.values()], ['passed', 'passed'])
        md = report.render_markdown(rep)
        self.assertIn('| 第二人已核准 | app-owner（301） | second-reader（302），`2026-11-10T02:00:00Z` | 7 |', md)

    def test_a_rejected_relaxation_is_not_applied_and_its_tests_send_nothing(self):
        first, _, _ = self.scan()
        self.m['review_record'] = record_ref(decided(self.relaxation(first), 'reject'), self.source)
        prepared = []

        def prepare(project):
            prepared.append(project)
            raise AssertionError('no test can run: the environment must not be prepared')
        rep = scan.run(self.m, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual({e['result'] for e in rep['execution_records']}, {'blocked'})
        for e in rep['execution_records']:
            self.assertIn(f'the relaxation of confirmation item {TENANT_ITEM} was rejected by the second approver', e['error'])
        self.assertEqual(prepared, [])
        self.assertEqual(self.relaxation(rep)['approval']['state'], 'rejected')
        self.assertNotIn(TENANT_ITEM, rep['confirmation_list']['single_approval'])
        self.assertIn(f'- **已退回、不套用**：確認項目 `{TENANT_ITEM}`；理由：reject: checked against the sharing spec',
                      report.render_markdown(rep))

    def test_a_rejection_blocks_only_the_tests_on_that_item(self):
        first, _, _ = self.scan()
        m = cases(('READ-other-tenant', 'R1', {}), ('READ-same-tenant', 'S1', {}))  # S1 rests on another item
        m['review_record'] = record_ref(decided(self.relaxation(first), 'reject'), self.source)
        rep, by_id, _ = self.scan(m)
        self.assertEqual((by_id['R1']['result'], by_id['S1']['result']), ('blocked', 'passed'))

    def test_what_the_owner_changes_after_the_approval_is_a_single_approval_again(self):
        first, _, _ = self.scan()
        ref = self.m['confirmation_list']
        doc = json.loads(Path(ref['path']).read_text(encoding='utf-8'))
        item = next(i for i in doc['items'] if i['item_id'] == TENANT_ITEM)
        item['review']['expiry'] = '2100-01-01T00:00:00Z'  # extended, with the approval of nobody else
        self.m['confirmation_list'] = {'path': ref['path'], 'digest': owner_wrote(ref['path'], doc, self.source)}
        self.m['review_record'] = record_ref(decided(self.relaxation(first), 'approve'), self.source)
        rep, _, _ = self.scan()
        r = self.relaxation(rep)
        self.assertNotEqual(r['content_digest'], self.relaxation(first)['content_digest'])
        self.assertEqual((r['approval']['state'], r['approval']['issue']), ('single_approval', None))
        self.assertIn(TENANT_ITEM, rep['confirmation_list']['single_approval'])

    def test_a_single_approval_open_for_too_long_is_marked_overdue(self):
        first, _, _ = self.scan()
        self.m['review_record'] = record_ref(decided(self.relaxation(first), None, opened_at='2026-01-01T00:00:00Z'), self.source)
        rep, by_id, _ = self.scan()
        approval = self.relaxation(rep)['approval']
        self.assertEqual((approval['state'], approval['overdue'], approval['review_due']), ('single_approval', True, '2026-01-31T00:00:00Z'))
        self.assertEqual([e['result'] for e in by_id.values()], ['passed', 'passed'])  # overdue changes nothing else
        self.assertIn('覆核期限 `2026-01-31T00:00:00Z`，**已逾期**', report.render_markdown(rep))

    def test_the_report_refuses_a_decision_by_an_account_that_proposed(self):
        first, _, _ = self.scan()
        self.m['review_record'] = record_ref(decided(self.relaxation(first), 'approve'), self.source)
        rep, _, _ = self.scan()
        self.relaxation(rep)['approval']['decision']['by'] = dict(OWNER)
        self.assertTrue(any('proposed it' in p for p in report.validate(rep)))

    def test_the_report_refuses_single_approvals_that_differ_from_the_relaxations(self):
        rep, _, _ = self.scan()
        rep['confirmation_list']['single_approval'] = []
        self.assertTrue(any('single_approval' in p for p in report.validate(rep)))


class DomainExceptionsInARun(unittest.TestCase):
    """TK-SBX-012 with TK-REQ-014: a domain exception is a relaxation too."""

    EXCEPTION = {'account': 'billing@partner.io', 'reason': 'the payment sandbox only accepts its own domain',
                 'confirmed_by': 'app-owner', 'confirmed_at': '2026-11-04T00:00:00Z'}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.m = manifest_for_recipe_change(self.tmp.name, lambda r: r['test_data'].update(domain_exceptions=[dict(self.EXCEPTION)]))
        self.m['tests'] = [dict(next(t for t in self.m['tests'] if t['test_id'] == 'READ-other-tenant'))]
        self.source = self.m['target']['project']

    def exception(self, rep):
        return next(r for r in rep['relaxations'] if r['kind'] == 'domain_exception')

    def test_a_domain_exception_is_listed_as_a_single_approval_until_a_second_person_decides(self):
        rep, by_id, _ = run(self.m, scripted.World(attempt=(403, [])))
        r = self.exception(rep)
        self.assertEqual((r['subject'], r['version'], r['approval']['state']), ('billing@partner.io', None, 'single_approval'))
        self.assertEqual([e['result'] for e in by_id.values()], ['passed'])
        self.assertIn('| 網域例外 | `billing@partner.io` | — | 單人核准，尚無第二人核准 |', report.render_markdown(rep))

    def test_an_approved_domain_exception_says_so_and_a_changed_reason_is_not_approved(self):
        first, _, _ = run(self.m, scripted.World(attempt=(403, [])))
        self.m['review_record'] = record_ref(decided(self.exception(first), 'approve'), self.source)
        rep, _, _ = run(self.m, scripted.World(attempt=(403, [])))
        self.assertEqual(self.exception(rep)['approval']['state'], 'approved')
        other = review.relaxation('domain_exception', 'billing@partner.io', None,
                                  {'account': 'billing@partner.io', 'reason': 'another reason'})
        self.assertNotEqual(other['content_digest'], self.exception(rep)['content_digest'])

    def test_a_rejected_domain_exception_blocks_the_run_before_anything_starts(self):
        first, _, _ = run(self.m, scripted.World(attempt=(403, [])))
        self.m['review_record'] = record_ref(decided(self.exception(first), 'reject'), self.source)

        def prepare(project):
            raise AssertionError('the environment must not be prepared')
        rep = scan.run(self.m, prepare=prepare).report
        self.assertEqual(report.validate(rep), [])
        self.assertEqual(rep['status'], 'blocked')
        self.assertIn("the domain exception of ['billing@partner.io'] was rejected by the second approver", rep['status_reason'])
        self.assertEqual(self.exception(rep)['approval']['state'], 'rejected')



class AnAccountThatTriedToProposeHasProposed(unittest.TestCase):
    """〈定義：第二人核准〉 曾提出 (TK-REQ-014, #114): a refused attempt to propose still makes the account a proposer."""

    def test_a_refused_proposal_then_an_approval_by_the_same_account_is_self_approval(self):
        from toolkit.tests.test_review import comment, labeled
        events = [labeled(9001, BOTH, 'relaxation:propose', T.format(1)),   # no comment before it: refused, no_reason
                  labeled(9002, OWNER, 'relaxation:propose', T.format(2)),
                  labeled(9003, BOTH, 'relaxation:approve', T.format(3))]
        notes = [comment(2, OWNER, 'propose because of the sharing spec', T.format(2)),
                 comment(3, BOTH, 'approve because of the sharing spec', T.format(3))]
        rec = review.sync(record(), ROLES, FakePlatform(events={7: events}, comments={7: notes}))
        self.assertEqual(review.validate(rec), [])
        self.assertEqual(outcome(rec), ([('propose', 'app-owner')],
                                        [('propose', 'owner-and-security', 'no_reason'),
                                         ('approve', 'owner-and-security', 'self_approval')]))
        self.assertEqual(review.approval(rec, RELAXATION, '2026-11-11T00:00:00Z')['state'], 'single_approval')


def decision(eid, who, option, hour, reason='because'):
    at = T.format(hour)
    return {'event_id': eid, 'option': option, 'by': who, 'at': at, 'reason': reason,
            'reason_comments': [{'id': eid, 'updated_at': at}]}


class RecordsTheToolkitCouldNotHaveWritten(unittest.TestCase):
    """#114: review.validate refuses what sync never writes, so a run is blocked in preflight instead of crashing."""

    def refused(self, rec, expected):
        problems = review.validate(rec)
        self.assertTrue(any(expected in p for p in problems), problems)

    def test_a_relaxation_decided_without_a_proposal(self):
        rec = record()
        rec['items'][0]['decisions'] = [decision(1, SECOND, 'approve', 1)]
        self.refused(rec, 'decided only after it was proposed')

    def test_a_relaxation_decided_by_an_account_that_had_proposed(self):
        for earlier in ('decisions', 'rejected'):
            with self.subTest(earlier=earlier):
                rec = record()
                item = rec['items'][0]
                item['decisions'] = [decision(2, OWNER, 'propose', 2), decision(3, BOTH, 'approve', 3)]
                attempt = decision(1, BOTH, 'propose', 1)
                if earlier == 'rejected':
                    item['rejected'] = [{k: attempt[k] for k in ('event_id', 'option', 'by', 'at')} | {'problem': 'no_reason'}]
                else:
                    item['decisions'].insert(0, attempt)
                self.refused(rec, 'proposed this relaxation and cannot decide it')

    def test_an_option_of_another_review_type(self):
        rec = record()
        rec['items'][0]['decisions'] = [decision(1, OWNER, 'propose', 1), decision(2, SECURITY, 'evidence_pending', 2)]
        self.refused(rec, "option 'evidence_pending' is not one of a relaxation review")
        finding = {'review_type': 'candidate_finding', 'fingerprint': 'sha256:' + '3' * 64, 'fingerprint_version': 'fp-authz-v1',
                   'issue': 8, 'opened_at': '2026-11-09T01:00:00Z',
                   'versions': {'requirement_id': 'S2-OWNER-ONLY@documents', 'requirement_version': 1, 'commit': 'c', 'run_id': 'r'},
                   'decisions': [decision(1, SECURITY, 'propose', 1)], 'rejected': []}
        rec = {**record(), 'items': [finding]}
        self.refused(rec, "option 'propose' is not one of a candidate_finding review")

    def test_a_record_with_a_bad_time_is_refused_for_its_time_not_with_a_crash(self):
        rec = record()
        rec['items'][0]['decisions'] = [decision(1, OWNER, 'propose', 1), {**decision(2, SECOND, 'approve', 2), 'at': 'yesterday'}]
        self.refused(rec, "'yesterday' is not an ISO 8601 UTC time")

    def test_a_later_refused_attempt_does_not_undo_an_earlier_decision(self):
        rec = record()
        item = rec['items'][0]
        item['decisions'] = [decision(1, OWNER, 'propose', 1), decision(2, BOTH, 'approve', 2)]
        item['rejected'] = [{'event_id': 3, 'option': 'propose', 'by': BOTH, 'at': T.format(3), 'problem': 'self_approval'}]
        self.assertEqual(review.validate(rec), [])


if __name__ == '__main__':
    unittest.main()
