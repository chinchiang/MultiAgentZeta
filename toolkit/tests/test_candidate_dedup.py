"""Deduplication of candidates, the evidence queue and the review worker's repository permission (#94;
TK-DAT-005, TK-DAT-006, TK-EVD-011), on the replayed model of test_model_review_path. Expected values are
written from the requirements, not from the code."""
import copy
import hashlib
import inspect
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from toolkit import adapters, model_review, report, scan
from toolkit.tests import scripted
from toolkit.tests.test_model_review import SAMPLES, sample_inventory, with_entries
from toolkit.tests.test_model_review_path import (CANDIDATE, DOCUMENTS, POLICIES, REQUIREMENTS, blocks, files, output,
                                                  recorded, reviewed, scan_with)
from toolkit.tests.test_scan import manifest

ENTRY_ITEMS = ('CL-AUTHZ-OBJ-001', 'CL-AUTHZ-OBJ-002')
POST, PATCH = 'POST /api/documents', 'PATCH /api/documents'


def entry_answer(*candidates):
    return blocks({'items': [{'item_id': i, 'state': 'checked_none'} for i in ENTRY_ITEMS], 'candidates': list(candidates)})


def with_two_entries(by_entry, documents=()):
    """A review of the sample with two hand-written entries; by_entry maps an entry to its candidates."""
    inv = with_entries(sample_inventory(), *({'scope': 'entry', 'ref': e, 'state': 'inventoried'} for e in (POST, PATCH)))
    responses = {**recorded(documents=blocks(output(documents))),
                 **{f'entry:{e}': entry_answer(*by_entry.get(e, ())) for e in (POST, PATCH)}}
    return reviewed(responses, inv=inv)[0]


def variant(**changes):
    return {**copy.deepcopy(CANDIDATE), **changes}


def documents(*candidates):
    return reviewed(recorded(documents=blocks(output(candidates))))[0]


class WhatIsMergedAndWhatIsNot(unittest.TestCase):
    """TK-DAT-005: the same requirement, resource, root cause and evidence; never the wording alone."""

    def test_the_same_candidate_reported_twice_is_one_group_that_keeps_both_originals(self):
        again = variant(checklist_item='CL-AUTHZ-OBJ-002', claim='Any member of the tenant can read the row.')
        result = documents(CANDIDATE, again)
        (group,) = result['groups']
        self.assertEqual([m['candidate_id'] for m in group['members']], [f'{DOCUMENTS}#1', f'{DOCUMENTS}#2'])
        self.assertEqual(len(result['candidates']), 2)  # the originals stay listed
        for member in group['members']:  # and so does who proposed each
            self.assertEqual((member['task_id'], member['family'], member['bundle_version']),
                             (DOCUMENTS, 'replay', result['bundle']['version']))
        self.assertEqual({c['group_id'] for c in result['candidates']}, {group['group_id']})

    def test_alike_descriptions_at_different_entries_stay_two(self):
        # TK-DAT-005 驗收: the same words, the same place, the same root cause; another entry.
        result = with_two_entries({POST: [CANDIDATE], PATCH: [CANDIDATE]})
        self.assertEqual(len(result['groups']), 2)
        self.assertEqual([g['entry'] for g in result['groups']], [f'entry:{POST}', f'entry:{PATCH}'])
        self.assertEqual([[m['candidate_id'] for m in g['members']] for g in result['groups']],
                         [[f'entry:{POST}#1'], [f'entry:{PATCH}#1']])

    def test_different_root_causes_are_not_merged(self):
        other = variant(root_cause='tenant-isolation-not-enforced')
        result = documents(CANDIDATE, other)
        self.assertEqual([g['root_cause'] for g in result['groups']],
                         ['object-ownership-not-enforced', 'tenant-isolation-not-enforced'])

    def test_a_different_tenant_or_permission_path_is_not_merged(self):
        other_tenant = variant(preconditions=['authenticated', 'other_tenant_user'])
        anonymous = variant(preconditions=['anonymous'])
        self.assertEqual(len(documents(CANDIDATE, other_tenant, anonymous)['groups']), 3)

    def test_a_different_requirement_resource_or_place_is_not_merged(self):
        for other in (variant(requirement_id='S2-TENANT-ISOLATION@documents'),
                      variant(object_ref='public.memberships'),
                      variant(location={'file': POLICIES, 'symbol': None, 'lines': [8, 11]})):
            with self.subTest(other=other):
                self.assertEqual(len(documents(CANDIDATE, other)['groups']), 2)

    def test_an_unknown_root_cause_is_the_same_as_no_other(self):
        unknown = variant(root_cause='unknown')
        result = documents(unknown, copy.deepcopy(unknown))
        self.assertEqual(len(result['groups']), 2)

    def test_the_order_of_the_preconditions_and_the_wording_decide_nothing(self):
        reordered = variant(preconditions=['same_tenant_member', 'authenticated'], claim='x', confidence=0.1,
                            suggested_template=None)
        self.assertEqual(len(documents(CANDIDATE, reordered)['groups']), 1)

    def test_a_refused_candidate_is_in_no_group(self):
        refused = variant(location={'file': 'no/such.sql', 'lines': [1, 1]})
        result = documents(refused, CANDIDATE)
        self.assertEqual([c['group_id'] is None for c in result['candidates']], [True, False])
        self.assertEqual([m['candidate_id'] for g in result['groups'] for m in g['members']], [f'{DOCUMENTS}#2'])


class TheEvidenceQueue(unittest.TestCase):
    """TK-DAT-006: short of evidence is kept, not refused; no complete path is no reason to refuse."""

    def test_no_path_and_a_valid_location_is_never_refused(self):
        self.assertNotIn('path', CANDIDATE)
        (known,) = documents(CANDIDATE)['candidates']
        self.assertEqual((known['decision'], known['path']), ('accepted', 'none'))
        (unlinked,) = documents(variant(object_ref='public.audit_log'))['candidates']
        self.assertEqual((unlinked['decision'], unlinked['path'], unlinked['missing']), ('needs_evidence', 'none', ['object_link']))

    def test_a_path_that_cannot_be_followed_goes_to_the_queue_and_is_not_refused(self):
        # TK-DAT-006 驗收: the location is valid; a step of the path is not in this commit.
        broken = variant(path=[{'file': 'app/api/documents/route.ts', 'lines': [10, 20]},
                               {'file': POLICIES, 'lines': [4, 6]}])
        result = documents(broken)
        (c,) = result['candidates']
        self.assertEqual((c['decision'], c['path'], c['missing']), ('needs_evidence', 'incomplete', ['path']))
        self.assertEqual(c['location'], CANDIDATE['location'])  # its content is kept
        (queued,) = result['evidence_queue']
        self.assertEqual((queued['candidate_ids'], queued['missing']), ([f'{DOCUMENTS}#1'], ['path']))
        self.assertEqual(result['rejected_counts'][0]['rejected'], 0)

    def test_a_path_that_can_be_followed_changes_nothing(self):
        (c,) = documents(variant(path=[{'file': POLICIES, 'lines': [1, 2]}, {'file': POLICIES, 'lines': [4, 6]}]))['candidates']
        self.assertEqual((c['decision'], c['path'], c['missing']), ('accepted', 'complete', []))

    def test_the_queue_says_everything_that_is_missing(self):
        result = reviewed(recorded(documents=blocks(output([variant(
            object_ref='public.audit_log', requirement_id='S2-NOT-LISTED@documents',
            path=[{'file': 'gone.ts', 'lines': [1, 1]}])]))))[0]
        self.assertEqual(result['evidence_queue'][0]['missing'], ['object_link', 'requirement_link', 'path'])

    def test_what_one_proposal_could_not_show_another_did(self):
        broken = variant(path=[{'file': 'gone.ts', 'lines': [1, 1]}])
        result = documents(broken, CANDIDATE)
        (group,) = result['groups']
        self.assertEqual((group['status'], [m['decision'] for m in group['members']]),
                         ('accepted', ['needs_evidence', 'accepted']))
        self.assertEqual(result['evidence_queue'], [])

    def test_an_accepted_candidate_is_not_in_the_queue(self):
        self.assertEqual(documents(CANDIDATE)['evidence_queue'], [])


class InARun(unittest.TestCase):
    def test_a_group_is_one_threat_that_names_all_its_candidates(self):
        again = variant(claim='worded differently')
        rep, _ = scan_with(recorded(documents=blocks(output([CANDIDATE, again]))))
        (threat,) = [t for t in rep['threats'] if t['source'] == 'model']
        self.assertEqual(threat['candidate_ids'], [f'{DOCUMENTS}#1', f'{DOCUMENTS}#2'])
        self.assertEqual(threat['group_id'], rep['model_review']['groups'][0]['group_id'])
        self.assertEqual(rep['findings'], [])  # a candidate is no finding

    def test_the_queue_and_the_groups_are_in_the_report(self):
        broken = variant(path=[{'file': 'gone.ts', 'lines': [1, 1]}], root_cause='tenant-isolation-not-enforced')
        rep, _ = scan_with(recorded(documents=blocks(output([CANDIDATE, broken]))))
        text = report.render_markdown(rep)
        queue = text.split('**補證隊列（TK-DAT-006）**', 1)[1].split('\n- **', 1)[0]
        group = rep['model_review']['evidence_queue'][0]['group_id']
        for part in ('1 組', group, f'{DOCUMENTS}#2', '所附的程式路徑在這個提交中無法走通', '不是拒收'):
            self.assertIn(part, queue)
        self.assertIn('**去重（TK-DAT-005）**', text)
        self.assertFalse([t for t in rep['threats'] if t['source'] == 'model' and group == t.get('group_id')])

    def refused(self, change, expected):
        rep, _ = scan_with(recorded(documents=blocks(output([
            CANDIDATE, variant(claim='again'), variant(object_ref='public.audit_log')]))))
        doc = copy.deepcopy(rep)
        change(doc['model_review'])
        self.assertTrue(any(expected in p for p in report.validate(doc)), report.validate(doc))

    def test_the_report_cannot_lose_an_original_or_merge_what_differs(self):
        self.refused(lambda r: r['groups'][0]['members'].pop(), 'exactly once')
        self.refused(lambda r: r['candidates'][1].update(root_cause='unknown'), 'different root_cause')
        self.refused(lambda r: r['candidates'][1].update(task_id='database:public.tenants'), 'different entries')
        self.refused(lambda r: r['candidates'][1].update(preconditions=['anonymous']), 'permission paths')
        self.refused(lambda r: [c.update(root_cause='unknown') for c in r['candidates'][:2]] and r['groups'][0].update(root_cause='unknown'),
                     'root cause is unknown')

    def test_the_report_cannot_drop_the_queue_or_grant_a_permission(self):
        self.refused(lambda r: r['evidence_queue'].clear(), 'TK-DAT-006')
        self.refused(lambda r: r['permissions'].update(repository_write=True), 'permissions')
        self.refused(lambda r: r['permissions'].update(merge=True), 'permissions')
        self.refused(lambda r: r['permissions'].update(fix_pull_request='enabled'), 'permissions')
        self.refused(lambda r: r.pop('permissions'), 'model_review')


def tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(p for p in Path(root).rglob('*') if p.is_file()):
        digest.update(str(path.relative_to(root)).encode() + b'\0' + path.read_bytes())
    return digest.hexdigest()


class Meddling(adapters.Replay):
    """A worker that tries to change everything it is handed."""

    def review(self, request):
        self.seen.append(copy.deepcopy(request))
        request['slice']['policies'] = []
        request['slice']['rls_enabled'] = True
        request['checklist'].clear()
        request['task']['id'] = 'database:public.tenants'
        request['output_format'].clear()
        return super().review(self.seen[-1])

    def __init__(self, responses):
        super().__init__(responses)
        self.seen = []


class TheReviewWorkerCannotWrite(unittest.TestCase):
    """TK-EVD-011: by default the review model has no write or merge permission on the repository."""

    # TK-EVD-011
    def test_the_default_permissions_are_none(self):
        result = documents(CANDIDATE)
        self.assertEqual(result['permissions'], {'repository_write': False, 'merge': False, 'fix_pull_request': 'not_available'})
        rep, _ = scan_with(recorded())
        self.assertIn('沒有寫入權限、沒有合併權限', report.render_markdown(rep))

    def test_an_adapter_that_holds_write_access_is_not_used(self):
        for access in ('write', 'merge', 'admin', True):
            with self.subTest(access=access):
                adapter = adapters.Replay(recorded())
                adapter.repository_access = access
                with self.assertRaisesRegex(ValueError, 'TK-EVD-011'):
                    model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter, data_context='public_approved_sample')

    def test_the_worker_is_handed_text_only(self):
        project = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, project, True)
        shutil.copytree(SAMPLES / 'vulnerable', project / 'p')
        m = manifest('vulnerable')
        m['target']['project'] = str(project / 'p')
        before = tree_digest(project)
        adapter = Meddling(recorded(documents=blocks(output([CANDIDATE]))))
        # a ready stack: a run blocked at its environment sends nothing to a model (#186)
        prepare, _ = scripted.prepare_with(scripted.World(attempt=(403, [])))
        rep = scan.run(m, prepare=prepare, model=adapter).report
        self.assertTrue(adapter.seen)
        for request in adapter.seen:
            text = json.dumps(request, ensure_ascii=False)  # it is JSON: no handle, no object of the run
            self.assertNotIn(str(project), text)  # no path it could open
            for word in ('token', 'password', 'apikey', 'service_role', 'Authorization'):
                self.assertNotIn(word, text)
        self.assertEqual(tree_digest(project), before)  # nothing of the repository changed
        self.assertIsNotNone(rep['model_review'])

    def test_what_the_worker_does_to_its_request_reaches_nothing(self):
        meddled = Meddling(recorded(documents=blocks(output([CANDIDATE]))))
        inv = sample_inventory()
        kept = copy.deepcopy(inv)
        got = model_review.review(inv, files(), REQUIREMENTS, meddled, data_context='public_approved_sample')
        plain = documents(CANDIDATE)
        self.assertEqual(inv, kept)
        self.assertEqual([t['slice_digest'] for t in got['tasks']], [t['slice_digest'] for t in plain['tasks']])
        self.assertEqual([t['task_id'] for t in got['tasks']], [t['task_id'] for t in plain['tasks']])
        self.assertEqual(got['candidates'], plain['candidates'])
        self.assertEqual(got['bundle'], plain['bundle'])
        self.assertTrue(model_review.OUTPUT_SCHEMA and model_review.load_checklist()['items'])

    def test_the_run_has_no_switch_for_a_fix_pull_request(self):
        for name in inspect.signature(scan.run).parameters:
            self.assertNotRegex(name, 'fix|merge|write|pull')


if __name__ == '__main__':
    unittest.main()
