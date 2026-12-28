"""#235: the object-authorization checklist (TK-REV-012) after the decisions of #231 and #232: CL-AUTHZ-OBJ-002 looks
for a policy that checks only the owner, not that the owner is still a member of the row's tenant, and says that
the tenant condition of a policy reading another table may be in that table's policies (#230); CL-AUTHZ-OBJ-004
says that a column may be locked by column privileges or a trigger the slice does not show. A changed checklist
is a new review bundle version (TK-REV-014), and the review request sends the new wording."""
import unittest

from toolkit import adapters, extract, inventory, model_review
from toolkit.tests.test_model_review import SAMPLES
from toolkit.tests.test_model_review_path import REQUIREMENTS, blocks, output


def item(item_id):
    return next(i for i in model_review.load_checklist()['items'] if i['id'] == item_id)


class TheWording(unittest.TestCase):
    def test_002_looks_for_an_owner_only_policy(self):
        look_for = item('CL-AUTHZ-OBJ-002')['look_for']
        for said in ('only the owner', 'still a member of the row\'s tenant', 'former member'):
            with self.subTest(said=said):
                self.assertIn(said, look_for)

    def test_002_says_a_tenant_condition_may_be_on_a_referenced_table(self):
        self.assertTrue(any('reads another table' in fp and 'that table\'s own policies' in fp
                            for fp in item('CL-AUTHZ-OBJ-002')['false_positives']))

    def test_004_says_a_column_may_be_locked_where_the_slice_does_not_show(self):
        found = [fp for fp in item('CL-AUTHZ-OBJ-004')['false_positives'] if 'column privileges' in fp]
        self.assertEqual(len(found), 1)
        for said in ('trigger', 'undetermined', 'tenant_id'):
            with self.subTest(said=said):
                self.assertIn(said, found[0])

    def test_004_keeps_a_with_check_that_drops_the_owner_a_candidate(self):
        # the vulnerable sample hands a row to another user: undetermined is only for a WITH CHECK that keeps the owner
        found = next(fp for fp in item('CL-AUTHZ-OBJ-004')['false_positives'] if 'column privileges' in fp)
        self.assertIn('keeps the owner but does not keep tenant_id', found)
        self.assertIn('when it has no WITH CHECK, its USING does', found)
        self.assertIn('does not keep the owner is a candidate as before', found)

    def test_004_still_looks_for_a_move_to_another_tenant(self):
        # #232: moving a row to another tenant breaks tenant isolation, so the item keeps it
        self.assertIn('move it to another tenant', item('CL-AUTHZ-OBJ-004')['look_for'])

    def test_every_item_keeps_the_fields_tk_rev_012_asks_for(self):
        self.assertEqual(model_review.checklist_problems(model_review.load_checklist()), [])


class TheBundle(unittest.TestCase):
    def test_the_checklist_is_version_2(self):
        self.assertEqual(model_review.load_checklist()['version'], 2)

    def test_the_review_request_sends_the_new_wording(self):
        files = extract.read_migrations(SAMPLES / 'patched')
        inv = inventory.inventory(files)
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.Replay({'database:public.documents': blocks(output())})
        model_review.review(inv, files, REQUIREMENTS, adapter, data_context='public_approved_sample')
        sent = {i['id']: i for i in adapter.requests[0]['checklist']}
        self.assertEqual(sent['CL-AUTHZ-OBJ-002']['look_for'], item('CL-AUTHZ-OBJ-002')['look_for'])
        self.assertEqual(sent['CL-AUTHZ-OBJ-004']['false_positives'], item('CL-AUTHZ-OBJ-004')['false_positives'])
        self.assertEqual(adapter.requests[0]['bundle_version'], model_review.bundle(adapter)['version'])


if __name__ == '__main__':
    unittest.main()
