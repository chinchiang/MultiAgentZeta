"""#224 (TK-MOD-003, TK-REV-020): a candidate whose preconditions repeat a value has the repeats taken out before
the gate, in the order the values first came, and its record says what they were before and after."""
import unittest

from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded, reviewed

# The shape of intranet-glm's answer of 2026-12-27 (reasoning effort low): the preconditions repeat a value.
REPEATED = ['authenticated', 'authenticated', 'same_tenant_member', 'authenticated']


def review_with(preconditions):
    candidate = {**CANDIDATE, 'preconditions': preconditions}
    said = blocks(output([candidate], **{'CL-AUTHZ-OBJ-001': 'candidate'}))
    result, _ = reviewed(recorded(documents=said))
    return result['candidates'][0]


class TheModelReview(unittest.TestCase):
    def test_repeated_preconditions_are_taken_out_and_the_candidate_passes_the_gate(self):
        candidate = review_with(REPEATED)
        self.assertNotEqual(candidate['decision'], 'rejected', candidate['reason'])
        self.assertEqual(candidate['preconditions'], ['authenticated', 'same_tenant_member'])
        self.assertEqual(candidate['preconditions_deduplicated'],
                         {'before': REPEATED, 'after': ['authenticated', 'same_tenant_member']})

    def test_the_answer_of_2026_12_27_has_both_its_candidates_pass_the_gate(self):
        """intranet-glm's answer (reasoning effort low): CL-AUTHZ-OBJ-001 and -004 found, -002 and -003 checked,
        both candidates' preconditions repeating authenticated. Both were rejected before #224."""
        found = [{**CANDIDATE, 'preconditions': ['authenticated', 'authenticated', 'same_tenant_member']},
                 {**CANDIDATE, 'checklist_item': 'CL-AUTHZ-OBJ-004', 'preconditions': ['authenticated', 'authenticated']}]
        said = blocks(output(found, **{'CL-AUTHZ-OBJ-001': 'candidate', 'CL-AUTHZ-OBJ-004': 'candidate'}))
        result, _ = reviewed(recorded(documents=said))
        task = next(t for t in result['tasks'] if t['task_id'] == 'database:public.documents')
        self.assertEqual([(i['item_id'], i['state']) for i in task['item_states']],
                         [('CL-AUTHZ-OBJ-001', 'candidate'), ('CL-AUTHZ-OBJ-002', 'checked_none'),
                          ('CL-AUTHZ-OBJ-003', 'checked_none'), ('CL-AUTHZ-OBJ-004', 'candidate')])
        self.assertEqual([(c['checklist_item'], c['decision'] != 'rejected', c['preconditions'],
                           c['preconditions_deduplicated']['before']) for c in result['candidates']],
                         [('CL-AUTHZ-OBJ-001', True, ['authenticated', 'same_tenant_member'],
                           ['authenticated', 'authenticated', 'same_tenant_member']),
                          ('CL-AUTHZ-OBJ-004', True, ['authenticated'], ['authenticated', 'authenticated'])])

    def test_preconditions_without_repeats_are_left_as_they_are_and_say_so(self):
        candidate = review_with(['authenticated', 'same_tenant_member'])
        self.assertEqual((candidate['preconditions'], candidate['preconditions_deduplicated']),
                         (['authenticated', 'same_tenant_member'], None))

    def test_preconditions_that_are_not_all_text_are_left_to_the_format_to_refuse(self):
        candidate = review_with(['authenticated', 7, 7])
        self.assertEqual((candidate['decision'], candidate['preconditions_deduplicated']), ('rejected', None))

    def test_another_format_error_is_still_refused_for_that(self):
        """Only the repeats are taken out: a candidate wrong in another way is rejected for that, and like the
        rest of a refused candidate's content its preconditions are not kept."""
        candidate = {**CANDIDATE, 'preconditions': REPEATED, 'root_cause': 'not-a-root-cause'}
        said = blocks(output([candidate], **{'CL-AUTHZ-OBJ-001': 'candidate'}))
        result, _ = reviewed(recorded(documents=said))
        rec = result['candidates'][0]
        self.assertEqual(rec['decision'], 'rejected')
        self.assertIn('root_cause', rec['reason'])
        self.assertNotIn('non-unique', rec['reason'])
        self.assertEqual((rec['preconditions'], rec['preconditions_deduplicated']), (None, None))


if __name__ == '__main__':
    unittest.main()
