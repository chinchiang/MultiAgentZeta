"""#225 (TK-REV-020, TK-DAT-006): a candidate whose requirement id leaves out the resource is given the one
requirement of the confirmation list that the id and @ begin, before the gate, and its record says what it was
before and after; with none or more than one, it goes to the gate as written."""
import unittest

from toolkit.tests.test_model_review_path import CANDIDATE, REQUIREMENTS, blocks, output, recorded, reviewed


def review_with(requirement_id, requirements=REQUIREMENTS, **more):
    candidate = {**CANDIDATE, 'requirement_id': requirement_id, **more}
    said = blocks(output([candidate], **{'CL-AUTHZ-OBJ-001': 'candidate'}))
    result, _ = reviewed(recorded(documents=said), requirements=requirements)
    return result['candidates'][0]


class TheModelReview(unittest.TestCase):
    def test_the_one_requirement_the_id_and_at_begin_is_given_and_said(self):
        candidate = review_with('S2-OWNER-ONLY')
        self.assertEqual((candidate['decision'], candidate['requirement_id']), ('accepted', 'S2-OWNER-ONLY@documents'))
        self.assertEqual(candidate['requirement_id_completed'],
                         {'before': 'S2-OWNER-ONLY', 'after': 'S2-OWNER-ONLY@documents'})

    def test_with_more_than_one_requirement_it_could_be_the_id_is_left_and_the_gate_decides(self):
        candidate = review_with('S2-OWNER-ONLY', requirements=REQUIREMENTS | {'S2-OWNER-ONLY@announcements'})
        self.assertEqual((candidate['decision'], candidate['requirement_id'], candidate['requirement_id_completed']),
                         ('needs_evidence', 'S2-OWNER-ONLY', None))

    def test_with_none_it_could_be_the_id_is_left_and_the_gate_decides(self):
        candidate = review_with('S2-NOT-A-REQUIREMENT')
        self.assertEqual((candidate['decision'], candidate['requirement_id_completed']), ('needs_evidence', None))

    def test_an_id_on_the_list_is_left_as_it_is(self):
        candidate = review_with('S2-OWNER-ONLY@documents')
        self.assertEqual((candidate['decision'], candidate['requirement_id_completed']), ('accepted', None))

    def test_an_id_that_only_begins_another_without_its_at_is_not_completed(self):
        """S2-OWNER is the start of S2-OWNER-ONLY@documents, but not followed by @: it names no requirement."""
        candidate = review_with('S2-OWNER')
        self.assertEqual((candidate['requirement_id'], candidate['requirement_id_completed']), ('S2-OWNER', None))

    def test_the_answer_of_2026_12_27_has_both_its_candidates_reach_the_requirement(self):
        """intranet-glm's answer after #224 (reasoning effort low): two candidates, preconditions repeating
        authenticated, requirement id S2-OWNER-ONLY. Both went to the evidence queue before #225."""
        found = [{**CANDIDATE, 'requirement_id': 'S2-OWNER-ONLY', 'preconditions': ['authenticated'] * 3},
                 {**CANDIDATE, 'checklist_item': 'CL-AUTHZ-OBJ-004', 'requirement_id': 'S2-OWNER-ONLY',
                  'preconditions': ['authenticated'] * 3}]
        said = blocks(output(found, **{'CL-AUTHZ-OBJ-001': 'candidate', 'CL-AUTHZ-OBJ-004': 'candidate'}))
        result, _ = reviewed(recorded(documents=said))
        self.assertEqual([(c['checklist_item'], c['decision'], c['requirement_id'], c['requirement_id_completed']['before'],
                           c['preconditions']) for c in result['candidates']],
                         [('CL-AUTHZ-OBJ-001', 'accepted', 'S2-OWNER-ONLY@documents', 'S2-OWNER-ONLY', ['authenticated']),
                          ('CL-AUTHZ-OBJ-004', 'accepted', 'S2-OWNER-ONLY@documents', 'S2-OWNER-ONLY', ['authenticated'])])

    def test_a_refused_candidate_keeps_none_of_it(self):
        candidate = review_with('S2-OWNER-ONLY', root_cause='not-a-root-cause')
        self.assertEqual((candidate['decision'], candidate['requirement_id_completed']), ('rejected', None))


if __name__ == '__main__':
    unittest.main()
