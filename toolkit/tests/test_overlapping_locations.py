"""#226 (TK-DAT-005): two candidates are one only when their places in the code are the same file, lines and symbol.
Places that overlap, or that the model drew differently around one policy, stay apart: overlapping is not the same
evidence, and the reviewer decides whether two groups are one."""
import unittest

from toolkit.tests.test_model_review_path import CANDIDATE, blocks, output, recorded, reviewed


def grouped(*lines):
    """The groups of one task's candidates, alike in all but the lines of their place, with no symbol."""
    found = [{**CANDIDATE, 'checklist_item': item, 'preconditions': ['authenticated'],
              'location': {'file': CANDIDATE['location']['file'], 'lines': list(span)}}
             for item, span in zip(('CL-AUTHZ-OBJ-001', 'CL-AUTHZ-OBJ-004'), lines)]
    said = blocks(output(found, **{'CL-AUTHZ-OBJ-001': 'candidate', 'CL-AUTHZ-OBJ-004': 'candidate'}))
    result, _ = reviewed(recorded(documents=said))
    return result


class PlacesThatAreNotTheSame(unittest.TestCase):
    def test_the_answer_of_2026_12_27_stays_two_groups(self):
        """intranet-glm after #225: lines 4-13 (the select and insert policies, and the update policy's first line)
        and 13-16 (the update policy), overlapping at line 13. Read and update are two policies, and two groups."""
        result = grouped((4, 13), (13, 16))
        self.assertEqual([c['decision'] for c in result['candidates']], ['accepted', 'accepted'])
        self.assertEqual(sorted(g['location']['lines'] for g in result['groups']), [[4, 13], [13, 16]])

    def test_two_places_drawn_differently_around_one_policy_stay_two_groups(self):
        """Lines 4-6 and 4-5 are both the select policy: the same, perhaps, but not shown to be."""
        result = grouped((4, 6), (4, 5))
        self.assertEqual(len(result['groups']), 2)
        self.assertEqual(sorted(len(g['members']) for g in result['groups']), [1, 1])

    def test_the_same_place_is_one_group(self):
        """The rule the two above leave as it is: the same file, lines and symbol merge."""
        result = grouped((4, 6), (4, 6))
        self.assertEqual([len(g['members']) for g in result['groups']], [2])


if __name__ == '__main__':
    unittest.main()
