"""Pulling the pinned build images before the tests (TK-SUP-002, #145): bounded retries, what the registry said,
and the digest of what was pulled. No test here needs Docker."""
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from toolkit.tools import pull_build_images as tool

REPO = Path(__file__).resolve().parents[2]
DIGEST = 'sha256:' + 'a' * 64
IMAGE = 'registry.example/library/busybox:1.37.0'
REFERENCE = f'{IMAGE}@{DIGEST}'
HERE = json.dumps([f'registry.example/library/busybox@{DIGEST}'])
REFUSED = (125, 'Error response from daemon: error from registry: Data limit exceeded')


class Docker:
    """Answers `docker pull` from a list, in order, and `docker image inspect` with one answer."""

    def __init__(self, pulls, inspect=(0, HERE)):
        self.pulls, self.inspect, self.calls = list(pulls), inspect, []

    def __call__(self, args, timeout):
        self.calls.append(args)
        return self.pulls.pop(0) if args[0] == 'pull' else self.inspect

    def pulled(self):
        return sum(1 for args in self.calls if args[0] == 'pull')


def matrix(**images):
    return {'build_images': images or {'busybox': {'image': IMAGE, 'digest': DIGEST}}}


class PullingOneImage(unittest.TestCase):
    def pull(self, docker):
        waited, said = [], []
        return tool.pull(REFERENCE, DIGEST, docker, waited.append, said.append), waited, said

    def test_a_pull_that_succeeds_at_once_is_not_repeated_and_waits_for_nothing(self):
        docker = Docker([(0, 'Status: Downloaded')])
        self.assertEqual(self.pull(docker), (None, [], []))
        self.assertEqual(docker.calls[0], ['pull', REFERENCE])
        self.assertEqual(docker.pulled(), 1)

    def test_a_pull_that_fails_is_tried_again_after_the_wait_and_what_was_answered_is_said(self):
        docker = Docker([REFUSED, (0, 'Status: Downloaded')])
        problem, waited, said = self.pull(docker)
        self.assertIsNone(problem)
        self.assertEqual(waited, [tool.WAITS[0]])
        self.assertEqual(len(said), 1)
        self.assertIn('Data limit exceeded', said[0])
        self.assertIn('attempt 1 of 3', said[0])

    def test_a_pull_that_never_completes_counts_as_a_failed_attempt(self):
        docker = Docker([(None, 'TimeoutExpired'), (0, '')])
        problem, waited, said = self.pull(docker)
        self.assertIsNone(problem)
        self.assertIn('TimeoutExpired', said[0])

    def test_the_attempts_are_bounded_and_the_last_answer_is_the_problem(self):
        docker = Docker([REFUSED] * 5)
        problem, waited, said = self.pull(docker)
        self.assertEqual(docker.pulled(), len(tool.WAITS) + 1)
        self.assertEqual(waited, list(tool.WAITS))
        self.assertEqual(len(said), len(tool.WAITS) + 1)
        self.assertIn('could not be pulled in 3 attempts', problem)
        self.assertIn('Data limit exceeded', problem)
        self.assertFalse(any(args[0] == 'image' for args in docker.calls))

    def test_an_image_that_is_here_under_another_digest_is_a_problem(self):
        other = json.dumps(['registry.example/library/busybox@sha256:' + 'b' * 64])
        problem, _, _ = self.pull(Docker([(0, '')], inspect=(0, other)))
        self.assertIn('not under the pinned digest ' + DIGEST, problem)

    def test_an_image_that_cannot_be_inspected_is_a_problem(self):
        for inspect in ((1, 'No such image'), (None, 'OSError'), (0, 'not json'), (0, '{}'), (0, 'null')):
            with self.subTest(inspect=inspect):
                problem, _, _ = self.pull(Docker([(0, '')], inspect=inspect))
                self.assertTrue(problem)


class TheImagesTheMatrixPins(unittest.TestCase):
    def test_each_build_image_is_named_with_its_digest(self):
        self.assertEqual(tool.references(matrix()), ([('busybox', REFERENCE, DIGEST)], []))

    def test_a_matrix_that_pins_no_build_image_is_a_problem(self):
        for doc in ({}, {'build_images': {}}, {'build_images': None}, {'build_images': []}, None, []):
            with self.subTest(doc=doc):
                self.assertEqual(tool.references(doc), ([], ['the support matrix pins no build image']))

    def test_an_entry_without_its_image_or_digest_is_a_problem_and_is_not_pulled(self):
        for entry in ({'image': IMAGE}, {'digest': DIGEST}, {'image': '', 'digest': DIGEST},
                      {'image': IMAGE, 'digest': 'a' * 64}, {'image': IMAGE, 'digest': None}, 'busybox', None):
            with self.subTest(entry=entry):
                found, problems = tool.references(matrix(odd=entry))
                self.assertEqual(found, [])
                self.assertEqual(problems, ['build image odd: the support matrix does not pin its image and digest'])


class TheCommand(unittest.TestCase):
    def run_main(self, doc, docker):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'matrix.json'
            if doc is not None:
                path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding='utf-8')
            code = tool.main(out, err, docker, lambda seconds: None, path)
        return code, out.getvalue(), err.getvalue()

    def test_every_image_here_is_success(self):
        code, out, err = self.run_main(matrix(), Docker([(0, '')]))
        self.assertEqual((code, err), (0, ''))
        self.assertIn(f'build image busybox: {REFERENCE} is here', out)

    def test_a_refused_pull_fails_the_command_and_shows_what_the_registry_said(self):
        code, out, err = self.run_main(matrix(), Docker([REFUSED] * 3))
        self.assertEqual(code, 1)
        self.assertEqual(err.count('Data limit exceeded'), 4)  # one line an attempt, and the problem at the end
        self.assertIn('build images not ready: build image busybox:', err)

    def test_one_image_failing_does_not_hide_the_others(self):
        doc = matrix(a={'image': IMAGE, 'digest': DIGEST}, b={'image': IMAGE, 'digest': DIGEST})
        code, out, err = self.run_main(doc, Docker([REFUSED] * 3 + [(0, '')]))
        self.assertEqual(code, 1)
        self.assertIn('build image b:', out)
        self.assertIn('build image a:', err)

    def test_a_matrix_that_cannot_be_read_or_pins_nothing_fails(self):
        for doc in (None, 'not json', {}):
            with self.subTest(doc=doc):
                docker = Docker([])
                code, out, err = self.run_main(doc, docker)
                self.assertEqual((code, docker.calls), (1, []))
                self.assertTrue(err)


class TheRepositoryAsItIs(unittest.TestCase):
    def test_the_matrix_of_the_repository_names_build_images_to_pull(self):
        found, problems = tool.references(json.loads(tool.MATRIX.read_text(encoding='utf-8')))
        self.assertEqual(problems, [])
        self.assertTrue(found)

    def test_the_workflow_pulls_the_build_images_before_it_runs_the_tests(self):
        text = (REPO / '.github' / 'workflows' / 'env-tests.yml').read_text(encoding='utf-8')
        pull = text.index('toolkit/tools/pull_build_images.py')
        tests = text.index('toolkit/tools/env_tests.py --ci')
        self.assertLess(pull, tests)
        step = text[text.rindex('- name:', 0, pull):pull]
        self.assertIsNone(re.search(r'continue-on-error|\|\|\s*true|if:', step))

    def test_the_waits_keep_a_refusal_within_about_a_minute(self):
        self.assertEqual(tool.WAITS, (10, 30))


if __name__ == '__main__':
    unittest.main()
