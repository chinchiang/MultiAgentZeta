"""The Docker Engine pin (TK-SUP-002, TK-SCP-001, #147): the support matrix's version, source, package revision
and dockerd digest, and the check CI runs after it installs the engine. No test here needs Docker."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from toolkit import acceptance
from toolkit.tools import check_docker_engine as check

REPO = Path(__file__).resolve().parents[2]
PINNED = {'version': '29.1.3', 'source': 'an archive', 'package': 'docker.io 29.1.3-0ubuntu4.1',
          'binary_sha256': 'd' * 64, 'binary_sha256_other_builds': {'amd64': 'e' * 64}}


def found(**changes):
    return {'version': '29.1.3', 'package': 'docker.io 29.1.3-0ubuntu4.1', 'binary': '/usr/bin/dockerd',
            'binary_sha256': 'd' * 64, **changes}


class TheEngineInUseIsThePinnedOne(unittest.TestCase):
    def test_an_engine_that_is_the_pinned_one_has_no_problem(self):
        self.assertEqual(check.problems(PINNED, found()), [])

    def test_the_dockerd_of_another_build_of_the_same_revision_is_the_pinned_engine_too(self):
        self.assertEqual(check.problems(PINNED, found(binary_sha256='e' * 64)), [])

    def test_a_version_or_a_revision_that_differs_is_a_problem_and_says_both_values(self):
        for name, other in (('version', '29.2.0'), ('package', 'docker.io 29.1.3-0ubuntu4.2')):
            with self.subTest(name=name):
                self.assertEqual(check.problems(PINNED, found(**{name: other})),
                                 [f'docker-engine {name} is {other}, the support matrix pins {PINNED[name]}'])

    def test_a_dockerd_of_no_pinned_build_is_a_problem_and_says_what_is_pinned(self):
        problems = check.problems(PINNED, found(binary_sha256='f' * 64))
        self.assertEqual(problems, [f'docker-engine binary_sha256 is {"f" * 64}, the support matrix pins '
                                    f'{"d" * 64} or {"e" * 64}'])

    def test_what_could_not_be_learned_is_not_a_match(self):
        for name in ('version', 'package', 'binary_sha256'):
            with self.subTest(name=name):
                problems = check.problems(PINNED, found(**{name: None}))
                self.assertEqual(len(problems), 1)
                self.assertIn(f'docker-engine {name} is not known', problems[0])

    def test_a_matrix_that_pins_nothing_or_less_is_a_problem(self):
        self.assertEqual(check.problems(None, found()), ['the support matrix has no tools.docker-engine'])
        for name in check.PINNED_FIELDS:
            for value in (None, '', 7):
                with self.subTest(name=name, value=value):
                    pinned = {**PINNED, name: value}
                    self.assertEqual(check.problems(pinned, found()), [f'the support matrix pins no {name} of docker-engine'])

    def test_other_builds_that_are_not_digests_by_name_add_nothing(self):
        for others in (None, [], 'e' * 64, {'amd64': None}, {'amd64': ''}):
            with self.subTest(others=others):
                pinned = {**PINNED, 'binary_sha256_other_builds': others}
                self.assertEqual(check.pinned_digests(pinned), ['d' * 64])
                self.assertTrue(check.problems(pinned, found(binary_sha256='e' * 64)))


class ReadingTheEngine(unittest.TestCase):
    def test_the_engine_is_read_from_the_daemon_the_package_and_the_dockerd_on_the_path(self):
        with tempfile.TemporaryDirectory() as d:
            dockerd = Path(d) / 'dockerd'
            dockerd.write_bytes(b'the daemon')
            asked = []

            def run(argv):
                asked.append(argv)
                return '29.1.3\n' if argv[0] == 'docker' else '29.1.3-0ubuntu4.1'
            got = check.found_engine(run=run, which=lambda name: str(dockerd) if name == 'dockerd' else None)
        self.assertEqual(asked, [['docker', 'version', '--format', '{{.Server.Version}}'],
                                 ['dpkg-query', '-W', '-f=${Version}', 'docker.io']])
        self.assertEqual(got, {'version': '29.1.3', 'package': 'docker.io 29.1.3-0ubuntu4.1', 'binary': str(dockerd),
                               'binary_sha256': hashlib.sha256(b'the daemon').hexdigest()})

    def test_what_cannot_be_read_is_none(self):
        got = check.found_engine(run=lambda argv: None, which=lambda name: None)
        self.assertEqual(got, {'version': None, 'package': None, 'binary': None, 'binary_sha256': None})
        got = check.found_engine(run=lambda argv: None, which=lambda name: '/nowhere/dockerd')
        self.assertEqual((got['binary'], got['binary_sha256']), ('/nowhere/dockerd', None))


class TheRepositoryAsItIs(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads((REPO / 'toolkit' / 'support-matrix.json').read_text(encoding='utf-8'))
        self.engine = self.matrix['tools']['docker-engine']

    def test_the_matrix_pins_a_version_a_source_a_revision_and_a_digest(self):
        self.assertRegex(self.engine['version'], r'^\d+\.\d+\.\d+$')
        self.assertTrue(self.engine['source'].strip())
        self.assertRegex(self.engine['package'], r'^docker\.io \S+$')
        self.assertIn(self.engine['version'], self.engine['package'])
        self.assertRegex(self.engine['binary_sha256'], r'^[0-9a-f]{64}$')
        for digest in check.pinned_digests(self.engine)[1:]:
            self.assertRegex(digest, r'^[0-9a-f]{64}$')
        self.assertEqual(len(set(check.pinned_digests(self.engine))), len(check.pinned_digests(self.engine)))

    def test_acceptance_lists_the_engine_with_nothing_missing(self):
        found_, _ = acceptance.repository_components()
        engine = next(c for c in found_ if c['component'] == 'docker-engine')
        self.assertEqual(engine['digest'], 'sha256:' + self.engine['binary_sha256'])
        self.assertTrue(engine['version'] and engine['source'])

    def test_ci_checks_the_engine_after_it_installs_it_and_before_the_tests_and_still_compares_the_version(self):
        workflow = (REPO / '.github' / 'workflows' / 'env-tests.yml').read_text(encoding='utf-8')
        install = workflow.index('apt-get install -y --no-install-recommends docker.io')
        checked = workflow.index('toolkit/tools/check_docker_engine.py')
        self.assertLess(install, checked)
        self.assertLess(checked, workflow.index('unittest discover'))
        self.assertIn('test "$got" = "$want"', workflow)

    def test_no_change_record_names_the_engine_with_a_run_from_before_its_digest_was_pinned(self):
        # The digest was pinned on 2026-12-06; a record dated before that tested an engine no digest was held for
        for change in self.matrix['changes']:
            if 'docker-engine' in change['components']:
                self.assertGreaterEqual(change['date'], '2026-12-06', change)


if __name__ == '__main__':
    unittest.main()
