"""The Rust toolchain pin (TK-SUP-002, TK-SCP-001, #139): rust-toolchain.toml, the support matrix and the check
CI runs before it builds the Rust components. No test here needs a Rust toolchain."""
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from toolkit import acceptance
from toolkit.tools import check_rust_toolchain as check

REPO = Path(__file__).resolve().parents[2]
PINNED = {'version': '1.93.1', 'commit': 'c' * 40, 'binary_sha256': 'd' * 64, 'source': 'somewhere'}
TOOLCHAIN = '[toolchain]\nchannel = "1.93.1"\n'
VERBOSE = ('rustc 1.93.1 (cccccccc 2026-02-11)\nbinary: rustc\ncommit-hash: ' + 'c' * 40
           + '\ncommit-date: 2026-02-11\nhost: x86_64-unknown-linux-gnu\nrelease: 1.93.1\nLLVM version: 21.1.8\n')


def found(**changes):
    return {'version': '1.93.1', 'commit': 'c' * 40, 'binary': '/x/rustc', 'binary_sha256': 'd' * 64, **changes}


class TheToolchainInUseIsThePinnedOne(unittest.TestCase):
    def test_a_toolchain_that_is_the_pinned_one_has_no_problem(self):
        self.assertEqual(check.problems(PINNED, found(), TOOLCHAIN), [])

    def test_each_thing_that_differs_is_a_problem_and_says_both_values(self):
        for name, other in (('version', '1.97.0'), ('commit', 'e' * 40), ('binary_sha256', 'f' * 64)):
            with self.subTest(name=name):
                problems = check.problems(PINNED, found(**{name: other}), TOOLCHAIN)
                self.assertEqual(problems, [f'rustc {name} is {other}, the support matrix pins {PINNED[name]}'])

    def test_what_could_not_be_learned_is_not_a_match(self):
        for name in ('version', 'commit', 'binary_sha256'):
            with self.subTest(name=name):
                problems = check.problems(PINNED, found(**{name: None}), TOOLCHAIN)
                self.assertEqual(problems, [f'rustc {name} is not known, the support matrix pins {PINNED[name]}'])

    def test_a_matrix_that_pins_nothing_or_less_is_a_problem(self):
        self.assertEqual(check.problems(None, found(), TOOLCHAIN), ['the support matrix has no tools.rustc'])
        for name in ('version', 'commit', 'binary_sha256'):
            with self.subTest(name=name):
                for value in (None, '', 5):
                    pinned = {**PINNED, name: value}
                    self.assertEqual(check.problems(pinned, found(), TOOLCHAIN), [f'the support matrix pins no {name} of rustc'])

    def test_the_toolchain_file_must_name_the_pinned_version(self):
        for text, named in (('[toolchain]\nchannel = "stable"\n', 'stable'), ('[toolchain]\n', 'no version'),
                            ('', 'no version'), ('not toml [', 'no version'), ('[toolchain]\nchannel = 1\n', 'no version')):
            with self.subTest(text=text):
                self.assertEqual(check.problems(PINNED, found(), text),
                                 [f'rust-toolchain.toml names {named}, the support matrix pins 1.93.1'])

    def test_the_toolchain_is_read_from_rustc_and_the_compiler_rustup_points_to(self):
        with tempfile.TemporaryDirectory() as d:
            compiler = Path(d) / 'rustc'
            compiler.write_bytes(b'the compiler')
            asked = []

            def run(argv):
                asked.append(argv)
                return VERBOSE if argv[0] == 'rustc' else str(compiler) + '\n'
            got = check.found_toolchain(run=run, which=lambda name: self.fail('rustup answered'))
        self.assertEqual(asked, [['rustc', '--version', '--verbose'], ['rustup', 'which', 'rustc']])
        self.assertEqual(got, {'version': '1.93.1', 'commit': 'c' * 40, 'binary': str(compiler),
                               'binary_sha256': hashlib.sha256(b'the compiler').hexdigest()})

    def test_without_rustup_the_rustc_on_the_path_is_the_compiler(self):
        with tempfile.TemporaryDirectory() as d:
            compiler = Path(d) / 'rustc'
            compiler.write_bytes(b'x')
            got = check.found_toolchain(run=lambda argv: VERBOSE if argv[0] == 'rustc' else None,
                                        which=lambda name: str(compiler))
        self.assertEqual(got['binary_sha256'], hashlib.sha256(b'x').hexdigest())

    def test_no_toolchain_at_all_is_nothing_learned(self):
        got = check.found_toolchain(run=lambda argv: None, which=lambda name: None)
        self.assertEqual(got, {'version': None, 'commit': None, 'binary': None, 'binary_sha256': None})
        self.assertEqual(len(check.problems(PINNED, got, TOOLCHAIN)), 3)


class WhatTheRepositoryPins(unittest.TestCase):
    """The files as they are in the repository agree with one another."""

    def setUp(self):
        self.matrix = json.loads((REPO / 'toolkit' / 'support-matrix.json').read_text(encoding='utf-8'))
        self.rustc = self.matrix['tools']['rustc']

    def test_the_matrix_pins_a_version_a_commit_a_source_and_a_digest(self):
        self.assertRegex(self.rustc['version'], r'^\d+\.\d+\.\d+$')
        self.assertRegex(self.rustc['commit'], r'^[0-9a-f]{40}$')
        self.assertRegex(self.rustc['binary_sha256'], r'^[0-9a-f]{64}$')
        self.assertTrue(self.rustc['source'].strip())

    def test_the_toolchain_file_names_the_version_the_matrix_pins(self):
        text = (REPO / 'rust-toolchain.toml').read_text(encoding='utf-8')
        self.assertEqual(check.channel(text), self.rustc['version'])

    def test_ci_checks_the_toolchain_before_it_builds_and_uses_the_lock_file_as_it_is(self):
        workflow = (REPO / '.github' / 'workflows' / 'docs-check.yml').read_text(encoding='utf-8')
        self.assertLess(workflow.index('check_rust_toolchain.py'), workflow.index('cargo test'))
        cargo = re.findall(r'^\s*(cargo (?:test|build)\b.*)$', workflow, re.M)
        self.assertEqual(len(cargo), 2)
        for command in cargo:
            self.assertIn('--locked', command)

    def test_no_change_record_names_rustc_with_a_run_from_before_there_was_rust(self):
        # The Rust workspace entered the repository on 2026-11-30; a record dated before that tested no Rust
        for change in self.matrix['changes']:
            if 'rustc' in change['components']:
                self.assertGreaterEqual(change['date'], '2026-11-30', change)

    def test_acceptance_counts_rustc_as_recorded_only_when_a_change_names_it(self):
        components = [acceptance._component('tool', 'rustc', self.rustc['version'], self.rustc['source'],
                                            'sha256:' + self.rustc['binary_sha256'])]
        gaps = acceptance._supply_chain(components, self.matrix['changes'])['gaps']
        named = any('rustc' in change['components'] for change in self.matrix['changes'])
        self.assertEqual([g['missing'] for g in gaps], [] if named else [['change_record']])


if __name__ == '__main__':
    unittest.main()
