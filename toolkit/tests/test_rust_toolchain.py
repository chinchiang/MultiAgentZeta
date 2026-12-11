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
COMPONENTS_STD = 'rust-std'
PINNED = {'version': '1.93.1', 'commit': 'c' * 40, 'binary_sha256': 'd' * 64, 'toolchain_sha256': 'a' * 64,
          'source': 'somewhere'}
TOOLCHAIN = '[toolchain]\nchannel = "1.93.1"\n'
VERBOSE = ('rustc 1.93.1 (cccccccc 2026-02-11)\nbinary: rustc\ncommit-hash: ' + 'c' * 40
           + '\ncommit-date: 2026-02-11\nhost: x86_64-unknown-linux-gnu\nrelease: 1.93.1\nLLVM version: 21.1.8\n')


def found(**changes):
    return {'version': '1.93.1', 'commit': 'c' * 40, 'binary': '/x/rustc', 'binary_sha256': 'd' * 64,
            'toolchain_sha256': 'a' * 64, **changes}


class TheToolchainInUseIsThePinnedOne(unittest.TestCase):
    def test_a_toolchain_that_is_the_pinned_one_has_no_problem(self):
        self.assertEqual(check.problems(PINNED, found(), TOOLCHAIN), [])

    def test_each_thing_that_differs_is_a_problem_and_says_both_values(self):
        for name, other in (('version', '1.97.0'), ('commit', 'e' * 40), ('binary_sha256', 'f' * 64),
                            ('toolchain_sha256', 'b' * 64)):
            with self.subTest(name=name):
                problems = check.problems(PINNED, found(**{name: other}), TOOLCHAIN)
                self.assertEqual(problems, [f'rustc {name} is {other}, the support matrix pins {PINNED[name]}'])

    def test_what_could_not_be_learned_is_not_a_match(self):
        for name in ('version', 'commit', 'binary_sha256', 'toolchain_sha256'):
            with self.subTest(name=name):
                problems = check.problems(PINNED, found(**{name: None}), TOOLCHAIN)
                self.assertEqual(problems, [f'rustc {name} is not known, the support matrix pins {PINNED[name]}'])

    def test_a_matrix_that_pins_nothing_or_less_is_a_problem(self):
        self.assertEqual(check.problems(None, found(), TOOLCHAIN), ['the support matrix has no tools.rustc'])
        for name in ('version', 'commit', 'binary_sha256', 'toolchain_sha256'):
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
                               'binary_sha256': hashlib.sha256(b'the compiler').hexdigest(),
                               'toolchain_sha256': None})  # no component manifests next to it

    def test_without_rustup_the_rustc_on_the_path_is_the_compiler(self):
        with tempfile.TemporaryDirectory() as d:
            compiler = Path(d) / 'rustc'
            compiler.write_bytes(b'x')
            got = check.found_toolchain(run=lambda argv: VERBOSE if argv[0] == 'rustc' else None,
                                        which=lambda name: str(compiler))
        self.assertEqual(got['binary_sha256'], hashlib.sha256(b'x').hexdigest())

    def test_no_toolchain_at_all_is_nothing_learned(self):
        got = check.found_toolchain(run=lambda argv: None, which=lambda name: None)
        self.assertEqual(got, {'version': None, 'commit': None, 'binary': None, 'binary_sha256': None,
                               'toolchain_sha256': None})
        self.assertEqual(len(check.problems(PINNED, got, TOOLCHAIN)), 4)


def toolchain(root, files, extra=None):
    """A toolchain directory as rustup lays it out: files {path: bytes} of the components, each listed as a file
    in the manifest of the component it is given to (rustc unless extra names another), and its bookkeeping."""
    lists = {c: [] for c in check.COMPONENTS}
    for rel, data in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
        lists[(extra or {}).get(rel, 'rustc')].append(f'file:{rel}')
    for component, lines in lists.items():  # rustup names each manifest with its target
        (root / 'lib' / 'rustlib' / f'manifest-{component}-{check.TARGET}').write_text('\n'.join(lines) + '\n',
                                                                                      encoding='utf-8')
    (root / 'lib' / 'rustlib' / 'components').write_text('\n'.join(check.COMPONENTS) + '\n', encoding='utf-8')


class TheToolchainDigest(unittest.TestCase):
    """Every file the components installed, not the launcher bin/rustc alone: the compiler is the library it loads,
    and cargo and the standard library are files of their own."""
    FILES = {'bin/rustc': b'launcher', 'lib/librustc_driver-1.so': b'the compiler', 'bin/cargo': b'cargo',
             'lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-1.rlib': b'std'}
    OWNERS = {'bin/cargo': 'cargo', 'lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-1.rlib': COMPONENTS_STD}

    def digest(self, files=None, change=None):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            toolchain(root, files or self.FILES, self.OWNERS)
            if change:
                change(root)
            return check.toolchain_digest(root)

    def test_it_is_the_digest_of_the_sorted_lines_of_each_file_and_its_digest(self):
        lines = ''.join(f'{hashlib.sha256(data).hexdigest()}  {rel}\n' for rel, data in sorted(self.FILES.items()))
        self.assertEqual(self.digest(), hashlib.sha256(lines.encode()).hexdigest())

    def test_a_change_to_any_file_of_any_component_changes_it(self):
        before = self.digest()
        for rel in self.FILES:
            with self.subTest(rel=rel):
                self.assertNotEqual(self.digest({**self.FILES, rel: b'another'}), before)

    def test_what_rustup_writes_of_its_own_does_not_change_it(self):
        def bookkeeping(root):
            (root / 'lib' / 'rustlib' / 'multirust-channel-manifest.toml').write_text('x', encoding='utf-8')
            with open(root / 'lib' / 'rustlib' / f'manifest-rustc-{check.TARGET}', 'a', encoding='utf-8') as f:
                f.write('file:lib/rustlib/manifest-rustc\nfile:lib/rustlib/components\n')
        self.assertEqual(self.digest(change=bookkeeping), self.digest())

    def test_a_directory_in_a_manifest_stands_for_every_file_under_it(self):
        def as_directory(root):
            (root / 'lib' / 'rustlib' / f'manifest-{COMPONENTS_STD}-{check.TARGET}').write_text(
                'dir:lib/rustlib/x86_64-unknown-linux-gnu\n', encoding='utf-8')
        self.assertEqual(self.digest(change=as_directory), self.digest())

    def test_a_manifest_named_as_the_dist_archive_names_it_is_read_too_and_blank_lines_are_nothing(self):
        def as_in_the_archive(root):
            rustlib = root / 'lib' / 'rustlib'
            for component in ('rustc', 'cargo'):
                text = (rustlib / f'manifest-{component}-{check.TARGET}').read_text(encoding='utf-8')
                (rustlib / f'manifest-{component}-{check.TARGET}').unlink()
                (rustlib / f'manifest-{component}').write_text('\n' + text + '\n\n', encoding='utf-8')
        self.assertEqual(self.digest(change=as_in_the_archive), self.digest())

    def test_a_missing_manifest_or_file_or_an_unknown_line_is_nothing_learned_and_says_what(self):
        cargo = f'lib/rustlib/manifest-cargo-{check.TARGET}'
        for name, change, said in (('no manifest of cargo', lambda r: (r / cargo).unlink(), 'no manifest of cargo'),
                                   ('a file gone', lambda r: (r / 'bin/cargo').unlink(), 'bin/cargo, listed in'),
                                   ('an unknown line', lambda r: (r / cargo).write_text('link:x\n'), 'neither file: nor dir:')):
            with self.subTest(name):
                with tempfile.TemporaryDirectory() as d:
                    root = Path(d)
                    toolchain(root, self.FILES, self.OWNERS)
                    change(root)
                    self.assertIsNone(check.toolchain_digest(root))
                    self.assertIn(said, check.toolchain_problem(root))


    def test_a_file_or_a_link_that_no_component_installed_is_nothing_learned_and_is_named(self):
        # #175: such a file is in no manifest, so in no digest, and the compiler may still load it
        def a_file(root):
            (root / 'lib' / 'libextra.so').write_bytes(b'planted')

        def a_link(root):
            (root / 'lib' / 'librustc_driver-2.so').symlink_to('/nowhere')

        def many(root):
            for n in range(7):
                (root / 'share').mkdir(exist_ok=True)
                (root / 'share' / f'x{n}').write_bytes(b'')
        for name, change, said in (('a file', a_file, 'no component installed: lib/libextra.so'),
                                   ('a link', a_link, 'no component installed: lib/librustc_driver-2.so'),
                                   ('many', many, 'share/x4 and 2 more')):
            with self.subTest(name):
                with tempfile.TemporaryDirectory() as d:
                    root = Path(d)
                    toolchain(root, self.FILES, self.OWNERS)
                    self.assertIsNone(check.toolchain_problem(root))
                    change(root)
                    self.assertIsNone(check.toolchain_digest(root))
                    self.assertIn(said, check.toolchain_problem(root))


class WhatTheRepositoryPins(unittest.TestCase):
    """The files as they are in the repository agree with one another."""

    def setUp(self):
        self.matrix = json.loads((REPO / 'toolkit' / 'support-matrix.json').read_text(encoding='utf-8'))
        self.rustc = self.matrix['tools']['rustc']

    def test_the_matrix_pins_a_version_a_commit_a_source_and_a_digest(self):
        self.assertRegex(self.rustc['version'], r'^\d+\.\d+\.\d+$')
        self.assertRegex(self.rustc['commit'], r'^[0-9a-f]{40}$')
        self.assertRegex(self.rustc['binary_sha256'], r'^[0-9a-f]{64}$')
        self.assertRegex(self.rustc['toolchain_sha256'], r'^[0-9a-f]{64}$')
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

    def test_acceptance_pins_rustc_by_the_whole_toolchain_and_its_gaps_are_the_known_ones(self):
        from toolkit.tests.test_acceptance import KNOWN_GAPS
        found, changes, kinds = acceptance.repository_components()
        rustc = [c for c in found if c['component'] == 'rustc']
        self.assertEqual(rustc[0]['digest'], 'sha256:' + self.rustc['toolchain_sha256'])
        gaps = acceptance._supply_chain(rustc, changes, kinds)['gaps']
        self.assertEqual(gaps, [g for g in KNOWN_GAPS if g['component'] == 'rustc'])


if __name__ == '__main__':
    unittest.main()
