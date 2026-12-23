"""What the CI workflows check and when (CODING_STANDARDS rule 19): read from the files themselves, since a run of
CI uses the configuration it is testing and cannot show that a check is still there."""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[2] / '.github' / 'workflows'


def concurrency(name):
    """The group and cancel-in-progress of a workflow's top-level concurrency, as written."""
    text = (WORKFLOWS / name).read_text(encoding='utf-8')
    block = re.search(r'^concurrency:\n((?:  .*\n)+)', text, re.M)
    fields = dict(re.findall(r'^  (group|cancel-in-progress): (.*)$', block[1], re.M)) if block else {}
    return fields.get('group'), fields.get('cancel-in-progress')


class TheVersionRuleSeesEveryPushToMain(unittest.TestCase):
    """docs-check checks the version rule commit by commit from github.event.before on a push. In a group shared by
    pushes, a newer push replaces the run still waiting, and the commits of that push were in no run's range."""

    def test_a_push_has_a_group_of_its_own_run_and_a_pull_request_shares_one(self):
        group, cancel = concurrency('docs-check.yml')
        self.assertEqual(group, '${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}')
        self.assertEqual(cancel, "${{ github.event_name == 'pull_request' }}")

    def test_the_range_of_a_push_starts_where_that_push_did(self):
        # what makes the group matter: a pull request is checked from its base, a push only from before it
        text = (WORKFLOWS / 'docs-check.yml').read_text(encoding='utf-8')
        self.assertIn('BASE: ${{ github.event.pull_request.base.sha || github.event.before }}', text)
        self.assertIn('build.py --check-commits "$BASE"', text)


class EnvTestsTriggerOnRustChanges(unittest.TestCase):
    """env-tests builds and runs maz-secrets; changes to rust/ or rust-toolchain.toml must trigger it."""

    def test_push_and_pull_request_paths_include_rust_and_toolchain(self):
        text = (WORKFLOWS / 'env-tests.yml').read_text(encoding='utf-8')
        path_lines = re.findall(r'^\s+paths:\s*(\[.*\])$', text, re.M)
        self.assertEqual(len(path_lines), 2)
        for line in path_lines:
            self.assertIn("'rust/**'", line)
            self.assertIn("'rust-toolchain.toml'", line)

    def test_docs_check_tests_all_locked_python_versions_has_timeout_and_tests_rust_release(self):
        text = (WORKFLOWS / 'docs-check.yml').read_text(encoding='utf-8')
        self.assertIn('timeout-minutes:', text)
        self.assertIn("'3.12'", text)
        self.assertIn("'3.13'", text)
        self.assertIn("'3.14'", text)
        self.assertIn('rtm.py --check', text)
        for workflow in ('docs-check.yml', 'env-tests.yml'):
            self.assertIn('bash toolkit/tools/install.sh', (WORKFLOWS / workflow).read_text())
        self.assertIn('cargo test --locked --release', text)

    def test_release_requires_the_full_mode_and_image_checks(self):
        env = (WORKFLOWS / 'env-tests.yml').read_text()
        self.assertIn('env_tests.py --ci 2>&1 | tee "$RUNNER_TEMP/env-tests.log"', env)
        self.assertIn('set -eo pipefail', env)
        self.assertIn('acceptance_set.py run --mode release --env-log "$RUNNER_TEMP/env-tests.log"', env)
        self.assertIn('uses: ./.github/workflows/supply-chain.yml', env)
        supply = (WORKFLOWS / 'supply-chain.yml').read_text()
        self.assertIn('workflow_call:', supply)
        self.assertIn('supply-chain.sh "$RUNNER_TEMP/evidence" --images', supply)
        for name in ('docs-check.yml', 'env-tests.yml', 'supply-chain.yml'):
            self.assertIn('persist-credentials: false', (WORKFLOWS / name).read_text())

    def test_rtm_tool_covers_all_v01_must_do_requirements(self):
        from toolkit.tools import rtm
        rows = rtm.collect()
        self.assertEqual(len(rows), 141)
        self.assertEqual(sum('v0.1a' in r['v01'] for r in rows), 81)
        self.assertEqual(sum('v0.1b' in r['v01'] for r in rows), 60)
        self.assertTrue(all(r['group'].startswith('AG-') for r in rows))
        self.assertTrue(all(r['status'] in rtm.STATUS_LABELS for r in rows))


if __name__ == '__main__':
    unittest.main()
