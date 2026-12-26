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
        self.assertIn('supply-chain.sh "$RUNNER_TEMP/evidence" --images', env)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.release", env)
        self.assertNotIn('id-token: write', env)
        supply = (WORKFLOWS / 'supply-chain.yml').read_text()
        self.assertNotIn('workflow_call:', supply)
        self.assertIn('supply-chain.sh "$RUNNER_TEMP/evidence" --images', supply)
        for name in ('docs-check.yml', 'env-tests.yml', 'supply-chain.yml'):
            self.assertIn('persist-credentials: false', (WORKFLOWS / name).read_text())
        self.assertIn('  audit:', supply)
        self.assertNotIn('continue-on-error:', supply)
        self.assertIn("github.repository == 'chinchiang/MultiAgentZeta' && github.ref_protected", supply)
        self.assertEqual(concurrency('supply-chain.yml'),
                         ('${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}',
                          "${{ github.event_name == 'pull_request' }}"))
        self.assertIn('env_tests.py --ci-groups', env)

    def test_rtm_check_fails_on_missing_or_stale_markdown(self):
        import io
        import tempfile
        from contextlib import redirect_stderr
        from unittest.mock import patch
        from toolkit.tools import rtm
        with tempfile.TemporaryDirectory() as d, patch.object(rtm, 'REPO', Path(d)), redirect_stderr(io.StringIO()):
            target = Path(d) / 'docs/toolkit/v0.1-rtm.md'
            target.parent.mkdir(parents=True)
            with patch.object(rtm, 'collect', return_value=[]):
                self.assertEqual(rtm.main(['--check']), 1)
                target.write_text('stale')
                self.assertEqual(rtm.main(['--check']), 1)
                self.assertEqual(target.read_text(), 'stale')
                self.assertEqual(rtm.main(['--out', str(target)]), 0)
                self.assertEqual(rtm.main(['--check']), 0)

    def test_rtm_tool_covers_all_v01_must_do_requirements(self):
        from toolkit.tools import rtm
        rows = rtm.collect()
        self.assertEqual(len(rows), 141)
        import json
        overrides = json.loads((rtm.REPO / 'docs/toolkit/tools/groups.json').read_text())['overrides']
        assigned = {r['id']: r['group'] for r in rows}
        for group, requirements in overrides.items():
            for req in assigned.keys() & set(requirements):
                self.assertEqual(assigned[req], group, req)
        implementations = {row['id']: row['impl'] for row in rows}
        self.assertIn('toolkit/tools/scan_secrets.py', implementations['TK-SEC-010'])
        self.assertIn('toolkit/tools/fetch-supabase-cli.sh', implementations['TK-SUP-002'])
        self.assertEqual(sum('v0.1a' in r['v01'] for r in rows), 81)
        self.assertEqual(sum('v0.1b' in r['v01'] for r in rows), 60)
        self.assertTrue(all(r['group'].startswith('AG-') for r in rows))
        self.assertTrue(all(r['status'] in rtm.STATUS_LABELS for r in rows))



def job(name, workflow='supply-chain.yml'):
    """The lines of one job of a workflow, from its `  name:` line to the next job; '' when it has none."""
    text = (WORKFLOWS / workflow).read_text(encoding='utf-8')
    found = re.search(rf'^  {re.escape(name)}:\n((?:(?:    .*)?\n)+)', text, re.M)
    return found[1] if found else ''


def run_lines(block):
    """The command lines of a job's `run:` steps, in the order they run, without comments or blank lines."""
    lines, inside = [], False
    for line in block.splitlines():
        if inside and (line.startswith('          ') or not line.strip()):
            command = line.strip()
            if command and not command.startswith('#'):
                lines.append(command)
            continue
        inside = False
        if line.strip().startswith('run: '):
            value = line.split('run: ', 1)[1].strip()
            if value == '|':
                inside = True
            else:
                lines.append(value)
    return lines

class TheSignedBinaryIsBuiltApart(unittest.TestCase):
    """TK-SUP-002 (#211): the maz-secrets the main push signs comes from a job that runs nothing but the checkout,
    the Rust toolchain check and cargo. The audit job runs upstream code (the service rebuild, scanners), which
    must not be able to touch the file that is signed; it receives a copy and checks its digest."""

    # Everything the build job may run, line for line: a prefix would let `mkdir x; ./other` through.
    ACTIONS = {'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
               'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'}
    COMMANDS = [
        'python3 -I toolkit/tools/check_rust_toolchain.py',
        'cargo build --locked --offline --release --manifest-path rust/Cargo.toml --target-dir "$RUNNER_TEMP/target"',
        'mkdir "$RUNNER_TEMP/out"',
        'install -m 755 "$RUNNER_TEMP/target/release/maz-secrets" "$RUNNER_TEMP/out/maz-secrets"',
        'echo "digest=sha256:$(sha256sum "$RUNNER_TEMP/out/maz-secrets" | cut -d\' \' -f1)" >> "$GITHUB_OUTPUT"',
    ]

    def test_the_build_job_runs_only_the_checkout_the_toolchain_check_and_cargo(self):
        build = job('build-maz-secrets')
        self.assertTrue(build, 'supply-chain.yml has no build-maz-secrets job')
        self.assertEqual(set(re.findall(r'uses: (\S+)', build)), self.ACTIONS)
        self.assertEqual(run_lines(build), self.COMMANDS)
        # the checkout takes this repository at the commit under test: its only setting keeps no credential
        checkout = re.search(r'- uses: actions/checkout@\S+.*\n((?:        .*\n)*)', build)[1]
        self.assertEqual([line.strip() for line in checkout.splitlines()], ['with:', 'persist-credentials: false'])
        self.assertNotIn('id-token', build)
        self.assertNotIn('permissions:', build)  # only the workflow's contents: read

    def test_the_audit_takes_the_built_file_by_its_digest_and_no_longer_uploads_one(self):
        audit = job('audit')
        self.assertIn('needs: build-maz-secrets', audit)
        self.assertIn('MAZ_PREBUILT_SHA256: ${{ needs.build-maz-secrets.outputs.digest }}', audit)
        self.assertNotIn('name: maz-secrets-linux-amd64-', audit)
        self.assertIn('name: maz-secrets-linux-amd64-${{ github.run_id }}-${{ github.run_attempt }}',
                      job('build-maz-secrets'))
        script = (WORKFLOWS.parents[1] / 'toolkit/tools/supply-chain.sh').read_text(encoding='utf-8')
        self.assertIn('--prebuilt "$MAZ_PREBUILT_MAZ_SECRETS" --prebuilt-sha256 "${MAZ_PREBUILT_SHA256:-}"', script)

    def test_the_provenance_signs_the_digest_of_the_build_job(self):
        provenance = job('provenance')
        self.assertIn('subject-digest: ${{ needs.build-maz-secrets.outputs.digest }}', provenance)
        self.assertIn('needs: [build-maz-secrets, audit]', provenance)
        verify = job('verify-attestation')
        self.assertIn('EXPECTED: ${{ needs.build-maz-secrets.outputs.digest }}', verify)


if __name__ == '__main__':
    unittest.main()
