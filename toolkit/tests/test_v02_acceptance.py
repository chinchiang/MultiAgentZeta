"""v0.2 two-run acceptance for a model candidate not covered by ScanManifest (#197; TK-VAL-003, TK-VAL-004, TK-VAL-013).

Verifies:
- samples/object-authz/uncovered-candidate has a valid BuildRecipe and pinned source_digest.
- Run 1 (with replay adapter) executes only the declared test and proposes candidate declarations for the
  uncovered S2-OWNER-ONLY@documents delete policy flaw.
- After human confirmation via declaration_decisions, Run 2 executes the confirmed candidate declaration and
  detects the object-level authorization failure (matching samples/object-authz/ground-truth-v0.2.json).
- Reverse cases (unconfirmed, different commit, tampered declaration content) send zero HTTP requests for the
  candidate declaration.
- The v0.1 acceptance ground truth (samples/object-authz/ground-truth.json) remains valid and unchanged.
"""
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from toolkit import acceptance, adapters, control, declaration_decisions as decisions, declaration_map, e1, report, scan, scan_cli
from toolkit.tests import scripted, test_acceptance
from toolkit.tests.test_model_review_path import blocks
from toolkit.tests.test_scan import manifest

REPO = Path(__file__).resolve().parents[2]
PROJECT = REPO / 'samples' / 'object-authz' / 'uncovered-candidate'
GROUND_TRUTH_V02 = REPO / 'samples' / 'object-authz' / 'ground-truth-v0.2.json'
REPLAY_FIXTURE = REPO / 'toolkit' / 'tests' / 'fixtures' / 'uncovered-candidate-replay.json'
CAND_ACTOR = 'Bearer token-same_tenant_non_owner'
CAND_DELETE_ID = 'CAND-6c28122f0996-delete-same_tenant_non_owner'
NOW = '2026-12-14T12:00:00Z'


def _replay_adapter():
    base = json.loads(REPLAY_FIXTURE.read_text(encoding='utf-8'))
    return adapters.Replay({k: blocks(v) for k, v in base.items()})


def _recipe_map():
    recipe, blocked = e1.load_recipe(PROJECT)
    assert blocked is None, blocked
    return declaration_map.of(recipe)


class V02UncoveredCandidateAcceptance(unittest.TestCase):
    """#197: two-run end-to-end acceptance + reverse negative cases."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.work = Path(d.name)
        self.truth = json.loads(GROUND_TRUTH_V02.read_text(encoding='utf-8'))

    def run1(self):
        m1 = manifest('uncovered-candidate')
        m1['tests'] = [t for t in m1['tests'] if t['test_id'] == 'READ-other-tenant']
        m1_path = self.work / 'run1-manifest.json'
        m1_path.write_text(json.dumps(m1), encoding='utf-8')
        out_dir = self.work / 'run1'
        world = scripted.World(attempt=(403, []))
        prepare, _ = scripted.prepare_with(world, declaration_map=_recipe_map())
        err = io.StringIO()
        orig_run = scan.run
        adapter = _replay_adapter()
        with mock.patch.object(scan, 'run', lambda *a, **k: orig_run(*a, **{**k, 'model': adapter})):
            code = scan_cli.main(['--manifest', str(m1_path), '--out', str(out_dir)], io.StringIO(), err,
                                 prepare=prepare, clear=lambda project: 'absent')
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(scan_cli.seal_problems(out_dir), [])
        rep1 = json.loads((out_dir / scan_cli.REPORT_JSON).read_text(encoding='utf-8'))
        self.assertEqual(report.validate(rep1), [])
        proposals = out_dir / 'candidate-declarations.json'
        self.assertTrue(proposals.is_file())
        return rep1, proposals, world

    def confirm(self, proposals, action='accept', test_id=CAND_DELETE_ID):
        record_path = self.work / 'control' / 'declaration-decisions.json'
        out = io.StringIO()
        code = decisions.main(
            [action, '--proposals', str(proposals), '--record', str(record_path), '--project', str(PROJECT),
             '--manifest', str(self.work / 'run1-manifest.json'),
             '--confirmer', 'app-owner', '--reason', 'delete policy lacks owner_id check',
             '--declaration', test_id, '--new'],
            out, now=NOW)
        self.assertEqual(code, 0, out.getvalue())
        return record_path

    def run2_manifest(self, proposals, record_path=None, decl_override=None):
        doc = json.loads(proposals.read_text(encoding='utf-8'))
        group = doc['groups'][0]
        entry = next(e for e in group['declarations'] if e['declaration']['test_id'] == CAND_DELETE_ID)
        decl = {**copy.deepcopy(entry['declaration']), 'candidate_group': group['group_id']}
        if decl_override:
            decl.update(decl_override)
        m2 = manifest('uncovered-candidate')
        m2['tests'] = [t for t in m2['tests'] if t['test_id'] == 'READ-other-tenant'] + [decl]
        m2['candidate_declarations'] = {'path': str(proposals), 'digest': control.file_digest(proposals)}
        if record_path is not None:
            m2['declaration_decisions'] = {'path': str(record_path), 'digest': control.file_digest(record_path)}
        return m2

    def test_sample_recipe_and_v02_ground_truth_are_valid(self):
        recipe, blocked = e1.load_recipe(PROJECT)
        self.assertIsNone(blocked)
        self.assertEqual(recipe['sample'], 'object-authz/uncovered-candidate')
        self.assertEqual(recipe['source_build']['source_digest'], e1.source_digest(PROJECT))
        self.assertEqual(acceptance.ground_truth_problems(self.truth), [])
        self.assertEqual(self.truth['source']['model_outputs'], [])
        for run_entry in self.truth['runs']:
            self.assertEqual(run_entry['source_digest'], recipe['source_build']['source_digest'])

    @test_acceptance.every_pin_tested()  # v0.2's cases, not the supply chain (KNOWN_GAPS)
    def test_two_run_end_to_end_matches_v02_ground_truth(self):
        # Run 1: proposes candidate declarations, sends zero requests as same_tenant_non_owner
        rep1, proposals, world1 = self.run1()
        self.assertEqual([c for c in world1.http_calls if c[2].get('Authorization') == CAND_ACTOR], [])
        self.assertEqual(rep1['execution_records'][0]['result'], 'passed')

        # Human confirmation
        record_path = self.confirm(proposals)

        # Run 2: executes confirmed candidate delete declaration -> detects the delete flaw (GET refused, DELETE mutates)
        m2 = self.run2_manifest(proposals, record_path)
        world2 = scripted.World(attempt=(403, []), mutates=True)
        prepare2, _ = scripted.prepare_with(world2, declaration_map=_recipe_map())
        res2 = scan.run(m2, prepare=prepare2)
        self.assertEqual(report.validate(res2.report), [])

        by_id = {e['test_id']: e for e in res2.report['execution_records']}
        self.assertEqual(by_id['READ-other-tenant']['result'], 'passed')
        self.assertEqual(by_id[CAND_DELETE_ID]['result'], 'failed')
        self.assertTrue(any(f['status'] == 'confirmed' and 'CG-6c28122f0996' in (f.get('candidate_groups') or [])
                            for f in res2.report['findings']))

        # Evaluate both runs against samples/object-authz/ground-truth-v0.2.json
        found, changes, kinds = acceptance.repository_components()
        acc = acceptance.evaluate(
            self.truth,
            {'uncovered-candidate-run1': rep1, 'uncovered-candidate-run2': res2.report},
            found, changes, kinds=kinds,
        )
        groups = {g['group']: g for g in acc['groups']}
        self.assertEqual((groups['AG-01']['result'], groups['AG-01']['cases'], groups['AG-01']['met']), ('passed', 3, 3))
        self.assertEqual(acc['result'], 'passed')

    def test_reverse_cases_send_zero_requests_for_candidate(self):
        _, proposals, _ = self.run1()
        accepted = self.confirm(proposals, action='accept')

        # 1. Unconfirmed (rejected instead of accepted)
        rejected_path = self.work / 'control' / 'rejected-decisions.json'
        code = decisions.main(
            ['reject', '--proposals', str(proposals), '--record', str(rejected_path), '--project', str(PROJECT),
             '--manifest', str(self.work / 'run1-manifest.json'), '--confirmer', 'app-owner', '--reason', 'not approved', '--declaration', CAND_DELETE_ID, '--new'],
            io.StringIO(), now=NOW)
        self.assertEqual(code, 0)
        m_unconfirmed = self.run2_manifest(proposals, rejected_path)

        # 2. Different commit
        m_diff_commit = self.run2_manifest(proposals, accepted)
        m_diff_commit['commit'] = 'deadbeef00000000'

        # 3. Modified content after confirmation (tampered resource_ref)
        m_tampered = self.run2_manifest(proposals, accepted, decl_override={'resource_ref': 'MARK-TAMPERED'})

        for label, m_bad in (('unconfirmed', m_unconfirmed), ('different-commit', m_diff_commit), ('tampered', m_tampered)):
            with self.subTest(case=label):
                world = scripted.World(attempt=(200, []), mutates=True)
                prepare, _ = scripted.prepare_with(world, declaration_map=_recipe_map())
                res = scan.run(m_bad, prepare=prepare)
                self.assertEqual(report.validate(res.report), [])
                cand_calls = [c for c in world.http_calls if c[2].get('Authorization') == CAND_ACTOR]
                self.assertEqual(cand_calls, [], f'{label} must send zero requests for the candidate declaration')
                cand_rec = next(e for e in res.report['execution_records'] if e['test_id'] == CAND_DELETE_ID)
                self.assertEqual(cand_rec['result'], 'blocked')


if __name__ == '__main__':
    unittest.main()
