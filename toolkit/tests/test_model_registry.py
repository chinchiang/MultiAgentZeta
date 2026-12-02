"""Tests for model registry, pre-run capability checks, and all TK-MOD-009 adapter acceptance scenarios (#14)."""
import copy
import json
import unittest

from toolkit import adapters, budget, model_registry, model_review, secrets_scan
from toolkit.tests.test_model_review_path import CANDIDATE, DOCUMENTS, ITEMS, REQUIREMENTS, blocks, files, output, sample_inventory


class ModelRegistryTests(unittest.TestCase):
    """TK-MOD-001, TK-MOD-010: externalized registry; missing fields prevent dispatch."""

    def test_default_registry_loads_and_validates(self):
        reg = model_registry.load_registry()
        self.assertTrue(reg['models'])
        for entry in reg['models']:
            with self.subTest(model=entry.get('id')):
                self.assertEqual(model_registry.entry_problems(entry), [])

    def test_missing_any_required_field_blocks_dispatch(self):
        base = model_registry.find_model(model_registry.load_registry(), 'replay-v1')
        for field in model_registry.REQUIRED_FIELDS:
            with self.subTest(missing=field):
                bad = copy.deepcopy(base)
                del bad[field]
                self.assertTrue(model_registry.entry_problems(bad))
                ok, rec = model_registry.check_capabilities(bad, now='2026-11-30T00:00:00Z')
                self.assertFalse(ok)
                self.assertFalse(rec['checks']['registry_valid'])

    def test_retired_or_no_structured_output_model_is_refused(self):
        base = model_registry.find_model(model_registry.load_registry(), 'replay-v1')
        retired = {**copy.deepcopy(base), 'status': 'retired'}
        ok, _ = model_registry.check_capabilities(retired, now='2026-11-30T00:00:00Z')
        self.assertFalse(ok)

        no_struct = copy.deepcopy(base)
        no_struct['structured_output']['supported'] = False
        ok2, _ = model_registry.check_capabilities(no_struct, now='2026-11-30T00:00:00Z')
        self.assertFalse(ok2)


class CapabilityCheckTests(unittest.TestCase):
    """TK-MOD-011: expired verification triggers minimal non-sensitive probe with budget reservation."""

    def test_expired_capability_triggers_probe_and_reserves_budget(self):
        entry = copy.deepcopy(model_registry.find_model(model_registry.load_registry(), 'gemini-flash'))
        entry['capability_verified_at'] = '2026-11-01T00:00:00Z'
        ledger = budget.CostLedger(1.0)
        probed_with = []

        def probe(m):
            probed_with.append(m['model_id'])
            return {'account_available': True, 'model_exists': True, 'structured_output': True, 'cost_usd': 0.0005}

        ok, rec = model_registry.check_capabilities(entry, now='2026-11-30T00:00:00Z', probe=probe, ledger=ledger)
        self.assertTrue(ok)
        self.assertTrue(rec['probed'])
        self.assertEqual(probed_with, ['gemini-3-flash-preview'])
        self.assertAlmostEqual(ledger.snapshot()['spent_usd'], 0.0005)


class AdapterAcceptanceScenarios(unittest.TestCase):
    """TK-MOD-008, TK-MOD-009: all 9 required adapter acceptance scenarios on Replay."""

    def _run_one(self, response):
        inv = sample_inventory()
        # Keep only public.documents to test a single task cleanly
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.Replay({DOCUMENTS: response})
        return model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('test-salt-0123456789'), data_context='public_approved_sample')

    def test_normal_response_and_optional_fields(self):
        cand_min = copy.deepcopy(CANDIDATE)
        cand_full = {**copy.deepcopy(CANDIDATE), 'confidence': 0.9,
                     'path': [{'file': CANDIDATE['location']['file'], 'lines': [4, 6]}]}
        for c in (cand_min, cand_full):
            rec = self._run_one(blocks(output([c])))
            self.assertEqual(rec['tasks'][0]['coverage'], 'full')
            self.assertEqual(rec['candidates'][0]['decision'], 'accepted', rec['candidates'][0].get('reason'))

    def test_failure_scenarios_never_become_nothing_found(self):
        scenarios = {
            'refusal': ({'stop_reason': 'refusal', 'content': [{'type': 'text', 'text': 'no'}]}, 'refusal'),
            'truncated': (blocks('{"items": [', stop='max_tokens'), 'truncated'),
            'stream_interrupted': ({'error': 'stream_interrupted', 'detail': 'EOF'}, 'truncated'),
            'rate_limited': ({'error': 'rate_limited', 'detail': '429'}, 'rate_limited'),
            'unsupported_parameter': ({'error': 'unsupported_parameter', 'detail': 'tool_choice not supported'}, 'format_error'),
        }
        for name, (resp, expected_outcome) in scenarios.items():
            with self.subTest(scenario=name):
                rec = self._run_one(resp)
                t = rec['tasks'][0]
                self.assertEqual(t['outcome'], expected_outcome)
                self.assertEqual(t['coverage'], 'blocked')

    def test_valid_json_wrong_semantic_location_is_rejected(self):
        bad_loc = {**CANDIDATE, 'location': {'file': 'nonexistent.sql', 'lines': [1, 2]}}
        rec = self._run_one(blocks(output([bad_loc])))
        self.assertEqual(rec['candidates'][0]['decision'], 'rejected')
        self.assertEqual(rec['rejected_counts'], [{'family': 'replay', 'bundle_version': rec['bundle']['version'], 'rejected': 1}])

    def test_requests_never_require_forced_tool_choice(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.Replay({DOCUMENTS: blocks(output())})
        model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('test-salt-0123456789'), data_context='public_approved_sample')
        self.assertNotIn('tool_choice', adapter.requests[0])


if __name__ == '__main__':
    unittest.main()
