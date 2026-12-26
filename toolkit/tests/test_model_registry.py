"""Tests for model registry, pre-run capability checks, and all TK-MOD-009 adapter acceptance scenarios (#14)."""
import copy
import json
import unittest

from toolkit import adapters, budget, model_registry, model_review, secrets_scan
from toolkit.tests.test_model_review_path import CANDIDATE, DOCUMENTS, ITEMS, REQUIREMENTS, blocks, files, output, sample_inventory


class ModelRegistryTests(unittest.TestCase):
    """TK-MOD-001, TK-MOD-010: externalized registry; missing fields prevent dispatch."""

    # TK-MOD-001
    def test_default_registry_loads_and_validates(self):
        reg = model_registry.load_registry()
        self.assertTrue(reg['models'])
        for entry in reg['models']:
            with self.subTest(model=entry.get('id')):
                self.assertEqual(model_registry.entry_problems(entry), [])

    # TK-MOD-010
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


class AnEndpointTheOperatorGives(unittest.TestCase):
    """TK-MOD-001: an intranet endpoint is the operator's to give, not the public registry's: an entry names the
    environment variable that holds it (env:NAME), and the URL is read when the entry is used."""

    def test_an_env_endpoint_is_read_from_the_environment_when_the_entry_is_used(self):
        from unittest import mock
        entry = {'id': 'x', 'endpoint': 'env:MAZ_TEST_ENDPOINT'}
        with mock.patch.dict('os.environ', {'MAZ_TEST_ENDPOINT': 'https://llm.example.internal/v1/chat/completions'}):
            self.assertEqual(model_registry.with_endpoint(entry)['endpoint'],
                             'https://llm.example.internal/v1/chat/completions')
        self.assertEqual(entry['endpoint'], 'env:MAZ_TEST_ENDPOINT')  # the registry entry is left as it is

    def test_an_env_endpoint_whose_variable_is_unset_is_refused(self):
        from unittest import mock
        with mock.patch.dict('os.environ', {}, clear=True), self.assertRaisesRegex(ValueError, 'MAZ_TEST_ENDPOINT is not set'):
            model_registry.with_endpoint({'id': 'x', 'endpoint': 'env:MAZ_TEST_ENDPOINT'})

    def test_a_url_endpoint_is_used_as_it_is(self):
        entry = model_registry.find_model(model_registry.load_registry(), 'gemini-3.8-flash')
        self.assertEqual(model_registry.with_endpoint(entry), entry)

    def test_the_intranet_entries_name_their_endpoint_by_variable_and_their_adapter(self):
        for name, model_id in (('intranet-glm', 'glm'), ('intranet-qwen35', 'qwen35'),
                               ('intranet-deepseek', 'deepseek')):
            with self.subTest(name=name):
                entry = model_registry.find_model(model_registry.load_registry(), name)
                self.assertEqual(model_registry.entry_problems(entry), [])
                self.assertEqual(entry['model_id'], model_id)  # the name the service takes, not LiteLLM's openai/…
                self.assertTrue(entry['endpoint'].startswith('env:'))  # no intranet host in this public file
                self.assertIs(adapters.PROVIDERS[entry['provider']], adapters.OpenAICompatAdapter)
        self.assertEqual(model_registry.entry_problems(
            model_registry.find_model(model_registry.load_registry(), 'gemini-3.8-flash')), [])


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

    def test_an_entry_that_does_not_say_it_caps_per_call_is_not_probed_under_a_strict_cap(self):
        # TK-BUD-002: the review reads a missing supports_per_call_cap as no; a probe that read it as yes would be
        # paid for and then every task blocked
        for value in (None, 'true', 1, False):
            with self.subTest(supports_per_call_cap=value):
                entry = copy.deepcopy(model_registry.find_model(model_registry.load_registry(), 'gemini-flash'))
                entry['capability_verified_at'] = '2026-11-01T00:00:00Z'
                if value is None:
                    del entry['supports_per_call_cap']
                else:
                    entry['supports_per_call_cap'] = value
                probed = []
                ok, rec = model_registry.check_capabilities(
                    entry, now='2026-11-30T00:00:00Z', probe=lambda m: probed.append(m) or {},
                    ledger=budget.CostLedger(1.0, strict=True), probe_cost_usd=0.003)
                self.assertFalse(ok)
                self.assertEqual(probed, [])
                self.assertTrue(any('TK-BUD-002' in p for p in rec['problems']), rec['problems'])


class WhatACapabilityCheckAccepts(unittest.TestCase):
    """TK-MOD-011, 〈定義：模型審查的最小路徑〉 執行前能力檢查 (#129): a verification dated in the future is none; the
    three answers of a probe are separate; a probe whose cost is not known leaves its reservation uncertain."""
    NOW = '2026-11-30T00:00:00Z'
    YES = {'account_available': True, 'model_exists': True, 'structured_output': True, 'cost_usd': 0.0}

    def entry(self, verified_at):
        entry = copy.deepcopy(model_registry.find_model(model_registry.load_registry(), 'gemini-flash'))
        entry['capability_verified_at'] = verified_at
        return entry

    def test_how_the_cached_verification_stands(self):
        for verified_at, stands, ok in ((None, 'missing', False), ('2026-11-29T12:00:00Z', 'fresh', True),
                                        ('2026-11-28T23:59:59Z', 'expired', False), ('2026-11-30T00:00:01Z', 'in_future', False),
                                        ('2099-01-01T00:00:00Z', 'in_future', False), ('not a time', 'missing', False)):
            with self.subTest(verified_at=verified_at):
                got, rec = model_registry.check_capabilities(self.entry(verified_at), now=self.NOW)
                self.assertEqual((got, rec['verification']), (ok, stands))
                if not ok:
                    self.assertIn(stands.replace('_', ' '), rec['problems'][0])

    def test_the_time_of_the_check_is_one_moment_however_it_is_written(self):
        # #179: without a zone it is UTC, with one it is converted; each of these is 2026-11-30T00:00:00Z
        from datetime import datetime, timedelta, timezone
        taipei = timezone(timedelta(hours=8))
        for now in (self.NOW, '2026-11-30T08:00:00+08:00', '2026-11-29T19:00:00-05:00', '2026-11-30T00:00:00',
                    datetime(2026, 11, 30), datetime(2026, 11, 30, tzinfo=timezone.utc), datetime(2026, 11, 30, 8, tzinfo=taipei)):
            for verified_at, stands in (('2026-11-29T12:00:00Z', 'fresh'), ('2026-11-28T23:59:59Z', 'expired'),
                                        ('2026-11-30T00:00:01Z', 'in_future')):
                with self.subTest(now=now, verified_at=verified_at):
                    got, rec = model_registry.check_capabilities(self.entry(verified_at), now=now)
                    self.assertEqual((got, rec['verification']), (stands == 'fresh', stands))

    def test_a_time_of_the_check_that_is_no_time_is_a_problem_not_an_error(self):
        for now in ('yesterday', '', '2026-02-30T00:00:00Z', 7, ['2026-11-30T00:00:00Z']):
            with self.subTest(now=now):
                got, rec = model_registry.check_capabilities(self.entry('2026-11-29T12:00:00Z'), now=now)
                self.assertEqual((got, rec['verification'], rec['probed']), (False, None, False))
                self.assertIn('is not a time', rec['problems'][0])

    def test_a_verification_dated_in_the_future_is_probed_like_a_missing_one(self):
        asked = []
        ok, rec = model_registry.check_capabilities(self.entry('2099-01-01T00:00:00Z'), now=self.NOW,
                                                    probe=lambda e: asked.append(e['id']) or dict(self.YES))
        self.assertEqual((ok, rec['probed'], asked), (True, True, ['gemini-flash']))

    def test_a_fresh_verification_is_not_probed(self):
        ok, rec = model_registry.check_capabilities(self.entry('2026-11-29T12:00:00Z'), now=self.NOW,
                                                    probe=lambda e: self.fail('probed'))
        self.assertEqual((ok, rec['probed']), (True, False))

    def test_each_answer_of_the_probe_blocks_on_its_own_and_is_named(self):
        for name, said in (('account_available', 'the account cannot be used'), ('model_exists', 'the model does not exist'),
                           ('structured_output', 'structured output is not supported')):
            with self.subTest(name=name):
                ok, rec = model_registry.check_capabilities(self.entry(None), now=self.NOW,
                                                            probe=lambda e: {**self.YES, name: False})
                self.assertFalse(ok)
                self.assertEqual(rec['problems'], [f'capability probe: {said}'])

    def test_an_answer_the_probe_did_not_learn_is_not_a_yes(self):
        for missing in ({'account_available': None}, {'model_exists': None, 'structured_output': None}, {'model_exists': 'yes'}):
            with self.subTest(missing=missing):
                ok, rec = model_registry.check_capabilities(self.entry(None), now=self.NOW,
                                                            probe=lambda e: {**self.YES, **missing})
                self.assertFalse(ok)
                self.assertIn('not learned: ' + ', '.join(missing), rec['problems'][0])
        ok, rec = model_registry.check_capabilities(self.entry(None), now=self.NOW, probe=lambda e: None)
        self.assertFalse(ok)

    def test_the_most_a_probe_can_cost_is_reserved_before_it_and_what_it_cost_is_settled(self):
        seen = []
        ledger = budget.CostLedger(1.0)

        def probe(entry):
            seen.append(ledger.snapshot()['reserved_usd'])  # reserved while the probe is out
            return {**self.YES, 'cost_usd': 0.0004}
        ok, rec = model_registry.check_capabilities(self.entry(None), now=self.NOW, probe=probe, ledger=ledger,
                                                    probe_cost_usd=0.003)
        self.assertTrue(ok)
        self.assertEqual((seen, rec['probe_reserved_usd']), ([0.003], 0.003))
        after = ledger.snapshot()
        self.assertEqual((after['spent_usd'], after['reserved_usd'], after['uncertain_usd']), (0.0004, 0.0, 0.0))

    def test_a_probe_whose_cost_is_not_known_leaves_the_reservation_uncertain(self):
        for cost in (None, 'free', float('nan'), True):
            with self.subTest(cost=cost):
                ledger = budget.CostLedger(1.0)
                answer = {k: v for k, v in self.YES.items() if k != 'cost_usd'}
                if cost is not None:
                    answer['cost_usd'] = cost
                ok, _ = model_registry.check_capabilities(self.entry(None), now=self.NOW, probe=lambda e: answer,
                                                          ledger=ledger, probe_cost_usd=0.003)
                after = ledger.snapshot()
                self.assertEqual((ok, after['spent_usd'], after['uncertain_usd']), (True, 0.0, 0.003))

    def test_a_probe_that_cannot_be_paid_for_is_not_made(self):
        ok, rec = model_registry.check_capabilities(self.entry(None), now=self.NOW, probe=lambda e: self.fail('probed'),
                                                    ledger=budget.CostLedger(0.001), probe_cost_usd=0.003)
        self.assertEqual((ok, rec['probed']), (False, False))
        self.assertIn('cannot reserve probe budget', rec['problems'][0])

    def test_no_entry_of_the_registry_counts_on_a_future_verification(self):
        for entry in model_registry.load_registry()['models']:
            self.assertIsNone(entry['capability_verified_at'], entry['id'])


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
