"""Tests for the real provider adapter (GeminiAdapter, #22; TK-MOD-003, TK-MOD-008, TK-MOD-009)."""
import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from toolkit import adapters, budget, model_review, secrets_scan
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, files, output, sample_inventory


class GeminiAdapterMappingTests(unittest.TestCase):
    def test_payload_uses_structured_output_without_forced_tool_calling(self):
        adapter = adapters.GeminiAdapter(api_key='fake-key')
        req = {
            'prompt': 'Review this.',
            'checklist': [],
            'slice': {'task': DOCUMENTS},
            'output_format': model_review.OUTPUT_SCHEMA, 'max_output_tokens': 127,
        }
        payload = adapter._build_payload(req)
        self.assertEqual(payload['generationConfig']['responseMimeType'], 'application/json')
        self.assertIn('responseJsonSchema', payload['generationConfig'])
        self.assertEqual(payload['generationConfig']['maxOutputTokens'], 127)
        self.assertNotIn('tools', payload)
        self.assertNotIn('toolConfig', payload)

    def test_unregistered_adapter_cannot_dispatch(self):
        from toolkit import model_registry
        adapter = adapters.Replay({})
        adapter.adapter_id = 'unregistered'
        for registry in (mock.DEFAULT, FileNotFoundError(), ValueError('invalid registry')):
            with self.subTest(registry=registry):
                with mock.patch.object(model_registry, 'load_registry', side_effect=[registry],
                                       return_value={'models': []}):
                    record = model_review.review(sample_inventory(), files(), REQUIREMENTS, adapter,
                                                 data_context='public_approved_sample')
                self.assertEqual(adapter.requests, [])
                self.assertTrue(record['tasks'])
                self.assertTrue(all(t['detail'].startswith('model capability check failed') for t in record['tasks']))

    def test_provider_response_scenarios(self):
        ok_json = json.dumps(output())
        cases = (
            ({'candidates': [{'content': {'parts': [{'thought': True, 'text': 'hmm'}, {'text': ok_json}]}, 'finishReason': 'STOP'}]}, 'answered'),
            ({'candidates': [{'finishReason': 'SAFETY'}]}, 'refusal'),
            ({'promptFeedback': {'blockReason': 'SAFETY'}}, 'refusal'),
            ({'candidates': [{'content': {'parts': [{'text': '{"items":'}]}, 'finishReason': 'MAX_TOKENS'}]}, 'truncated'),
            ({'candidates': [{'content': {'parts': []}, 'finishReason': 'STOP'}]}, 'empty'),
        )
        for body, expected in cases:
            with self.subTest(expected=expected):
                ans = adapters.GeminiAdapter.parse_provider_response(body)
                self.assertEqual(ans.outcome, expected)

    def test_http_errors_and_timeouts_map_to_failures(self):
        adapter = adapters.GeminiAdapter(api_key='fake-key')
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        with mock.patch('urllib.request.urlopen', side_effect=urllib.error.HTTPError('u', 429, 'rate', {}, io.BytesIO(b''))):
            self.assertEqual(adapter.review(req).outcome, 'rate_limited')
        with mock.patch('urllib.request.urlopen', side_effect=urllib.error.HTTPError('u', 400, 'bad', {}, io.BytesIO(b''))):
            self.assertEqual(adapter.review(req).outcome, 'format_error')
        with mock.patch('urllib.request.urlopen', side_effect=TimeoutError):
            self.assertEqual(adapter.review(req).outcome, 'timeout')

    @unittest.skipUnless(os.environ.get('MAZ_LIVE_MODEL_TESTS') == '1' and os.environ.get('GEMINI_API_KEY'),
                         'live provider integration tests require MAZ_LIVE_MODEL_TESTS=1 and GEMINI_API_KEY (#21)')
    def test_live_gemini_review_smoke(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.GeminiAdapter()
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter,
                                  scanner=secrets_scan.Scanner('live-test-salt-012345'),
                                  data_context='public_approved_sample', allowlist={'providers': ['google-gemini']},
                                  ledger=budget.CostLedger(1))
        t = rec['tasks'][0]
        self.assertEqual(t['outcome'], 'answered', t['detail'])
        self.assertEqual(t['coverage'], 'full')
        self.assertTrue(t['item_states'])


if __name__ == '__main__':
    unittest.main()
