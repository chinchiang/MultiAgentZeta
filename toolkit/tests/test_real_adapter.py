"""Tests for the real provider adapter (GeminiAdapter, #22; TK-MOD-003, TK-MOD-008, TK-MOD-009)."""
import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from toolkit import adapters, model_review, secrets_scan
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, files, output, sample_inventory


class GeminiAdapterMappingTests(unittest.TestCase):
    def test_payload_uses_structured_output_without_forced_tool_calling(self):
        adapter = adapters.GeminiAdapter(api_key='fake-key')
        req = {
            'prompt': 'Review this.',
            'checklist': [],
            'slice': {'task': DOCUMENTS},
            'output_format': model_review.OUTPUT_SCHEMA,
        }
        payload = adapter._build_payload(req)
        self.assertEqual(payload['generationConfig']['responseMimeType'], 'application/json')
        self.assertIn('responseJsonSchema', payload['generationConfig'])
        self.assertNotIn('tools', payload)
        self.assertNotIn('toolConfig', payload)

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
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}}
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
        inv['items'] = [i for i in inv['items'] if i['ref'] == 'public.documents']
        adapter = adapters.GeminiAdapter()
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('live-test-salt-012345'))
        self.assertIn(rec['tasks'][0]['outcome'], ('answered', 'rate_limited', 'unavailable'))


if __name__ == '__main__':
    unittest.main()
