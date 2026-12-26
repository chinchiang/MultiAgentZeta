"""Unit and optional live tests for OpenAICompatAdapter (openai-compat-v1; TK-MOD-003, TK-MOD-004, TK-MOD-006, TK-MOD-011)."""
import io
import json
import os
import unittest
import urllib.error

from toolkit import adapters, budget, model_registry, model_review, secrets_scan
from toolkit.tests.test_model_review_path import REQUIREMENTS, files, sample_inventory
from toolkit.tests.test_real_adapter import Replies, http_error


def chat_reply(content='{"ok": true}', *, finish='stop', reasoning=None, refusal=None, usage=None, model='glm'):
    msg = {'role': 'assistant', 'content': content}
    if reasoning is not None:
        msg['reasoning_content'] = reasoning
    if refusal is not None:
        msg['refusal'] = refusal
    body = {'model': model, 'choices': [{'index': 0, 'message': msg, 'finish_reason': finish}]}
    if usage is not None:
        body['usage'] = usage
    return io.BytesIO(json.dumps(body).encode('utf-8'))


class OpenAICompatAdapterTests(unittest.TestCase):
    def test_registry_entry_and_provider_registration(self):
        reg = model_registry.load_registry()
        entry = model_registry.find_model(reg, 'local-vllm')
        self.assertEqual(entry['adapter_version'], adapters.OpenAICompatAdapter.adapter_id)
        self.assertIs(adapters.PROVIDERS[entry['provider']], adapters.OpenAICompatAdapter)

    def test_a_long_refusal_is_handed_on_whole_to_be_masked_before_it_is_cut(self):
        """#214: model_review masks what a provider said, then cuts it (DETAIL_LIMIT); cut here first, a key across
        the cut would keep a part too short for any rule."""
        key = 'sk-' + 'proj-' + 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8'  # put together
        refusal = 'r' * 290 + ' ' + key + ' more'
        adapter = adapters.OpenAICompatAdapter('glm', api_key='k', endpoint='http://127.0.0.1:8000/v1/chat/completions',
                                               opener=Replies(chat_reply('', refusal=refusal)))
        answer = adapter.review({'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32})
        self.assertEqual((answer.outcome, answer.detail), ('refusal', refusal))

    def test_payload_uses_chat_completions_json_schema(self):
        replies = Replies(chat_reply('{"ok": true}', usage={'prompt_tokens': 20, 'completion_tokens': 5}))
        adapter = adapters.OpenAICompatAdapter('glm', api_key='test-key',
                                               endpoint='http://127.0.0.1:8000/v1/chat/completions', opener=replies)
        probed = adapter.probe()
        self.assertEqual(probed, {'account_available': True, 'model_exists': True,
                                  'structured_output': True, 'usage': (20, 0, 5)})
        sent = json.loads(replies.sent[0].data.decode('utf-8'))
        self.assertEqual(sent['model'], 'glm')
        self.assertEqual(sent['response_format']['type'], 'json_schema')
        self.assertEqual(sent['response_format']['json_schema']['name'], 'probe')
        self.assertNotIn('reasoning_effort', sent)
        self.assertEqual(replies.sent[0].get_header('Authorization'), 'Bearer test-key')
        with_effort = adapters.OpenAICompatAdapter('glm', api_key='k', reasoning_effort='low',
                                                   endpoint='http://127.0.0.1:8000/v1/chat/completions')
        self.assertEqual(with_effort.probe_payload()['reasoning_effort'], 'low')

    def test_parse_provider_response_ignores_reasoning_and_maps_failures(self):
        parse = adapters.OpenAICompatAdapter.parse_provider_response
        ans = parse({'choices': [{'message': {'content': '{"ok": true}', 'reasoning_content': 'thinking...'},
                                  'finish_reason': 'stop'}]})
        self.assertEqual((ans.outcome, ans.content), ('answered', '{"ok": true}'))
        for name, body, expected in (
            ('length truncated', {'choices': [{'message': {'content': '{"ok":'}, 'finish_reason': 'length'}]}, 'truncated'),
            ('content filter', {'choices': [{'message': {'content': ''}, 'finish_reason': 'content_filter'}]}, 'refusal'),
            ('explicit refusal', {'choices': [{'message': {'content': '', 'refusal': 'policy'}, 'finish_reason': 'stop'}]}, 'refusal'),
            ('empty content', {'choices': [{'message': {'content': '   '}, 'finish_reason': 'stop'}]}, 'empty'),
            ('unknown finish', {'choices': [{'message': {'content': '{}'}, 'finish_reason': 'tool_calls'}]}, 'format_error'),
            ('non-dict body', [], 'format_error'),
            ('missing choices', {'choices': []}, 'format_error'),
        ):
            with self.subTest(name=name):
                self.assertEqual(parse(body).outcome, expected)

    def test_probe_refusals_classify_account_model_and_schema(self):
        for code, body, expected_key in (
            (401, b'unauthorized', 'account_available'),
            (403, b'forbidden', 'account_available'),
            (403, b'{"error":{"message":"model not available","type":"key_model_access_denied"}}', 'model_exists'),
            (404, b'not found', 'model_exists'),
            (400, b'{"error":{"code":"model_not_found"}}', 'model_exists'),
            (400, b'invalid response_format', 'structured_output'),
            (422, b'unsupported json_schema', 'structured_output'),
        ):
            with self.subTest(code=code, expected=expected_key):
                adapter = adapters.OpenAICompatAdapter('m', api_key='k',
                                                       endpoint='http://127.0.0.1:8000/v1/chat/completions',
                                                       opener=Replies(http_error(code, body)))
                res = adapter.probe()
                self.assertIs(res[expected_key], False)

    def test_usage_reads_prompt_cached_and_completion_tokens(self):
        usage = adapters.OpenAICompatAdapter._usage
        self.assertEqual(usage({'usage': {'prompt_tokens': 100, 'completion_tokens': 40,
                                          'prompt_tokens_details': {'cached_tokens': 25}}}), (100, 25, 40))
        self.assertEqual(usage({'usage': {'prompt_tokens': 100, 'completion_tokens': 40}}), (100, 0, 40))
        self.assertIsNone(usage({'usage': {'prompt_tokens': 10, 'completion_tokens': 5,
                                           'prompt_tokens_details': {'cached_tokens': 20}}}))
        self.assertIsNone(usage({}))

    def test_an_endpoint_the_operator_gives_is_the_one_the_capability_check_compares(self):
        # TK-MOD-011 with TK-MOD-001: intranet-glm names its URL by variable (env:OPENAI_COMPAT_BASE_URL); the check
        # compares the adapter with the entry as resolved, so the review reaches the endpoint the operator gave
        from unittest import mock
        url = 'https://llm.example.internal/v1/chat/completions'
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        for env, said in (({'OPENAI_COMPAT_BASE_URL': url}, None), ({}, 'OPENAI_COMPAT_BASE_URL is not set')):
            with self.subTest(env=env), mock.patch.dict('os.environ', env, clear=True):
                sent = []
                def opener(req, timeout):
                    sent.append(req.full_url)
                    return chat_reply('not json')
                adapter = adapters.OpenAICompatAdapter(model_id='glm', endpoint=url, api_key='k', opener=opener)
                rec = model_review.review(inv, files(), REQUIREMENTS, adapter,
                                          scanner=secrets_scan.Scanner('live-test-salt-012345'),
                                          data_context='public_approved_sample',
                                          allowlist={'providers': ['openai-compat']}, ledger=budget.CostLedger(1))
                detail = rec['tasks'][0]['detail']
                if said:
                    self.assertIn(said, detail)
                    self.assertEqual(sent, [])
                else:
                    self.assertNotIn('differs from registry', detail or '')
                    self.assertEqual(set(sent), {url})

    @unittest.skipUnless(os.environ.get('MAZ_LIVE_MODEL_TESTS') == '1'
                         and os.environ.get('OPENAI_COMPAT_API_KEY')
                         and os.environ.get('OPENAI_COMPAT_BASE_URL')
                         and os.environ.get('OPENAI_COMPAT_MODEL_ID'),
                         'live openai-compat test requires MAZ_LIVE_MODEL_TESTS=1 and OPENAI_COMPAT_* env vars')
    def test_live_openai_compat_review_smoke(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.OpenAICompatAdapter(timeout=180.0)
        entry = model_registry.find_model(model_registry.load_registry(), 'local-vllm')
        entry = {**entry, 'model_id': adapter.model_id, 'endpoint': adapter.endpoint}
        from urllib.parse import urlparse
        host = urlparse(adapter.endpoint).hostname
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter,
                                  registry_entry=entry,
                                  scanner=secrets_scan.Scanner('live-test-salt-012345'),
                                  data_context='restricted',
                                  allowlist={'providers': ['local-vllm'], 'hosts': [host]},
                                  ledger=budget.CostLedger(1))
        t = rec['tasks'][0]
        self.assertEqual(t['outcome'], 'answered', t['detail'])
        self.assertEqual(t['coverage'], 'full')
        self.assertTrue(t['item_states'])


if __name__ == '__main__':
    unittest.main()
