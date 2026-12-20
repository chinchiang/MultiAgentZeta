"""Tests for the Claude Messages API adapter (ClaudeAdapter; #205; TK-MOD-003, TK-MOD-004, TK-MOD-006, TK-MOD-008,
TK-MOD-009, TK-MOD-011, TK-BUD-001)."""
import http.client
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from toolkit import adapters, budget, model_registry, model_review, report, scan_cli, secrets_scan
from toolkit.tests import scripted
from toolkit.tests.test_model_review_path import CANDIDATE, REQUIREMENTS, files, output, sample_inventory
from toolkit.tests.test_real_adapter import Replies
from toolkit.tests.test_scripted_run import passing_read

REQ = {'prompt': 'Review this.', 'requirements': ['S2-OWNER-ONLY@documents'], 'checklist': [], 'slice': {'task': 'x'},
       'output_format': model_review.OUTPUT_SCHEMA, 'max_output_tokens': 127}
USAGE = {'input_tokens': 9, 'cache_creation_input_tokens': 0, 'cache_read_input_tokens': 2, 'output_tokens': 7,
         'service_tier': 'standard'}


def body(text=None, *, stop_reason='end_turn', blocks=None, usage=USAGE, **extra):
    """A Messages API body: a thinking block with its text left out (the default display), then the given blocks
    (one text block by default)."""
    if blocks is None:
        blocks = [{'type': 'text', 'text': text}]
    return {'id': 'msg_x', 'type': 'message', 'role': 'assistant', 'model': 'claude-sonnet-5-5',
            'content': [{'type': 'thinking', 'thinking': '', 'signature': 's'}, *blocks],
            'stop_reason': stop_reason, 'stop_sequence': None, 'stop_details': None, 'usage': usage, **extra}


def reply(doc):
    return io.BytesIO(json.dumps(doc).encode('utf-8'))


def http_error(code, said=b''):
    return urllib.error.HTTPError('u', code, 'x', {}, io.BytesIO(said))


class TheRequest(unittest.TestCase):
    def test_a_review_is_a_bounded_structured_output_request_without_tools_or_sampling(self):
        payload = json.loads(adapters.ClaudeAdapter(api_key='fake-key').encode_request(REQ))
        self.assertEqual(payload['model'], 'claude-sonnet-5-5')
        self.assertEqual(payload['max_tokens'], 127)
        self.assertEqual(payload['output_config']['format']['type'], 'json_schema')
        self.assertEqual([m['role'] for m in payload['messages']], ['user'])
        self.assertIn('S2-OWNER-ONLY@documents', payload['messages'][0]['content'])
        for absent in ('tools', 'tool_choice', 'temperature', 'top_p', 'top_k', 'thinking', 'fallbacks', 'stream'):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, payload)

    def test_the_format_sent_leaves_out_the_constraints_the_provider_refuses_and_keeps_the_rest(self):
        """Structured outputs schema rules (2026-12-20): numerical, string and array constraints other than a
        minItems of 0 or 1 return a 400. The answer is checked against the whole internal format afterwards."""
        fmt = {'type': 'object', 'additionalProperties': False, 'required': ['minimum'],
               'properties': {
                   'minimum': {'type': 'string', 'minLength': 1, 'maxLength': 9, 'pattern': '^a$'},
                   'n': {'type': 'number', 'minimum': 0, 'maximum': 1, 'description': 'kept'},
                   'pair': {'type': 'array', 'minItems': 2, 'maxItems': 2, 'items': {'type': 'integer', 'minimum': 1}},
                   'some': {'type': 'array', 'minItems': 1, 'uniqueItems': True, 'items': {'enum': ['x', None]}}},
               'if': {'properties': {'n': {'const': 1}}}, 'then': {'required': ['n']}}
        payload = json.loads(adapters.ClaudeAdapter(api_key='k').encode_request(dict(REQ, output_format=fmt)))
        self.assertEqual(payload['output_config']['format']['schema'], {
            'type': 'object', 'additionalProperties': False, 'required': ['minimum'],
            'properties': {
                'minimum': {'type': 'string', 'pattern': '^a$'},
                'n': {'type': 'number', 'description': 'kept'},
                'pair': {'type': 'array', 'items': {'type': 'integer'}},
                'some': {'type': 'array', 'minItems': 1, 'items': {'enum': ['x', None]}}}})

    def test_the_key_and_the_api_version_go_in_the_headers_to_the_registered_endpoint(self):
        opener = Replies(reply(body(json.dumps(output()))))
        adapters.ClaudeAdapter(api_key='fake-key', endpoint='https://example.test/v1/messages', opener=opener).review(REQ)
        sent = opener.sent[0]
        self.assertEqual(sent.full_url, 'https://example.test/v1/messages')
        self.assertEqual(sent.get_header('X-api-key'), 'fake-key')
        self.assertEqual(sent.get_header('Anthropic-version'), '2026-10-21')
        self.assertIsNone(sent.get_header('Authorization'))

    def test_the_default_endpoint_is_https(self):
        self.assertEqual(adapters.ClaudeAdapter(api_key='k').endpoint, 'https://api.anthropic.com/v1/messages')

    def test_without_a_key_nothing_is_sent(self):
        opener = Replies(reply(body('x')))
        with mock.patch.dict(os.environ, {'ANTHROPIC_API_KEY': ''}):
            answer = adapters.ClaudeAdapter(opener=opener).review(REQ)
        self.assertEqual((answer.outcome, answer.dispatched, opener.sent), ('unavailable', False, []))
        self.assertIn('ANTHROPIC_API_KEY', answer.detail)

    def test_the_internal_format_sent_has_no_keyword_the_provider_refuses(self):
        refused = adapters.ClaudeAdapter._REFUSED_KEYWORDS
        found = []

        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == 'properties':
                        for prop in value.values():
                            walk(prop)
                        continue
                    if key in refused or (key == 'minItems' and value not in (0, 1)):
                        found.append(key)
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
        payload = json.loads(adapters.ClaudeAdapter(api_key='k').encode_request(REQ))
        walk(payload['output_config']['format']['schema'])
        self.assertEqual(found, [])


class TheResponse(unittest.TestCase):
    def test_provider_response_scenarios(self):
        ok = json.dumps(output())
        refused = {'type': 'refusal', 'category': 'cyber', 'explanation': 'declined'}
        cases = (
            (body(ok), 'answered'),
            (body(None, stop_reason='refusal', blocks=[], stop_details=refused), 'refusal'),
            # cut off at the output limit: whatever text there is, it is not the whole answer (TK-MOD-006)
            (body(ok[:20], stop_reason='max_tokens'), 'truncated'),
            (body(None, stop_reason='max_tokens', blocks=[]), 'truncated'),
            (body(None, blocks=[]), 'empty'),
            (body('   '), 'empty'),
            # a request without tools, server tools or stop sequences ends in end_turn, max_tokens or refusal; any
            # other stop reason is not the documented shape of its response
            (body(ok, stop_reason='pause_turn'), 'format_error'),
            (body(ok, stop_reason='tool_use'), 'format_error'),
            (body(ok, stop_reason='stop_sequence'), 'format_error'),
            (body(ok, stop_reason=None), 'format_error'),
            (body(ok, stop_reason='some_new_reason'), 'format_error'),
            # a body of an unexpected shape is the provider's format error, not an exception that loses the report
            ([], 'format_error'),
            (dict(body(ok), content='x'), 'format_error'),
            (dict(body(ok), content=[None]), 'format_error'),
            (body(blocks=[{'type': 'text', 'text': 1}]), 'format_error'),
            (body(blocks=[{'text': ok}]), 'format_error'),
        )
        for doc, expected in cases:
            with self.subTest(expected=expected, doc=doc):
                self.assertEqual(adapters.ClaudeAdapter.parse_provider_response(doc).outcome, expected)

    def test_a_refusal_says_its_category(self):
        doc = body(None, stop_reason='refusal', blocks=[],
                   stop_details={'type': 'refusal', 'category': 'cyber', 'explanation': 'declined'})
        self.assertIn('cyber', adapters.ClaudeAdapter.parse_provider_response(doc).detail)

    def test_http_errors_timeouts_and_a_cut_connection_map_to_failures(self):
        cut = http.client.IncompleteRead(b'{"content": [')
        for error, outcome in ((http_error(429, b'{"type":"error","error":{"type":"rate_limit_error"}}'), 'rate_limited'),
                               (http_error(400, b'{"type":"error","error":{"type":"invalid_request_error",'
                                                b'"message":"tool_choice not supported"}}'), 'format_error'),
                               (http_error(529, b'{"type":"error","error":{"type":"overloaded_error"}}'), 'unavailable'),
                               (http_error(500), 'unavailable'), (TimeoutError, 'timeout'), (cut, 'truncated')):
            with self.subTest(outcome=outcome, error=error):
                answer = adapters.ClaudeAdapter(api_key='k', opener=Replies(error)).review(REQ)
                self.assertEqual(answer.outcome, outcome)
                if outcome == 'format_error':
                    self.assertIn('tool_choice not supported', answer.detail)

    def test_only_complete_consistent_standard_tier_usage_without_cache_writes_is_accounted(self):
        usage = adapters.ClaudeAdapter._usage
        # input_tokens leaves out what was read from the cache: the total input is the sum
        self.assertEqual(usage(body('x')), (11, 2, 7))
        self.assertEqual(usage(body('x', usage={'input_tokens': 9, 'output_tokens': 7})), (9, 0, 7))
        for name, doc in (
                ('no usage', body('x', usage=None)),
                ('cache write', body('x', usage=dict(USAGE, cache_creation_input_tokens=1))),
                ('other tier', body('x', usage=dict(USAGE, service_tier='priority'))),
                ('not a count', body('x', usage=dict(USAGE, output_tokens=True))),
                ('negative', body('x', usage=dict(USAGE, input_tokens=-1))),
                ('no output count', body('x', usage={'input_tokens': 9})),
                ('usage not an object', body('x', usage=[])),
                ('body not an object', [])):
            with self.subTest(name=name):
                self.assertIsNone(usage(doc))

    def test_a_review_reports_its_usage(self):
        answer = adapters.ClaudeAdapter(api_key='k', opener=Replies(reply(body(json.dumps(output()))))).review(REQ)
        self.assertEqual((answer.outcome, answer.usage), ('answered', (11, 2, 7)))

    def test_thinking_is_left_out_and_the_text_blocks_are_the_answer(self):
        doc = body(blocks=[{'type': 'text', 'text': '{"a":'}, {'type': 'text', 'text': ' 1}'}])
        doc['content'][0]['thinking'] = 'a summary of the reasoning'
        answer = adapters.ClaudeAdapter.parse_provider_response(doc)
        self.assertEqual((answer.outcome, answer.content), ('answered', '{"a": 1}'))


class TheCapabilityProbe(unittest.TestCase):
    def probe(self, *replies):
        opener = Replies(*replies)
        return adapters.ClaudeAdapter(api_key='k', opener=opener).probe(), opener

    def test_the_probe_is_a_fixed_request_with_nothing_of_the_project_and_no_tool(self):
        _, opener = self.probe(reply(body('{"ok": true}')))
        payload = json.loads(opener.sent[0].data)
        self.assertEqual(payload, adapters.ClaudeAdapter(api_key='k').probe_payload())
        self.assertEqual(payload['messages'], [{'role': 'user', 'content': 'Reply with the JSON object {"ok": true}.'}])
        self.assertEqual(payload['max_tokens'], adapters.ClaudeAdapter.PROBE_MAX_OUTPUT)
        self.assertEqual(payload['output_config']['format']['type'], 'json_schema')
        self.assertNotIn('tools', payload)
        self.assertEqual(len(opener.sent[0].data), adapters.ClaudeAdapter(api_key='k').probe_bounds()[0])

    def test_an_answer_in_the_asked_format_says_yes_to_all_three_and_reports_its_usage(self):
        result, _ = self.probe(reply(body('{"ok": true}')))
        self.assertEqual(result, {'account_available': True, 'model_exists': True, 'structured_output': True,
                                  'usage': (11, 2, 7)})

    def test_an_answer_not_in_the_asked_format_says_no_to_structured_output_only(self):
        result, _ = self.probe(reply(body('{"ok": "yes"}')))
        self.assertEqual((result['account_available'], result['model_exists'], result['structured_output']),
                         (True, True, False))

    def test_how_a_refusal_of_the_provider_is_read(self):
        for error, check in (
                (http_error(401, b'{"type":"error","error":{"type":"authentication_error"}}'), 'account_available'),
                (http_error(403, b'{"type":"error","error":{"type":"permission_error"}}'), 'account_available'),
                (http_error(404, b'{"type":"error","error":{"type":"not_found_error","message":"model: x"}}'),
                 'model_exists'),
                (http_error(400, b'{"type":"error","error":{"type":"invalid_request_error",'
                                 b'"message":"output_config.format: schema not supported"}}'), 'structured_output')):
            with self.subTest(code=error.code, check=check):
                result, _ = self.probe(error)
                self.assertIs(result[check], False)
                self.assertEqual([k for k in ('account_available', 'model_exists', 'structured_output')
                                  if result[k] is not None], [check])

    def test_an_answer_that_settles_nothing_is_undetermined(self):
        # a 429 is also what a monthly spend limit gives: nothing is learned about the account from it
        for error in (http_error(429, b'{"type":"error","error":{"type":"rate_limit_error"}}'), http_error(500),
                      http_error(529, b'{"type":"error","error":{"type":"overloaded_error"}}'), TimeoutError,
                      reply(body(None, blocks=[])), reply(body('{"ok": true}', stop_reason='max_tokens')),
                      reply({'content': [None]})):
            with self.subTest(error=error):
                with self.assertRaises(adapters.ProbeUndetermined):
                    self.probe(error)

    def test_without_a_key_nothing_is_sent_and_the_account_is_not_available(self):
        opener = Replies(reply(body('{"ok": true}')))
        result = adapters.ClaudeAdapter(api_key='', opener=opener).probe()
        self.assertEqual((result['account_available'], result['usage'], opener.sent), (False, (0, 0, 0), []))


class TheRegistryAndTheCommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.out = self.work / 'report'

    def test_the_cli_and_the_review_path_know_the_anthropic_provider(self):
        self.assertIs(adapters.PROVIDERS['anthropic'], adapters.ClaudeAdapter)
        entry = model_registry.find_model(model_registry.load_registry(), 'anthropic-sonnet')
        self.assertEqual(model_registry.entry_problems(entry), [])
        self.assertEqual((entry['model_id'], entry['endpoint']),
                         ('claude-sonnet-5-5', 'https://api.anthropic.com/v1/messages'))
        self.assertEqual(entry['adapter_version'], adapters.ClaudeAdapter.adapter_id)
        task = {'kind': 'entry', 'id': 'entry:x', 'unit': 'x'}
        request = model_review.request_for(task, {'digest': 'd'}, model_review.bundle(adapters.ClaudeAdapter(api_key='k')),
                                           entry)
        self.assertEqual(request['max_output_tokens'], entry['max_output_tokens'])

    def test_a_provider_not_on_the_allowlist_gets_nothing(self):
        """TK-RTE-005, TK-MOD-009 禁止外送內容的路由阻擋."""
        opener = Replies(reply(body('{"ok": true}')))
        inv = sample_inventory()
        rec = model_review.review(inv, files(), REQUIREMENTS, adapters.ClaudeAdapter(api_key='k', opener=opener),
                                  scanner=secrets_scan.Scanner('test-salt-0123456789'),
                                  data_context='public_approved_sample', allowlist={'providers': ['openai']},
                                  ledger=budget.CostLedger(1))
        self.assertEqual(opener.sent, [])
        route = rec['governance']['route']
        self.assertEqual((route['allowed'], route['provider']), (False, 'anthropic'))
        self.assertTrue(rec['tasks'])
        self.assertTrue(all(t['coverage'] == 'blocked' and t['secrets']['sent'] is False for t in rec['tasks']))

    def test_an_answer_breaking_a_constraint_left_out_of_the_format_sent_is_a_format_error(self):
        """TK-MOD-003, TK-MOD-009 格式合法但內容錯誤: if/then is not sent, yet an undetermined item without a reason
        is still refused by the internal format."""
        broken = output()
        broken['items'][0] = {'item_id': broken['items'][0]['item_id'], 'state': 'undetermined'}
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        opener = Replies(reply(body('{"ok": true}')), *[reply(body(json.dumps(broken))) for _ in range(5)])
        rec = model_review.review(inv, files(), REQUIREMENTS, adapters.ClaudeAdapter(api_key='k', opener=opener),
                                  scanner=secrets_scan.Scanner('test-salt-0123456789'),
                                  data_context='public_approved_sample', allowlist={'providers': ['anthropic']},
                                  ledger=budget.CostLedger(1))
        self.assertGreater(len(opener.sent), 1)  # the probe goes first
        self.assertNotIn('then', json.loads(opener.sent[1].data)['output_config']['format']['schema']['properties']
                         ['items']['items'])
        self.assertTrue(rec['tasks'])
        self.assertTrue(all(t['outcome'] == 'format_error' for t in rec['tasks']), [t['outcome'] for t in rec['tasks']])

    def reviewed(self, answer):
        """The review of public.documents by a Claude adapter that is probed first, then gives this answer."""
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        opener = Replies(reply(body('{"ok": true}')), reply(body(json.dumps(answer))))
        return model_review.review(inv, files(), REQUIREMENTS, adapters.ClaudeAdapter(api_key='k', opener=opener),
                                   scanner=secrets_scan.Scanner('test-salt-0123456789'),
                                   data_context='public_approved_sample', allowlist={'providers': ['anthropic']},
                                   ledger=budget.CostLedger(1))

    def test_an_answer_without_the_optional_fields_is_an_answer(self):
        """TK-MOD-009 選填欄位: no reason for a checked item; no cwe_id, path, confidence or symbol in a candidate."""
        candidate = {**CANDIDATE, 'location': {k: v for k, v in CANDIDATE['location'].items() if k != 'symbol'}}
        self.assertFalse({'cwe_id', 'path', 'confidence'} & set(candidate))
        rec = self.reviewed(output([candidate]))
        task = rec['tasks'][0]
        self.assertEqual((task['outcome'], task['coverage']), ('answered', 'full'), task['detail'])
        self.assertEqual([(c['checklist_item'], c['decision']) for c in rec['candidates']],
                         [('CL-AUTHZ-OBJ-001', 'accepted')])

    def test_the_probe_is_reserved_for_before_it_is_sent(self):
        """TK-MOD-011, TK-BUD-001: the probe's cost is reserved like a review's."""
        check = self.reviewed(output())['governance']['registry_check']
        self.assertEqual((check['verification'], check['probed']), ('missing', True))
        self.assertGreater(check['probe_reserved_usd'], 0)

    def test_model_anthropic_sonnet_probes_then_dispatches_through_the_claude_adapter(self):
        registry = model_registry.load_registry()
        m, world = passing_read()
        m['limits'].update(model_providers=['anthropic'], max_cost_usd=1,
                           network_allowlist=['127.0.0.1', 'api.anthropic.com'])
        prepare, _ = scripted.prepare_with(world)
        sent = []

        def exchange(req, timeout):
            payload = json.loads(req.data)
            sent.append(payload)
            if payload['messages'][0]['content'] == 'Reply with the JSON object {"ok": true}.':
                return reply(body('{"ok": true}'))
            return reply(body(None, stop_reason='refusal', blocks=[]))
        manifest = self.work / 'manifest.json'
        manifest.write_text(json.dumps(m), encoding='utf-8')
        args = ['--model', 'anthropic-sonnet', '--manifest', str(manifest), '--out', str(self.out)]
        with mock.patch.dict('os.environ', ANTHROPIC_API_KEY='test-only'), \
                mock.patch.object(model_registry, 'load_registry', return_value=registry), \
                mock.patch('toolkit.transport.exchange', side_effect=exchange):
            self.assertEqual(scan_cli.main(args, io.StringIO(), io.StringIO(), prepare=prepare), 0)
        doc = json.loads((self.out / 'report.json').read_text())
        self.assertEqual(report.validate(doc), [])
        self.assertEqual(sent[0]['messages'][0]['content'], 'Reply with the JSON object {"ok": true}.')
        self.assertGreater(len(sent), 1)
        self.assertTrue(all(p['model'] == 'claude-sonnet-5-5' for p in sent))
        tasks = doc['model_review']['tasks']
        self.assertTrue(tasks)
        self.assertTrue(all(t['adapter_id'] == 'anthropic-messages-v1' and t['outcome'] == 'refusal' for t in tasks))


class LiveProvider(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('MAZ_LIVE_MODEL_TESTS') == '1' and os.environ.get('ANTHROPIC_API_KEY'),
                         'live provider integration tests require MAZ_LIVE_MODEL_TESTS=1 and ANTHROPIC_API_KEY (#205)')
    def test_live_claude_review_smoke(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        rec = model_review.review(inv, files(), REQUIREMENTS, adapters.ClaudeAdapter(),
                                  scanner=secrets_scan.Scanner('live-test-salt-012345'),
                                  data_context='public_approved_sample', allowlist={'providers': ['anthropic']},
                                  ledger=budget.CostLedger(1))
        t = rec['tasks'][0]
        self.assertEqual(t['outcome'], 'answered', t['detail'])
        self.assertEqual(t['coverage'], 'full')
        self.assertTrue(t['item_states'])


if __name__ == '__main__':
    unittest.main()
