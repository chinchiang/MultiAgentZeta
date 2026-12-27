"""Tests for the OpenAI Responses API adapter (OpenAIAdapter; TK-MOD-003, TK-MOD-004, TK-MOD-006, TK-MOD-008,
TK-MOD-011, TK-BUD-001)."""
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
from toolkit.tests.test_model_review_path import REQUIREMENTS, files, output, sample_inventory
from toolkit.tests.test_real_adapter import Replies
from toolkit.tests.test_scripted_run import passing_read

REQ = {'prompt': 'Review this.', 'requirements': ['S2-OWNER-ONLY@documents'], 'checklist': [], 'slice': {'task': 'x'},
       'output_format': model_review.OUTPUT_SCHEMA, 'max_output_tokens': 127}
USAGE = {'input_tokens': 11, 'input_tokens_details': {'cached_tokens': 2, 'cache_write_tokens': 0},
         'output_tokens': 7, 'output_tokens_details': {'reasoning_tokens': 3}, 'total_tokens': 18}


def body(text=None, *, status='completed', parts=None, usage=USAGE, **extra):
    """A Responses API body: a reasoning item, then a message with the given parts (one output_text by default)."""
    if parts is None:
        parts = [{'type': 'output_text', 'text': text, 'annotations': []}]
    return {'object': 'response', 'model': 'gpt-6.1-sol', 'status': status, 'service_tier': 'default', 'usage': usage,
            'output': [{'type': 'reasoning', 'summary': []},
                       {'type': 'message', 'role': 'assistant', 'status': status, 'content': parts}], **extra}


def reply(doc):
    return io.BytesIO(json.dumps(doc).encode('utf-8'))


def http_error(code, said=b''):
    return urllib.error.HTTPError('u', code, 'x', {}, io.BytesIO(said))


class TheRequest(unittest.TestCase):
    def test_a_review_is_a_bounded_unstored_structured_output_request_without_tools(self):
        adapter = adapters.OpenAIAdapter(api_key='fake-key')
        payload = json.loads(adapter.encode_request(REQ))
        self.assertEqual(payload['model'], 'gpt-6.1-sol')
        self.assertEqual(payload['max_output_tokens'], 127)
        self.assertIs(payload['store'], False)
        self.assertEqual(payload['service_tier'], 'default')
        fmt = payload['text']['format']
        self.assertEqual((fmt['type'], fmt['strict'], fmt['schema']),
                         ('json_schema', True, adapters.strict_schema(model_review.OUTPUT_SCHEMA)))  # #228
        self.assertIn('S2-OWNER-ONLY@documents', payload['input'][0]['content'][0]['text'])
        self.assertNotIn('tools', payload)
        self.assertNotIn('tool_choice', payload)

    def test_the_key_goes_in_the_authorization_header_to_the_registered_endpoint(self):
        opener = Replies(reply(body(json.dumps(output()))))
        adapters.OpenAIAdapter(api_key='fake-key', endpoint='https://example.test/v1/responses', opener=opener).review(REQ)
        sent = opener.sent[0]
        self.assertEqual(sent.full_url, 'https://example.test/v1/responses')
        self.assertEqual(sent.get_header('Authorization'), 'Bearer fake-key')

    def test_the_default_endpoint_is_https(self):
        self.assertTrue(adapters.OpenAIAdapter(api_key='k').endpoint.startswith('https://'))

    def test_the_cli_and_the_review_path_know_the_openai_provider(self):
        self.assertIs(adapters.PROVIDERS['openai'], adapters.OpenAIAdapter)
        entry = model_registry.find_model(model_registry.load_registry(), 'openai-sol')
        self.assertEqual(model_registry.entry_problems(entry), [])
        self.assertEqual(entry['adapter_version'], adapters.OpenAIAdapter.adapter_id)
        task = {'kind': 'entry', 'id': 'entry:x', 'unit': 'x'}
        bundle = model_review.bundle(adapters.OpenAIAdapter(api_key='k'))
        request = model_review.request_for(task, {'digest': 'd'}, bundle, entry)
        self.assertEqual(request['max_output_tokens'], entry['max_output_tokens'])


class TheResponse(unittest.TestCase):
    def test_provider_response_scenarios(self):
        ok = json.dumps(output())
        cases = (
            (body(ok), 'answered'),
            (body(parts=[{'type': 'refusal', 'refusal': 'no'}]), 'refusal'),
            (body(ok, status='incomplete', incomplete_details={'reason': 'max_output_tokens'}), 'truncated'),
            (body(ok, status='incomplete', incomplete_details={'reason': 'content_filter'}), 'refusal'),
            # truncated only at the output limit (TK-MOD-006); another or no reason is no answer and no truncation
            (body(ok, status='incomplete', incomplete_details=None), 'unavailable'),
            (body(ok, status='incomplete', incomplete_details={'reason': 'some_new_reason'}), 'unavailable'),
            (body(ok, status='failed'), 'unavailable'),
            # a request that is not run in the background ends completed, incomplete or failed; any other status
            # (still queued or in progress, cancelled) is not the documented shape of its response (TK-MOD-006)
            (body(ok, status='in_progress'), 'format_error'),
            (body(ok, status='queued'), 'format_error'),
            (body(ok, status='cancelled'), 'format_error'),
            (body(ok, status=None), 'format_error'),
            (body(parts=[]), 'empty'),
            (body('   '), 'empty'),
            # a body of an unexpected shape is the provider's format error, not an exception that loses the report
            ([], 'format_error'),
            ({'status': 'completed', 'output': 'x'}, 'format_error'),
            ({'status': 'completed', 'output': [None]}, 'format_error'),
            (body(parts='x'), 'format_error'),
            (body(parts=[{'type': 'output_text', 'text': 1}]), 'format_error'),
        )
        for doc, expected in cases:
            with self.subTest(expected=expected, doc=doc):
                self.assertEqual(adapters.OpenAIAdapter.parse_provider_response(doc).outcome, expected)

    def test_reasoning_is_left_out_and_the_text_parts_are_the_answer(self):
        doc = body(parts=[{'type': 'output_text', 'text': '{"a":'}, {'type': 'output_text', 'text': ' 1}'}])
        doc['output'][0]['summary'] = [{'type': 'summary_text', 'text': 'thinking'}]
        answer = adapters.OpenAIAdapter.parse_provider_response(doc)
        self.assertEqual((answer.outcome, answer.content), ('answered', '{"a": 1}'))

    def test_only_complete_consistent_default_tier_usage_is_accounted(self):
        usage = adapters.OpenAIAdapter._usage
        self.assertEqual(usage(body('x')), (11, 2, 7))
        details = USAGE['input_tokens_details']
        for name, doc in (
                ('no usage', body('x', usage=None)),
                ('other tier', dict(body('x'), service_tier='flex')),
                ('inconsistent total', body('x', usage=dict(USAGE, total_tokens=19))),
                ('cached above input', body('x', usage=dict(USAGE, input_tokens_details=dict(details, cached_tokens=12)))),
                ('cache write', body('x', usage=dict(USAGE, input_tokens_details=dict(details, cache_write_tokens=1)))),
                ('not a count', body('x', usage=dict(USAGE, output_tokens=True))),
                ('details not an object', body('x', usage=dict(USAGE, input_tokens_details=[])))):
            with self.subTest(name=name):
                self.assertIsNone(usage(doc))

    def test_http_errors_and_timeouts_map_to_failures(self):
        for error, outcome in ((http_error(429), 'rate_limited'), (http_error(400, b'{"error":{"message":"bad"}}'), 'format_error'),
                               (http_error(500), 'unavailable'), (TimeoutError, 'timeout')):
            with self.subTest(outcome=outcome):
                answer = adapters.OpenAIAdapter(api_key='k', opener=Replies(error)).review(REQ)
                self.assertEqual(answer.outcome, outcome)
                if outcome == 'format_error':
                    self.assertIn('bad', answer.detail)

    def test_without_a_key_nothing_is_sent(self):
        opener = Replies(reply(body('x')))
        with mock.patch.dict(os.environ, {'OPENAI_API_KEY': ''}):
            answer = adapters.OpenAIAdapter(opener=opener).review(REQ)
        self.assertEqual((answer.outcome, answer.dispatched, opener.sent), ('unavailable', False, []))
        self.assertIn('OPENAI_API_KEY', answer.detail)


class TheCapabilityProbe(unittest.TestCase):
    def probe(self, *replies):
        opener = Replies(*replies)
        return adapters.OpenAIAdapter(api_key='k', opener=opener).probe(), opener

    def test_the_probe_is_a_fixed_request_with_nothing_of_the_project_and_no_tool(self):
        _, opener = self.probe(reply(body('{"ok": true}')))
        payload = json.loads(opener.sent[0].data)
        self.assertEqual(payload, adapters.OpenAIAdapter(api_key='k').probe_payload())
        self.assertNotIn('tools', payload)
        self.assertIs(payload['store'], False)
        self.assertEqual(len(opener.sent[0].data), adapters.OpenAIAdapter(api_key='k').probe_bounds()[0])

    def test_an_answer_in_the_asked_format_says_yes_to_all_three_and_reports_its_usage(self):
        result, _ = self.probe(reply(body('{"ok": true}')))
        self.assertEqual(result, {'account_available': True, 'model_exists': True, 'structured_output': True,
                                  'usage': (11, 2, 7)})

    def test_an_answer_not_in_the_asked_format_says_no_to_structured_output_only(self):
        result, _ = self.probe(reply(body('{"ok": "yes"}')))
        self.assertEqual((result['account_available'], result['model_exists'], result['structured_output']),
                         (True, True, False))

    def test_how_a_refusal_of_the_provider_is_read(self):
        for error, check in ((http_error(401), 'account_available'), (http_error(403), 'account_available'),
                             (http_error(404, b'{"error":{"code":"model_not_found"}}'), 'model_exists'),
                             (http_error(400, b'{"error":{"code":"model_not_found"}}'), 'model_exists'),
                             (http_error(400, b'{"error":{"param":"text.format"}}'), 'structured_output')):
            with self.subTest(code=error.code, check=check):
                result, _ = self.probe(error)
                self.assertIs(result[check], False)
                self.assertEqual([k for k in ('account_available', 'model_exists', 'structured_output')
                                  if result[k] is not None], [check])

    def test_an_answer_that_settles_nothing_is_undetermined(self):
        for error in (http_error(429, b'{"error":{"code":"insufficient_quota"}}'), http_error(500), http_error(503),
                      TimeoutError, reply(body(parts=[])), reply({'status': 'completed', 'output': [None]})):
            with self.subTest(error=error):
                with self.assertRaises(adapters.ProbeUndetermined):
                    self.probe(error)

    def test_without_a_key_nothing_is_sent_and_the_account_is_not_available(self):
        opener = Replies(reply(body('{"ok": true}')))
        result = adapters.OpenAIAdapter(api_key='', opener=opener).probe()
        self.assertEqual((result['account_available'], result['usage'], opener.sent), (False, (0, 0, 0), []))


class TheCommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.work = Path(self.dir.name)
        self.out = self.work / 'report'

    def manifest_file(self, manifest):
        path = self.work / 'manifest.json'
        path.write_text(json.dumps(manifest), encoding='utf-8')
        return path

    def test_model_openai_sol_probes_then_dispatches_through_the_openai_adapter(self):
        registry = model_registry.load_registry()
        m, world = passing_read()
        m['limits'].update(model_providers=['openai'], max_cost_usd=1,
                           network_allowlist=['127.0.0.1', 'api.openai.com'])
        prepare, _ = scripted.prepare_with(world)
        sent = []

        def exchange(req, timeout):
            payload = json.loads(req.data)
            sent.append(payload)
            if payload['text']['format']['name'] == 'probe':
                return reply(body('{"ok": true}'))
            return reply(body(parts=[{'type': 'refusal', 'refusal': 'no'}]))
        args = ['--model', 'openai-sol', '--manifest', str(self.manifest_file(m)), '--out', str(self.out)]
        with mock.patch.dict('os.environ', OPENAI_API_KEY='test-only'), \
                mock.patch.object(model_registry, 'load_registry', return_value=registry), \
                mock.patch('toolkit.transport.exchange', side_effect=exchange):
            self.assertEqual(scan_cli.main(args, io.StringIO(), io.StringIO(), prepare=prepare), 0)
        doc = json.loads((self.out / 'report.json').read_text())
        self.assertEqual(report.validate(doc), [])
        self.assertEqual(sent[0]['text']['format']['name'], 'probe')
        self.assertGreater(len(sent), 1)
        self.assertTrue(all(p['model'] == 'gpt-6.1-sol' and p['store'] is False for p in sent))
        tasks = doc['model_review']['tasks']
        self.assertTrue(tasks)
        self.assertTrue(all(t['adapter_id'] == 'openai-responses-v1' and t['outcome'] == 'refusal' for t in tasks))


# The responses of one live review of public.documents by openai-sol-6.2 (gpt-6.2-sol), strict: true (#228), kept by
# toolkit/tools/capture_live.py on 2026-12-27 (CODING_STANDARDS.md rule 22; the directory's README says what was
# removed): in both, the ids; in the review, its reasoning item's encrypted_content and the answer's text. The probe's answer {"ok":true}
# answers the fixed probe prompt and is kept as given, for probe() reads it. The rest, the usage included, is as
# given. Both were HTTP 200; the probe took 2.3 s, the review 12.7 s (exchanges.json).
OPENAI_FIXTURES = Path(__file__).with_name('fixtures') / 'openai'


class RealOpenAIOutput(unittest.TestCase):
    def raw(self, name):
        return (OPENAI_FIXTURES / name).read_bytes()

    def fixture(self, name):
        return json.loads(self.raw(name))

    def test_the_real_probe_says_yes_to_all_three_and_reports_its_usage(self):
        result = adapters.OpenAIAdapter('gpt-6.2-sol', api_key='k', opener=Replies(io.BytesIO(self.raw('probe-20261227.json')))).probe()
        # 47 input tokens, none cached, 12 of output (usage as given)
        self.assertEqual(result, {'account_available': True, 'model_exists': True, 'structured_output': True,
                                  'usage': (47, 0, 12)})

    def test_the_real_review_is_the_output_text_beside_its_reasoning_item(self):
        answer = adapters.OpenAIAdapter.parse_provider_response(self.fixture('review-20261227.json'))
        self.assertEqual((answer.outcome, answer.content), ('answered', '<removed: 4002 characters>'))

    def test_the_real_review_usage_is_accounted_with_its_cached_input(self):
        # 2074 input tokens, 2071 of them cached and none written to the cache, 1068 of output with 44 of reasoning
        self.assertEqual(adapters.OpenAIAdapter._usage(self.fixture('review-20261227.json')), (2074, 2071, 1068))

    def test_the_provider_took_the_format_strict(self):
        # the response repeats the request's text.format: the strict subset was taken, not refused (#228). It is the
        # format of 2026-12-27: a change to OUTPUT_SCHEMA fails this until the fixture is captured again
        fmt = self.fixture('review-20261227.json')['text']['format']
        self.assertIs(fmt['strict'], True)
        self.assertEqual(fmt['schema'], adapters.strict_schema(model_review.OUTPUT_SCHEMA))


class LiveProvider(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('MAZ_LIVE_MODEL_TESTS') == '1' and os.environ.get('OPENAI_API_KEY'),
                         'live provider integration tests require MAZ_LIVE_MODEL_TESTS=1 and OPENAI_API_KEY')
    def test_live_openai_review_smoke(self):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        rec = model_review.review(inv, files(), REQUIREMENTS, adapters.OpenAIAdapter(),
                                  scanner=secrets_scan.Scanner('live-test-salt-012345'),
                                  data_context='public_approved_sample', allowlist={'providers': ['openai']},
                                  ledger=budget.CostLedger(1))
        t = rec['tasks'][0]
        self.assertEqual(t['outcome'], 'answered', t['detail'])
        self.assertEqual(t['coverage'], 'full')
        self.assertTrue(t['item_states'])
