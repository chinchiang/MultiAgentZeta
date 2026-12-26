"""Tests for the real provider adapter (GeminiAdapter, #22; TK-MOD-003, TK-MOD-008, TK-MOD-009)."""
import io
import json
import os
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from toolkit import adapters, budget, model_review, secrets_scan, transport
from toolkit.tests.test_model_review_path import DOCUMENTS, REQUIREMENTS, files, output, sample_inventory


class GeminiAdapterMappingTests(unittest.TestCase):
    def test_payload_uses_structured_output_without_forced_tool_calling(self):
        adapter = adapters.GeminiAdapter(api_key='fake-key')
        req = {
            'prompt': 'Review this.',
            'requirements': ['S2-OWNER-ONLY@documents'],
            'checklist': [],
            'slice': {'task': DOCUMENTS},
            'output_format': model_review.OUTPUT_SCHEMA, 'max_output_tokens': 127,
        }
        payload = adapter._build_payload(req)
        self.assertEqual(payload['generationConfig']['responseMimeType'], 'application/json')
        self.assertIn('responseJsonSchema', payload['generationConfig'])
        self.assertEqual(payload['generationConfig']['maxOutputTokens'], 127)
        self.assertIn('S2-OWNER-ONLY@documents', payload['contents'][0]['parts'][0]['text'])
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
            # a body of an unexpected shape is the provider's format error, not an exception that loses the report
            ({'candidates': [None]}, 'format_error'),
            ({'candidates': ['x']}, 'format_error'),
            ({'candidates': [{'content': 'x'}]}, 'format_error'),
            ({'candidates': [{'content': {'parts': {'text': ok_json}}}]}, 'format_error'),
            ({'candidates': [{'content': {'parts': [{'text': 1}]}}]}, 'format_error'),
            ({'candidates': [], 'promptFeedback': 'SAFETY'}, 'empty'),
        )
        for body, expected in cases:
            with self.subTest(expected=expected):
                ans = adapters.GeminiAdapter.parse_provider_response(body)
                self.assertEqual(ans.outcome, expected)

    def test_http_errors_and_timeouts_map_to_failures(self):
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        for reply, outcome in ((urllib.error.HTTPError('u', 429, 'rate', {}, io.BytesIO(b'')), 'rate_limited'),
                               (urllib.error.HTTPError('u', 400, 'bad', {}, io.BytesIO(b'')), 'format_error'),
                               (TimeoutError, 'timeout')):
            with self.subTest(outcome=outcome):
                adapter = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(reply))
                self.assertEqual(adapter.review(req).outcome, outcome)

    def test_http_400_preserves_provider_error_body_and_service_tier_is_case_insensitive(self):
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        err = urllib.error.HTTPError('u', 400, 'bad', {}, io.BytesIO(b'{"error":{"message":"bad schema field"}}'))
        ans = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(err)).review(req)
        self.assertEqual(ans.outcome, 'format_error')
        self.assertIn('bad schema field', ans.detail)
        for tier in ('standard', 'STANDARD', 'Standard'):
            usage = adapters.GeminiAdapter._usage({
                'usageMetadata': {'serviceTier': tier, 'promptTokenCount': 10, 'candidatesTokenCount': 5, 'totalTokenCount': 15}
            })
            self.assertEqual(usage, (10, 0, 5))
        self.assertIsNone(adapters.GeminiAdapter._usage({
            'usageMetadata': {'serviceTier': 'PRIORITY', 'promptTokenCount': 10, 'candidatesTokenCount': 5, 'totalTokenCount': 15}
        }))

    def test_a_connection_that_ends_mid_response_is_a_truncated_answer_not_an_exception(self):
        # TK-MOD-006 (#129): http.client.IncompleteRead is no OSError
        import http.client
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        response = mock.MagicMock()
        response.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b'{"cand')
        answer = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(response)).review(req)
        self.assertEqual((answer.outcome, answer.dispatched, answer.usage), ('truncated', True, None))
        for error in (http.client.RemoteDisconnected('closed'), http.client.BadStatusLine('x')):
            adapter = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(error))
            self.assertEqual(adapter.review(req).outcome, 'unavailable')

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


class Replies:
    """An opener for GeminiAdapter (opener=): each request gets the next reply, an exception is raised, anything
    else given back as the response; the requests are kept in `sent`."""

    def __init__(self, *replies):
        self.replies, self.sent = list(replies), []

    def __call__(self, request, timeout):
        self.sent.append(request)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, BaseException) or (isinstance(reply, type) and issubclass(reply, BaseException)):
            raise reply
        return reply


def provider_reply(text='{"ok": true}', usage=None, finish='STOP'):
    """A generateContent response body, as bytes behind a context manager, as an opener gives it."""
    body = {'candidates': [{'content': {'parts': [{'text': text}]}, 'finishReason': finish}], 'modelVersion': 'gemini-3-flash-preview',
            'usageMetadata': usage if usage is not None else {'promptTokenCount': 20, 'candidatesTokenCount': 5,
                                                              'totalTokenCount': 25}}
    return io.BytesIO(json.dumps(body).encode())


def http_error(code, body=b''):
    return urllib.error.HTTPError('u', code, 'x', {}, io.BytesIO(body))


class AnErrorBodyCutAtItsLimitKeepsNoPartOfASecret(unittest.TestCase):
    """#214 (TK-SEC-001): the error body is read up to 4096 bytes, before anything is masked. A key across that limit
    would keep a part too short for any rule; the last word, the one the limit may have cut, is left out."""
    REQ = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}

    def test_the_word_the_limit_cuts_is_left_out(self):
        key = 'sk-' + 'proj-' + 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8'  # put together: gitleaks reads this file
        body = ('e' * 4085 + ' ' + key + ' and the rest').encode()
        ans = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(http_error(400, body))).review(self.REQ)
        self.assertEqual(ans.outcome, 'format_error')
        self.assertNotIn('sk-', ans.detail)
        self.assertTrue(ans.detail.endswith('[cut]'), ans.detail[-40:])

    def test_a_body_within_the_limit_is_kept_whole(self):
        ans = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(http_error(400, b'bad schema field'))).review(self.REQ)
        self.assertEqual(ans.detail, 'HTTP 400: bad schema field')

    def test_a_body_of_one_word_over_the_limit_keeps_nothing_of_it(self):
        ans = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(http_error(400, b'x' * 5000))).review(self.REQ)
        self.assertEqual(ans.detail, 'HTTP 400: unsupported parameter or invalid request')


class AProviderThatTricklesIsCutOffAtTheTimeLimit(unittest.TestCase):
    """〈定義：執行限制的執行〉 時間: the adapter's time limit bounds the whole request, the probe and the review alike.
    A socket's timeout bounds each read only: a provider that sends a byte at a time, each within it, kept a
    request of 1 s going for 4.8 s, and its answer was taken."""

    def trickling(self):
        import socket
        import threading
        import time
        body = json.dumps({'candidates': [{'content': {'parts': [{'text': '{"ok": true}'}]}, 'finishReason': 'STOP'}]}).encode()
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(2)
        self.addCleanup(srv.close)

        def serve():
            for _ in range(2):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    conn.recv(65536)
                    try:
                        conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode())
                        for i in range(len(body)):
                            time.sleep(0.3)  # each byte within the read timeout of 1 s
                            conn.sendall(body[i:i + 1])
                    except OSError:
                        pass  # the adapter gave up on it
        threading.Thread(target=serve, daemon=True).start()
        patcher = mock.patch.dict('os.environ', {'no_proxy': '127.0.0.1', 'NO_PROXY': '127.0.0.1'})
        patcher.start()
        self.addCleanup(patcher.stop)
        return adapters.GeminiAdapter(api_key='fake-key', endpoint=f'http://127.0.0.1:{srv.getsockname()[1]}/v1', timeout=1)

    def test_a_review_and_a_probe_end_at_the_limit_and_are_not_answers(self):
        import time
        adapter = self.trickling()
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        began = time.monotonic()
        answer = adapter.review(req)
        self.assertEqual((answer.outcome, answer.detail), ('timeout', 'provider request timed out'))
        self.assertLess(time.monotonic() - began, 1.5)
        began = time.monotonic()
        with self.assertRaisesRegex(adapters.ProbeUndetermined, 'timed out'):
            adapter.probe()
        self.assertLess(time.monotonic() - began, 1.5)

    def test_the_adapter_opens_through_the_exchange_given_to_it(self):
        opener = Replies(provider_reply())
        adapter = adapters.GeminiAdapter(api_key='fake-key', timeout=7, opener=opener)
        adapter.review({'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32})
        self.assertEqual(len(opener.sent), 1)
        with mock.patch('toolkit.transport.exchange', return_value=provider_reply()) as exchange:
            adapters.GeminiAdapter(api_key='fake-key', timeout=7).probe()
        self.assertEqual(exchange.call_args[0][1], 7)  # without one, transport.exchange with the adapter's limit


class TheCapabilityProbe(unittest.TestCase):
    """TK-MOD-011, 〈定義：模型審查的最小路徑〉 執行前能力檢查 (#129): one minimal structured-output request that
    holds nothing of the project; account, model and structured output are answered apart."""

    def probe(self, reply, key='fake-key'):
        opener = Replies(reply)  # an exception is raised, else given back
        return adapters.GeminiAdapter(api_key=key, opener=opener).probe(), opener

    def test_the_probe_is_a_fixed_request_with_nothing_of_the_project_and_no_tool(self):
        got, sent = self.probe(provider_reply())
        request = sent.sent[-1]
        payload = json.loads(request.data)
        self.assertEqual(payload, adapters.GeminiAdapter(api_key='k').probe_payload())  # the same bytes whatever is under test
        self.assertEqual(set(payload), {'contents', 'generationConfig'})  # no tools, no tool config (TK-MOD-008)
        self.assertEqual(payload['generationConfig']['responseMimeType'], 'application/json')
        self.assertIn('responseJsonSchema', payload['generationConfig'])
        self.assertEqual(request.get_header('X-goog-api-key'), 'fake-key')
        self.assertNotIn('fake-key', request.full_url)

    def test_an_answer_in_the_asked_format_says_yes_to_all_three_and_reports_its_usage(self):
        got, _ = self.probe(provider_reply())
        self.assertEqual(got, {'account_available': True, 'model_exists': True, 'structured_output': True,
                               'usage': (20, 0, 5)})

    def test_an_answer_that_is_not_the_asked_format_says_no_to_structured_output_only(self):
        for text in ('ok', '[true]', '"ok"'):
            with self.subTest(text=text):
                got, _ = self.probe(provider_reply(text))
                self.assertEqual((got['account_available'], got['model_exists'], got['structured_output']), (True, True, False))

    def test_how_a_refusal_of_the_provider_is_read(self):
        for name, error, expect in (
                ('unauthorized', http_error(401), {'account_available': False}),
                ('forbidden', http_error(403), {'account_available': False}),
                ('key not valid', http_error(400, b'{"error": {"details": [{"reason": "API_KEY_INVALID"}]}}'),
                 {'account_available': False}),
                ('no such model', http_error(404), {'model_exists': False}),
                ('request refused', http_error(400, b'{"error": {"message": "Unknown name responseJsonSchema"}}'),
                 {'structured_output': False})):
            with self.subTest(name):
                got, _ = self.probe(error)
                unknown = {'account_available': None, 'model_exists': None, 'structured_output': None, 'usage': None}
                self.assertEqual(got, {**unknown, **expect})

    def test_an_answer_that_settles_nothing_is_undetermined(self):
        import http.client
        broken = mock.MagicMock()
        broken.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b'{')
        for name, reply in (('rate limited', http_error(429)), ('server error', http_error(500)), ('timeout', TimeoutError()),
                            ('no route', urllib.error.URLError('down')), ('cut off', broken),
                            ('not json', io.BytesIO(b'<html>')), ('no content', provider_reply('')),
                            ('stopped at the limit', provider_reply('{"ok"', finish='MAX_TOKENS')),
                            ('refused', provider_reply(finish='SAFETY'))):
            with self.subTest(name):
                with self.assertRaises(adapters.ProbeUndetermined):
                    self.probe(reply)

    def test_without_a_key_nothing_is_sent_and_the_account_is_not_available(self):
        got, sent = self.probe(None, key='')
        self.assertEqual((got['account_available'], got['usage'], len(sent.sent)), (False, (0, 0, 0), 0))

    def test_the_bounds_cover_the_probe_as_it_is_sent(self):
        adapter = adapters.GeminiAdapter(api_key='k')
        inputs, outputs = adapter.probe_bounds()
        self.assertEqual(inputs, len(json.dumps(adapter.probe_payload()).encode()))
        self.assertEqual(outputs, adapter.probe_payload()['generationConfig']['maxOutputTokens'])

    def test_recorded_responses_are_probed_without_a_request_or_a_cost(self):
        replay = adapters.Replay({})
        self.assertEqual(replay.probe(), {'account_available': True, 'model_exists': True, 'structured_output': True,
                                          'usage': (0, 0, 0)})
        self.assertEqual(replay.probe_bounds(), (0, 0))


class AReviewProbesBeforeItDispatches(unittest.TestCase):
    """#129: with no valid cached verification the review probes first; only three yeses let a task out."""

    def review(self, replies, **options):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        opener = Replies(*replies) if replies else Replies(AssertionError('nothing may be sent'))
        adapter = adapters.GeminiAdapter(api_key='fake-key', opener=opener)
        ledger = options.pop('ledger', budget.CostLedger(100))  # ledger=None: a run with no ledger at all
        options.setdefault('allowlist', {'providers': ['google-gemini']})
        options.setdefault('data_context', 'public_approved_sample')
        rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('salt-0123456789abcdef'),
                                  ledger=ledger, **options)
        return rec, [json.loads(r.data) for r in opener.sent], ledger

    def test_the_probe_goes_first_and_the_task_follows_it(self):
        answer = provider_reply(json.dumps(output()), usage={'promptTokenCount': 900, 'candidatesTokenCount': 50,
                                                              'totalTokenCount': 950})
        rec, sent, ledger = self.review([provider_reply(), answer])
        self.assertEqual(sent[0], adapters.GeminiAdapter(api_key='k').probe_payload())
        self.assertEqual(len(sent), 2)
        self.assertNotEqual(sent[1], adapters.GeminiAdapter(api_key='k').probe_payload())
        task = rec['tasks'][0]
        self.assertEqual((task['outcome'], task['coverage']), ('answered', 'full'), task['detail'])
        check = rec['governance']['registry_check']
        self.assertEqual((check['verification'], check['probed']), ('missing', True))
        self.assertGreater(check['probe_reserved_usd'], 0)
        after = ledger.snapshot()
        self.assertAlmostEqual(after['spent_usd'], (20 * 0.5 + 5 * 3 + 900 * 0.5 + 50 * 3) / 1_000_000)
        self.assertEqual((after['reserved_usd'], after['uncertain_usd']), (0.0, 0.0))

    def test_a_probe_that_says_no_or_settles_nothing_lets_no_task_out(self):
        for name, reply, said in (('account', http_error(403), 'the account cannot be used'),
                                  ('model', http_error(404), 'the model does not exist'),
                                  ('structured output', http_error(400), 'structured output is not supported'),
                                  ('rate limited', http_error(429), 'capability probe failed: ProbeUndetermined: HTTP 429')):
            with self.subTest(name):
                rec, sent, ledger = self.review([reply])
                self.assertEqual(sent, [adapters.GeminiAdapter(api_key='k').probe_payload()])  # the probe and nothing after it
                task = rec['tasks'][0]
                self.assertEqual((task['outcome'], task['coverage'], task['secrets']['sent']), ('unavailable', 'blocked', False))
                self.assertIn('model capability check failed', task['detail'])
                self.assertIn(said, task['detail'])
                self.assertGreater(ledger.snapshot()['uncertain_usd'], 0)  # what the refused probe cost is not known

    def test_no_probe_goes_to_a_provider_the_run_may_not_send_to_or_cannot_pay(self):
        for name, options, said in (('not on the allowlist', {'allowlist': {'providers': []}}, 'route blocked'),
                                    ('no allowlist', {'allowlist': None}, 'route blocked'),
                                    ('no budget for the probe', {'ledger': budget.CostLedger(0)}, 'cannot reserve probe budget'),
                                    # a paid model and no ledger to reserve its cost on: nothing is sent, the probe neither
                                    ('a paid model without a ledger', {'ledger': None},
                                     'cost budget blocked: no ledger for a paid model')):
            with self.subTest(name):
                rec, sent, _ = self.review([], **options)
                self.assertEqual(sent, [])
                self.assertIn(said, rec['tasks'][0]['detail'])
                self.assertFalse(rec['governance']['registry_check']['probed'])

    def test_an_entry_that_cannot_be_used_is_reported_before_a_route_that_does_not_allow_it(self):
        # 〈定義：模型審查的最小路徑〉 執行前能力檢查: step 1 (the registry entry) comes before step 2 (route, ledger)
        import copy
        from toolkit import model_registry
        base = model_registry.find_model(model_registry.load_registry(), 'gemini-flash')
        for name, change, said in (
                ('no structured output', lambda e: e['structured_output'].update(supported=False),
                 'model does not support structured output without forced tool calling (TK-MOD-008)'),
                ('retired', lambda e: e.update(status='retired'), "model status is 'retired', not active"),
                ('nothing wrong with it', lambda e: None, 'route blocked:')):
            with self.subTest(name):
                entry = copy.deepcopy(base)
                change(entry)
                rec, sent, _ = self.review([], registry_entry=entry, data_context='restricted')
                self.assertEqual(sent, [])  # neither a probe nor a task
                self.assertIn(said, rec['tasks'][0]['detail'])

    def test_a_response_cut_off_mid_stream_is_the_tasks_outcome_and_the_review_ends_with_a_record(self):
        import http.client
        broken = mock.MagicMock()
        broken.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b'{"candidates": [')
        rec, sent, ledger = self.review([provider_reply(), broken])
        task = rec['tasks'][0]
        self.assertEqual((task['outcome'], task['coverage'], task['secrets']['sent']), ('truncated', 'blocked', True))
        self.assertGreater(ledger.snapshot()['uncertain_usd'], 0)  # sent, and what it cost is not known


class TheRealOpenerOverHttps(unittest.TestCase):
    """#163: the adapter's default endpoint is https, and every test here handed it an opener of its own. Without
    one, a request must get as far as its connection and come back as an outcome, not as an exception."""

    def adapter(self):
        import socket
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        return adapters.GeminiAdapter(api_key='fake-key', timeout=5,
                                      endpoint=f'https://127.0.0.1:{port}/v1beta/models/m:generateContent')

    def test_the_default_endpoint_is_https(self):
        self.assertTrue(adapters.GeminiAdapter(api_key='fake-key').endpoint.startswith('https://'))

    def test_a_review_that_cannot_connect_is_an_unavailable_endpoint(self):
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        answer = self.adapter().review(req)
        self.assertEqual((answer.outcome, answer.detail), ('unavailable', 'provider error: URLError'))

    def test_a_probe_that_cannot_connect_learned_nothing(self):
        with self.assertRaisesRegex(adapters.ProbeUndetermined, 'provider error: URLError'):
            self.adapter().probe()


class ABodyNestedTooDeeplyToRead(unittest.TestCase):
    """TK-MOD-006 (#163): json.loads raises RecursionError, which is no ValueError, on a body nested deeply enough.
    It is an answer in no usable format, not the end of the run."""
    DEEP = b'[' * 200000

    def reply(self, body):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body
        return response

    def test_the_body_itself_is_deep_enough_to_raise(self):
        with self.assertRaises(RecursionError):  # on every stack: json.loads alone depends on it (Python 3.14)
            transport.loads_bounded(self.DEEP)

    def test_a_review_answers_it_as_a_format_error(self):
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        answer = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(self.reply(self.DEEP))).review(req)
        self.assertEqual((answer.outcome, answer.detail), ('format_error', 'provider body is nested too deeply to read'))

    def test_a_probe_learned_nothing_from_it(self):
        with self.assertRaisesRegex(adapters.ProbeUndetermined, 'RecursionError'):
            adapters.GeminiAdapter(api_key='fake-key', opener=Replies(self.reply(self.DEEP))).probe()

    def test_a_probe_whose_answer_text_is_that_deep_is_not_structured_output(self):
        body = json.dumps({'candidates': [{'content': {'parts': [{'text': self.DEEP.decode()}]}, 'finishReason': 'STOP'}]})
        found = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(self.reply(body.encode()))).probe()
        self.assertEqual((found['account_available'], found['model_exists'], found['structured_output']), (True, True, False))


class AnErrorBodyIsReadWithinTheLimit(unittest.TestCase):
    """#168: an error reply's body was read after the time limit was let go, so a provider that sent it slowly held
    a request of 1 s for as long as it liked. Through the real exchange, without an opener of the test's own."""

    def adapter(self, gap):
        import socket
        import threading
        import time
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(2)
        self.addCleanup(srv.close)

        def serve():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    # the whole request first: closing on part of it unread resets the connection, and the reply
                    # with it, which a loaded machine did once in the full suite
                    request = b''
                    while b'\r\n\r\n' not in request:
                        request += conn.recv(65536)
                    head, _, body = request.partition(b'\r\n\r\n')
                    length = int(next((line.split(b':', 1)[1] for line in head.split(b'\r\n')
                                       if line.lower().startswith(b'content-length:')), b'0'))
                    while len(body) < length:
                        body += conn.recv(65536)
                    conn.sendall(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
                    try:
                        for byte in b'{"error": {"message": "API_KEY_INVALID"}}':
                            time.sleep(gap)
                            conn.sendall(bytes([byte]))
                    except OSError:
                        pass
        threading.Thread(target=serve, daemon=True).start()
        return adapters.GeminiAdapter(api_key='fake-key', timeout=1,
                                      endpoint=f'http://127.0.0.1:{srv.getsockname()[1]}/v1beta/models/m:generateContent')

    def test_a_review_whose_error_body_trickles_is_a_timeout_at_the_limit(self):
        import time
        req = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
        began = time.monotonic()
        answer = self.adapter(gap=0.5).review(req)
        self.assertEqual(answer.outcome, 'timeout')
        self.assertLess(time.monotonic() - began, 1.5)

    def test_a_probe_whose_error_body_trickles_learned_nothing_and_ends_at_the_limit(self):
        import time
        began = time.monotonic()
        with self.assertRaisesRegex(adapters.ProbeUndetermined, 'timed out'):
            self.adapter(gap=0.5).probe()  # cut short, "API_KEY_INVALID" might never have been read
        self.assertLess(time.monotonic() - began, 1.5)

    def test_an_error_body_within_the_limit_still_says_what_was_wrong(self):
        # sent a byte at a time, well within the limit
        self.assertEqual(self.adapter(gap=0.01).probe(), {'account_available': False, 'model_exists': None,
                                                         'structured_output': None, 'usage': None})

    def test_probe_requires_ok_true_not_just_any_json_object(self):
        # P1-3: empty object or {"error": "..."} must not pass structured_output probe
        for text, expected in (('{"ok": true}', True), ('{}', False), ('{"ok": false}', False),
                               ('{"ok": "true"}', False), ('{"error": "bad"}', False)):
            with self.subTest(text=text):
                body = json.dumps({'candidates': [{'content': {'parts': [{'text': text}]}, 'finishReason': 'STOP'}]}).encode()
                resp = mock.MagicMock()
                resp.__enter__.return_value.read.return_value = body
                found = adapters.GeminiAdapter(api_key='fake-key', opener=Replies(resp)).probe()
                self.assertEqual(found['structured_output'], expected)


# Gemini's responses as the provider gave them, 2026-12-20 (gemini-3-flash-preview): the probe and one review of
# public.documents. The review's answer, each thoughtSignature and the responseId are replaced by markers; the
# probe's answer {"ok":true} answers the fixed probe prompt, holds nothing of the project and is kept as given, for
# probe() reads it. The rest, the usage included, is as given. Both were HTTP 200; the probe took 2.4 s, the review
# 28.4 s (the capture's printed output: the files hold the bodies only).
GEMINI_FIXTURES = Path(__file__).with_name('fixtures') / 'gemini'


class RealGeminiOutput(unittest.TestCase):
    def raw(self, name):
        return (GEMINI_FIXTURES / name).read_bytes()

    def fixture(self, name):
        return json.loads(self.raw(name))

    def test_the_real_probe_says_yes_to_all_three_and_its_usage_counts_the_thinking(self):
        opener = Replies(io.BytesIO(self.raw('probe-20261220.json')))
        result = adapters.GeminiAdapter(api_key='k', opener=opener).probe()
        # 11 prompt tokens, none cached, 5 of answer and 263 of thinking (usageMetadata as given)
        self.assertEqual(result, {'account_available': True, 'model_exists': True, 'structured_output': True,
                                  'usage': (11, 0, 268)})

    def test_the_real_review_is_the_text_part_beside_its_thought_signature(self):
        answer = adapters.GeminiAdapter.parse_provider_response(self.fixture('review-20261220.json'))
        self.assertEqual((answer.outcome, answer.content), ('answered', '<answer removed: 2893 characters>'))

    def test_the_real_review_usage_is_accounted_with_its_thinking(self):
        # 1362 prompt tokens, none cached, 817 of answer and 6347 of thinking: 7164 of the 8192 the registry allows
        self.assertEqual(adapters.GeminiAdapter._usage(self.fixture('review-20261220.json')), (1362, 0, 7164))


if __name__ == '__main__':
    unittest.main()
