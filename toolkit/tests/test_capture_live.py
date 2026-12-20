"""Tests for toolkit/tools/capture_live.py: one live review kept as raw responses and as fixtures."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from toolkit import adapters
from toolkit.tests.test_model_review_path import output
from toolkit.tools import capture_live

PROBE = {'candidates': [{'content': {'parts': [{'text': '{"ok":true}', 'thoughtSignature': 'c2lnbg=='}],
                                     'role': 'model'}, 'finishReason': 'STOP', 'index': 0}],
         'usageMetadata': {'promptTokenCount': 11, 'candidatesTokenCount': 5, 'totalTokenCount': 279,
                           'thoughtsTokenCount': 263, 'serviceTier': 'standard'},
         'modelVersion': 'gemini-3-flash-preview', 'responseId': 'resp-probe'}
ANSWER = json.dumps(output())
REVIEW = {'candidates': [{'content': {'parts': [{'text': ANSWER, 'thoughtSignature': 'c2lnbmF0dXJl'}],
                                      'role': 'model'}, 'finishReason': 'STOP', 'index': 0}],
          'usageMetadata': {'promptTokenCount': 1362, 'candidatesTokenCount': 817, 'totalTokenCount': 8526,
                            'thoughtsTokenCount': 6347, 'serviceTier': 'standard'},
          'modelVersion': 'gemini-3-flash-preview', 'responseId': 'resp-review'}


class Response(io.BytesIO):
    """A response of the provider: its body, and the status http.client gives."""
    def __init__(self, doc, status=200):
        super().__init__(json.dumps(doc).encode('utf-8'))
        self.status = status


class CaptureCase(unittest.TestCase):
    """Runs main() with the network replaced by self.exchange, in a temporary directory."""
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.fixtures = Path(self.dir.name) / 'fixtures'
        self.raw = Path(self.dir.name) / 'raw'
        self.sent = []

    def exchange(self, req, timeout):
        payload = json.loads(req.data)
        self.sent.append(payload)
        probe = payload == adapters.GeminiAdapter().probe_payload()
        return Response(PROBE if probe else REVIEW)

    def capture(self, *args, env=None):
        out, err = io.StringIO(), io.StringIO()
        argv = list(args) or ['gemini-flash', str(self.fixtures), str(self.raw), '--date', '20261220']
        with mock.patch.dict(os.environ, env if env is not None else {'GEMINI_API_KEY': 'test-only'}), \
                mock.patch('toolkit.transport.exchange', side_effect=self.exchange), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = capture_live.main(argv)
        return code, out.getvalue(), err.getvalue()

    def read(self, name):
        return json.loads((self.fixtures / name).read_text(encoding='utf-8'))


class Capture(CaptureCase):
    def test_the_review_fixture_has_no_answer_signature_or_id_and_keeps_the_rest(self):
        code, _, err = self.capture()
        self.assertEqual(code, 0, err)
        review = self.read('review-20261220.json')
        part = review['candidates'][0]['content']['parts'][0]
        self.assertEqual(part, {'text': f'<removed: {len(ANSWER)} characters>', 'thoughtSignature': '<removed: 12 characters>'})
        self.assertEqual(review['responseId'], '<removed: 11 characters>')
        self.assertEqual(review['usageMetadata'], REVIEW['usageMetadata'])
        self.assertEqual((review['modelVersion'], review['candidates'][0]['finishReason']), ('gemini-3-flash-preview', 'STOP'))

    def test_the_probe_fixture_keeps_its_answer_to_the_fixed_prompt(self):
        self.capture()
        part = self.read('probe-20261220.json')['candidates'][0]['content']['parts'][0]
        self.assertEqual(part, {'text': '{"ok":true}', 'thoughtSignature': '<removed: 8 characters>'})

    def test_each_exchange_is_listed_with_its_status_and_kept_as_given_beside_the_raw_responses(self):
        self.capture()
        listed = self.read('exchanges.json')
        self.assertEqual([(x['n'], x['kind'], x['status'], x['fixture']) for x in listed],
                         [(1, 'probe', 200, 'probe-20261220.json'), (2, 'review', 200, 'review-20261220.json')])
        self.assertTrue(all(isinstance(x['seconds'], float) and x['seconds'] >= 0 for x in listed))
        self.assertEqual(json.loads((self.raw / 'exchange-2-review.json').read_text()), REVIEW)
        self.assertEqual(json.loads((self.raw / 'exchange-1-probe.json').read_text()), PROBE)
        self.assertEqual(json.loads((self.raw / 'exchanges.json').read_text()), listed)

    def test_a_refused_probe_is_kept_with_its_status_and_nothing_follows_it(self):
        said = {'error': {'code': 429, 'message': 'Quota exceeded', 'status': 'RESOURCE_EXHAUSTED'}}

        def refused(req, timeout):
            self.sent.append(json.loads(req.data))
            raise urllib.error.HTTPError('u', 429, 'Too Many Requests', {}, io.BytesIO(json.dumps(said).encode()))
        self.exchange = refused
        code, _, err = self.capture()
        self.assertEqual((code, len(self.sent)), (0, 1), err)
        self.assertEqual([(x['kind'], x['status']) for x in self.read('exchanges.json')], [('probe', 429)])
        self.assertEqual(self.read('probe-20261220.json'), said)

    def test_a_readme_beside_the_fixtures_says_what_was_kept_and_what_was_removed(self):
        _, out, _ = self.capture()
        readme = (self.fixtures / 'README.md').read_text(encoding='utf-8')
        for said in ('gemini-flash', 'gemini-3-flash-preview', '20261220', 'capture_live.py',
                     '| 1 | probe | 200 |', '| 2 | review | 200 |',
                     '`thoughtSignature`, `signature`, `encrypted_content`, `id`, `responseId`',
                     '`text`, `thinking`, `refusal`', 'The probe keeps its answer'):
            with self.subTest(said=said):
                self.assertIn(said, readme)
        self.assertIn('probe: HTTP 200', out)
        self.assertIn('review: HTTP 200', out)

    def test_the_same_rules_hold_for_claudes_blocks(self):
        def claude(text):
            return {'id': 'msg_01', 'type': 'message', 'role': 'assistant', 'model': 'claude-sonnet-5-5',
                    'content': [{'type': 'thinking', 'thinking': 'some reasoning', 'signature': 'sig'},
                                {'type': 'text', 'text': text}],
                    'stop_reason': 'end_turn', 'usage': {'input_tokens': 9, 'output_tokens': 7}}

        def exchange(req, timeout):
            self.sent.append(json.loads(req.data))
            probe = json.loads(req.data) == adapters.ClaudeAdapter().probe_payload()
            return Response(claude('{"ok": true}' if probe else ANSWER))
        self.exchange = exchange
        code, _, err = self.capture('anthropic-sonnet', str(self.fixtures), str(self.raw), '--date', '20261220',
                                    env={'ANTHROPIC_API_KEY': 'test-only'})
        self.assertEqual(code, 0, err)
        review = self.read('review-20261220.json')
        self.assertEqual(review['content'], [
            {'type': 'thinking', 'thinking': '<removed: 14 characters>', 'signature': '<removed: 3 characters>'},
            {'type': 'text', 'text': f'<removed: {len(ANSWER)} characters>'}])
        self.assertEqual((review['id'], review['usage']), ('<removed: 6 characters>', {'input_tokens': 9, 'output_tokens': 7}))
        self.assertEqual(self.read('probe-20261220.json')['content'][1], {'type': 'text', 'text': '{"ok": true}'})


class Refusals(CaptureCase):
    """Nothing is sent and nothing is written: the tool exits 2 and says why."""
    def refused(self, *args, env=None):
        code, out, err = self.capture(*args, env=env)
        self.assertEqual((code, self.sent), (2, []), out)
        self.assertFalse(self.fixtures.exists() or self.raw.exists())
        return err

    def test_a_model_not_in_the_registry(self):
        self.assertIn('nonesuch', self.refused('nonesuch', str(self.fixtures), str(self.raw)))

    def test_a_provider_without_an_adapter(self):
        self.assertIn('local-vllm', self.refused('local-vllm', str(self.fixtures), str(self.raw)))

    def test_no_credential(self):
        self.assertIn('GEMINI_API_KEY', self.refused(env={'GEMINI_API_KEY': ''}))

    def test_raw_responses_where_git_would_keep_them(self):
        tracked = capture_live.REPO / 'toolkit' / 'tests' / 'fixtures' / 'capture-live-test-raw'
        self.addCleanup(shutil.rmtree, tracked, ignore_errors=True)  # should the refusal ever fail
        self.assertIn('git', self.refused('gemini-flash', str(self.fixtures), str(tracked)))
        self.assertFalse(tracked.exists())

    def test_raw_responses_inside_the_fixture_directory(self):
        self.assertIn('inside', self.refused('gemini-flash', str(self.fixtures), str(self.fixtures / 'raw')))


if __name__ == '__main__':
    unittest.main()
