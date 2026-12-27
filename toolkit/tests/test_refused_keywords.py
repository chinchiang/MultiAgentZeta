"""#227 (TK-MOD-003, TK-MOD-008): a service that refuses some keywords of the review output format gets the format
without them, as its registry entry lists them; the answer is still read against the whole internal format."""
import copy
import io
import json
import unittest
from unittest import mock

from toolkit import adapters, model_registry, model_review

ENDPOINT = 'http://127.0.0.1:8000/v1/chat/completions'
REQ = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': model_review.OUTPUT_SCHEMA, 'max_output_tokens': 32}


def sent_format(adapter):
    return json.loads(adapter.encode_request(REQ))['response_format']['json_schema']['schema']


def keys(node):
    """Every key anywhere in a schema."""
    if isinstance(node, dict):
        return set(node) | set().union(*(keys(v) for v in node.values()))
    if isinstance(node, list):
        return set().union(*(keys(v) for v in node)) if node else set()
    return set()


class TheRequest(unittest.TestCase):
    def test_the_keywords_listed_are_taken_out_and_nothing_else(self):
        adapter = adapters.OpenAICompatAdapter('qwen35', api_key='k', endpoint=ENDPOINT, refused_keywords=('if', 'then'))
        sent = sent_format(adapter)
        self.assertFalse({'if', 'then'} & keys(sent))
        # the one place review-output-v1 has them: an item state's reason when it is undetermined
        expected = copy.deepcopy(model_review.OUTPUT_SCHEMA)
        item = expected['properties']['items']['items']
        self.assertEqual((item.pop('if'), item.pop('then')['required']),
                         ({'properties': {'state': {'const': 'undetermined'}}}, ['reason']))
        self.assertEqual(sent, expected)

    def test_without_a_list_the_format_is_sent_as_it_is(self):
        adapter = adapters.OpenAICompatAdapter('glm', api_key='k', endpoint=ENDPOINT)
        self.assertEqual(sent_format(adapter), model_review.OUTPUT_SCHEMA)


    def test_the_registry_entry_says_what_its_adapter_takes_out(self):
        registry = model_registry.load_registry()
        with mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT, 'OPENAI_COMPAT_API_KEY': 'k'}):
            for name, refused in (('intranet-qwen35', {'if', 'then', 'uniqueItems'}), ('intranet-glm', set()),
                                  ('intranet-deepseek', set())):
                with self.subTest(name=name):
                    entry = model_registry.with_endpoint(model_registry.find_model(registry, name))
                    adapter = adapters.for_entry(entry)
                    self.assertIsInstance(adapter, adapters.OpenAICompatAdapter)
                    self.assertEqual((adapter.model_id, adapter.endpoint), (entry['model_id'], ENDPOINT))
                    self.assertEqual(set(adapter.refused_keywords), refused)
                    self.assertEqual(bool({'if', 'then'} & keys(sent_format(adapter))), not refused)


class TheRegistry(unittest.TestCase):
    """TK-MOD-010: refused_keywords, when given, is a list of keywords; only an OpenAI-compatible adapter takes it."""
    def entry(self, provider='openai-compat', **structured):
        entry = copy.deepcopy(model_registry.find_model(model_registry.load_registry(), 'intranet-glm'))
        entry['provider'] = provider
        entry['structured_output'] = {'supported': True, 'method': 'json_schema', **structured}
        return entry

    def test_the_registry_as_it_is_has_no_problem(self):
        for name in ('intranet-qwen35', 'intranet-glm', 'intranet-deepseek'):
            with self.subTest(name=name):
                self.assertEqual(model_registry.entry_problems(model_registry.find_model(model_registry.load_registry(), name)), [])

    def test_a_list_of_keywords_is_valid(self):
        self.assertEqual(model_registry.entry_problems(self.entry(refused_keywords=['if', 'then'])), [])

    def test_anything_else_is_a_problem(self):
        for bad in ('if', ['if', 3], ['if', ''], ['if', 'if'], [], None, {'if': True}):
            with self.subTest(bad=bad):
                problems = model_registry.entry_problems(self.entry(refused_keywords=bad))
                self.assertTrue(any('refused_keywords' in p for p in problems), problems)

    def test_an_adapter_that_does_not_take_them_cannot_be_given_them(self):
        problems = model_registry.entry_problems(self.entry(provider='google-gemini', refused_keywords=['if']))
        self.assertTrue(any('refused_keywords' in p for p in problems), problems)


class TheAnswer(unittest.TestCase):
    """What the service was not told is still checked: the internal format is read whole (TK-MOD-003)."""
    def review(self, said):
        from toolkit import budget, secrets_scan
        from toolkit.tests.test_model_review_path import REQUIREMENTS, files, output, sample_inventory
        from toolkit.tests.test_real_adapter import Replies
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        answer = output(**{'CL-AUTHZ-OBJ-002': 'undetermined'})
        said(answer)
        reply = lambda content: io.BytesIO(json.dumps(  # noqa: E731
            {'model': 'qwen35', 'choices': [{'message': {'content': content}, 'finish_reason': 'stop'}]}).encode())
        with mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT}):
            # the adapter intranet-qwen35 gets, with what it lists taken out
            entry = model_registry.with_endpoint(model_registry.find_model(model_registry.load_registry(), 'intranet-qwen35'))
            adapter = adapters.for_entry(entry, api_key='k', opener=Replies(reply('{"ok": true}'), reply(json.dumps(answer))))
            self.assertTrue(adapter.refused_keywords)
            rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('salt-0123456789abcdef'),
                                      data_context='public_approved_sample', allowlist={'providers': ['openai-compat']},
                                      ledger=budget.CostLedger(1))
        return rec['tasks'][0]

    def test_an_undetermined_item_without_its_reason_is_a_format_error(self):
        def without_reason(answer):
            next(i for i in answer['items'] if i['state'] == 'undetermined').pop('reason')
        task = self.review(without_reason)
        self.assertEqual((task['outcome'], task['coverage']), ('format_error', 'blocked'), task['detail'])

    def test_an_undetermined_item_with_its_reason_is_an_answer(self):
        task = self.review(lambda answer: None)
        self.assertEqual((task['outcome'], task['coverage']), ('answered', 'full'), task['detail'])


class TheCapabilityCheck(unittest.TestCase):
    """An adapter that does not take out what its entry lists is not the entry's adapter: nothing is sent."""
    def test_an_adapter_built_without_the_entrys_keywords_is_refused(self):
        from toolkit import budget, secrets_scan
        from toolkit.tests.test_model_review_path import REQUIREMENTS, files, sample_inventory
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        sent = []
        adapter = adapters.OpenAICompatAdapter('qwen35', api_key='k', endpoint=ENDPOINT,
                                               opener=lambda req, timeout: sent.append(req) or io.BytesIO(b'{}'))
        with mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT}):
            rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('salt-0123456789abcdef'),
                                      data_context='public_approved_sample', allowlist={'providers': ['openai-compat']},
                                      ledger=budget.CostLedger(1))
        self.assertEqual(sent, [])
        self.assertIn('refused keywords differ from registry', rec['tasks'][0]['detail'])


class TheTools(unittest.TestCase):
    def test_capture_live_refuses_an_entry_the_registry_check_refuses(self):
        """An operator's registry with refused_keywords of the wrong shape: refused (2) before anything is sent."""
        import contextlib
        import tempfile
        from pathlib import Path
        from toolkit.tools import capture_live
        registry = copy.deepcopy(model_registry.load_registry())
        next(m for m in registry['models'] if m['id'] == 'intranet-qwen35')['structured_output']['refused_keywords'] = 'if'
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT, 'OPENAI_COMPAT_API_KEY': 'k'}), \
                mock.patch.object(model_registry, 'load_registry', return_value=registry), \
                mock.patch('toolkit.transport.exchange', side_effect=AssertionError('nothing may be sent')), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = capture_live.main(['intranet-qwen35', str(Path(d) / 'f'), str(Path(d) / 'r')])
        self.assertEqual(code, 2, err.getvalue())
        self.assertIn('refused_keywords', err.getvalue())

    def test_the_command_line_sends_qwen35_its_format_without_if_then(self):
        import tempfile
        from pathlib import Path
        from toolkit import scan_cli
        from toolkit.tests import scripted
        from toolkit.tests.test_scripted_run import passing_read
        m, world = passing_read()
        m['limits'].update(model_providers=['openai-compat'], max_cost_usd=1, network_allowlist=['127.0.0.1'])
        prepare, _ = scripted.prepare_with(world)
        sent = []

        def exchange(req, timeout):
            payload = json.loads(req.data)
            sent.append(payload)
            content = '{"ok": true}' if payload['response_format']['json_schema']['name'] == 'probe' else '{}'
            return io.BytesIO(json.dumps({'model': 'qwen35', 'choices': [{'message': {'content': content},
                                                                          'finish_reason': 'stop'}]}).encode())
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT, 'OPENAI_COMPAT_API_KEY': 'k'}), \
                mock.patch('toolkit.transport.exchange', side_effect=exchange):
            manifest = Path(d) / 'manifest.json'
            manifest.write_text(json.dumps(m), encoding='utf-8')
            scan_cli.main(['--model', 'intranet-qwen35', '--manifest', str(manifest), '--out', str(Path(d) / 'out')],
                          io.StringIO(), io.StringIO(), prepare=prepare)
        reviews = [p for p in sent if p['response_format']['json_schema']['name'] == 'review_output']
        self.assertTrue(reviews)
        self.assertTrue(all(not {'if', 'then'} & keys(p['response_format']['json_schema']['schema']) for p in reviews))


if __name__ == '__main__':
    unittest.main()
