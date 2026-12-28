"""#222 (TK-MOD-007): the model that answered is read from the response, and a review it does not confirm is no
answer of the registered model."""
import io
import json
import unittest
from unittest import mock

from toolkit import adapters, budget, model_review, secrets_scan
from toolkit.tests.test_model_review_path import CANDIDATE, REQUIREMENTS, files, output, sample_inventory
from toolkit.tests.test_real_adapter import Replies

REQ = {'prompt': 'p', 'checklist': [], 'slice': {}, 'output_format': {}, 'max_output_tokens': 32}
ENDPOINT = 'http://127.0.0.1:8000/v1/chat/completions'


def body(doc):
    return io.BytesIO(json.dumps(doc).encode('utf-8'))


def chat(model, finish='stop', content='{}'):
    """A Chat Completions response; model None leaves the field out."""
    doc = {'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': content}, 'finish_reason': finish}]}
    if model is not None:
        doc['model'] = model
    return body(doc)


class AnOpenAICompatibleService(unittest.TestCase):
    def review(self, reply, model_id='deepseek'):
        return adapters.OpenAICompatAdapter(model_id, api_key='k', endpoint=ENDPOINT, opener=Replies(reply)).review(REQ)

    def test_a_review_another_model_answered_is_a_model_mismatch_naming_it(self):
        """The shape of 2026-12-26: deepseek asked for, the service's proxy had another model answer."""
        answer = self.review(chat('zai-org/GLM-5.3-Flash'))
        self.assertEqual((answer.outcome, answer.model), ('model_mismatch', 'zai-org/GLM-5.3-Flash'))
        self.assertIsNone(answer.content)
        self.assertEqual(answer.detail, 'deepseek was asked for; answered by zai-org/GLM-5.3-Flash (the response: answered)')

    def test_a_name_the_service_lengthened_with_a_version_is_the_model_asked_for(self):
        answer = self.review(chat('deepseek-v3.2'))
        self.assertEqual((answer.outcome, answer.model), ('answered', 'deepseek-v3.2'))

    def test_only_a_date_or_a_numeric_version_may_follow_the_model_id(self):
        """#223: a longer name of the same family is another model."""
        for named, outcome in (('deepseek', 'answered'), ('deepseek-2026-12-01', 'answered'), ('deepseek-3', 'answered'),
                               ('deepseek-3.2', 'answered'), ('deepseek-v3.2', 'answered'),
                               ('deepseek-mini', 'model_mismatch'), ('deepseek-v3.2-mini', 'model_mismatch'),
                               ('deepseekv3', 'model_mismatch'), ('deepseek-', 'model_mismatch'),
                               ('deepseek-v', 'model_mismatch'), ('deepseek-3.', 'model_mismatch'),
                               ('deepseek-2026-12', 'model_mismatch'), ('DeepSeek', 'model_mismatch'),
                               ('org/deepseek', 'model_mismatch'), ('deepseek-3\n', 'model_mismatch'),
                               ('deepseek-\u0663', 'model_mismatch'), ('deepseek-\uff13.\uff12', 'model_mismatch')):  # not 0-9
            with self.subTest(named=named):
                self.assertEqual(self.review(chat(named)).outcome, outcome)

    def test_a_response_that_names_no_model_is_a_model_mismatch(self):
        for named in (None, '', 42):
            with self.subTest(named=named):
                answer = self.review(chat(named))
                self.assertEqual((answer.outcome, answer.model), ('model_mismatch', None))
                self.assertIn('names no model', answer.detail)

    def test_a_truncated_review_another_model_answered_says_which(self):
        """The 2026-12-26 response itself ended at max_tokens: what matters first is who answered."""
        answer = self.review(chat('zai-org/GLM-5.3-Flash', finish='length'))
        self.assertEqual((answer.outcome, answer.model), ('model_mismatch', 'zai-org/GLM-5.3-Flash'))
        self.assertTrue(answer.detail.endswith('(the response: truncated)'), answer.detail)

    def test_every_response_that_was_read_is_checked_whatever_it_came_to(self):
        """Not only an answer: an empty response or one in no usable format came from some model too."""
        for reply, came_to in ((chat('other', content=''), 'empty'), (chat('other', finish='weird'), 'format_error')):
            with self.subTest(came_to=came_to):
                answer = self.review(reply)
                self.assertEqual(answer.outcome, 'model_mismatch')
                self.assertIn(f'(the response: {came_to})', answer.detail)


class Gemini(unittest.TestCase):
    """generateContent names the answering model in modelVersion."""
    def review(self, version):
        doc = {'candidates': [{'content': {'parts': [{'text': '{}'}]}, 'finishReason': 'STOP'}]}
        if version is not None:
            doc['modelVersion'] = version
        return adapters.GeminiAdapter('gemini-3-flash-preview', api_key='k', opener=Replies(body(doc))).review(REQ)

    def test_its_model_version_confirms_the_model(self):
        answer = self.review('gemini-3-flash-preview')
        self.assertEqual((answer.outcome, answer.model), ('answered', 'gemini-3-flash-preview'))

    def test_another_model_version_is_a_model_mismatch(self):
        answer = self.review('gemini-2.5-flash')
        self.assertEqual((answer.outcome, answer.model), ('model_mismatch', 'gemini-2.5-flash'))

    def test_no_model_version_is_a_model_mismatch(self):
        self.assertEqual(self.review(None).outcome, 'model_mismatch')

    def test_geminis_own_review_response_names_the_model_asked_for(self):
        """The response Gemini gave on 2026-12-20 (toolkit/tests/fixtures/gemini/), through review()."""
        from toolkit.tests.test_real_adapter import GEMINI_FIXTURES
        real = (GEMINI_FIXTURES / 'review-20261220.json').read_bytes()
        answer = adapters.GeminiAdapter('gemini-3-flash-preview', api_key='k', opener=Replies(io.BytesIO(real))).review(REQ)
        self.assertEqual(answer.model, 'gemini-3-flash-preview')
        self.assertNotEqual(answer.outcome, 'model_mismatch')



class OpenAIAndClaude(unittest.TestCase):
    """The Responses and Messages APIs name the answering model in model."""
    OPENAI = {'status': 'completed', 'output': [{'type': 'message', 'role': 'assistant',
                                                  'content': [{'type': 'output_text', 'text': '{}'}]}]}
    CLAUDE = {'content': [{'type': 'text', 'text': '{}'}], 'stop_reason': 'end_turn'}

    def test_each_reads_model(self):
        for adapter, doc, asked in ((adapters.OpenAIAdapter, self.OPENAI, 'gpt-6.1-sol'),
                                    (adapters.ClaudeAdapter, self.CLAUDE, 'claude-sonnet-5-5')):
            for named, outcome in ((asked + '-2026-12-01', 'answered'), ('other-model', 'model_mismatch'),
                                   (asked + '-mini', 'model_mismatch'), (None, 'model_mismatch')):
                with self.subTest(adapter=adapter.__name__, named=named):
                    reply = {**doc, **({'model': named} if named else {})}
                    answer = adapter(asked, api_key='k', opener=Replies(body(reply))).review(REQ)
                    self.assertEqual(answer.outcome, outcome)

    def test_openais_own_review_response_names_the_model_asked_for(self):
        """The response OpenAI gave on 2026-12-27 (toolkit/tests/fixtures/openai/, openai-sol-6.2), through review()
        (#223): its model is the requested name, with no date or version after it."""
        from toolkit.tests.test_openai_adapter import OPENAI_FIXTURES
        real = (OPENAI_FIXTURES / 'review-20261227.json').read_bytes()
        answer = adapters.OpenAIAdapter('gpt-6.2-sol', api_key='k', opener=Replies(io.BytesIO(real))).review(REQ)
        self.assertEqual(answer.model, 'gpt-6.2-sol')
        self.assertNotEqual(answer.outcome, 'model_mismatch')



class TheTaskRecord(unittest.TestCase):
    """model_review: a review the registered model did not give is blocked, its candidates unused, and the record
    names the model that did answer."""
    def review(self, answering):
        inv = sample_inventory()
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        found = chat(answering, content=json.dumps(output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'})))
        adapter = adapters.OpenAICompatAdapter('deepseek', api_key='k', endpoint=ENDPOINT,
                                               opener=Replies(chat('deepseek', content='{"ok": true}'), found))
        with mock.patch.dict('os.environ', {'OPENAI_COMPAT_BASE_URL': ENDPOINT}):
            rec = model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('salt-0123456789abcdef'),
                                      data_context='public_approved_sample',
                                      allowlist={'providers': ['openai-compat']}, ledger=budget.CostLedger(1))
        return rec['tasks'][0], rec['candidates']

    def test_another_models_findings_are_not_taken_and_the_record_names_it(self):
        task, candidates = self.review('zai-org/GLM-5.3-Flash')
        self.assertEqual((task['outcome'], task['coverage'], task['answering_model']),
                         ('model_mismatch', 'blocked', 'zai-org/GLM-5.3-Flash'))
        self.assertEqual((task['item_states'], candidates), ([], []))
        self.assertIn('answered by zai-org/GLM-5.3-Flash', task['detail'])

    def test_the_registered_models_findings_are_taken_and_the_record_names_its_version(self):
        task, candidates = self.review('deepseek-v3.2')
        self.assertEqual((task['outcome'], task['coverage'], task['answering_model']), ('answered', 'full', 'deepseek-v3.2'))
        self.assertEqual(len(candidates), 1)

    def test_a_long_name_is_cut_after_the_registered_model_is_said(self):
        task, _ = self.review('x' * 2000)
        self.assertTrue(task['detail'].startswith('deepseek was asked for; answered by xxx'), task['detail'][:60])
        self.assertLessEqual(len(task['answering_model']), 600)

    def test_a_response_that_names_no_model_is_recorded_as_naming_none(self):
        task, candidates = self.review(None)
        self.assertEqual((task['outcome'], task['coverage'], task['answering_model'], candidates),
                         ('model_mismatch', 'blocked', None, []))


    def test_a_part_another_model_answered_blocks_the_task_and_names_that_model(self):
        """A slice sent in parts: the first part the registered model answered, the second another model did."""
        import copy
        from datetime import datetime, timezone
        from toolkit import model_registry
        from toolkit.tests.test_model_review_path import documents_inventory
        entry = copy.deepcopy(model_registry.find_model(model_registry.load_registry(), 'gemini-flash'))
        entry['capability_verified_at'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        inv = documents_inventory({f'p{n}': 'x' * 100_000 for n in range(15)})  # sent in parts
        versions = iter(['gemini-3-flash-preview'] + ['gemini-2.5-flash'] * 10)
        said = iter([output([CANDIDATE], **{'CL-AUTHZ-OBJ-001': 'candidate'})] * 2 + [output()] * 10)

        def reply(request, timeout):
            doc = {'candidates': [{'content': {'parts': [{'text': json.dumps(next(said))}]}, 'finishReason': 'STOP'}],
                   'modelVersion': next(versions),
                   'usageMetadata': {'promptTokenCount': 10, 'candidatesTokenCount': 5, 'totalTokenCount': 15}}
            return body(doc)
        with mock.patch('toolkit.transport.exchange', side_effect=reply):
            rec = model_review.review(inv, files(), REQUIREMENTS, adapters.GeminiAdapter(api_key='k'), registry_entry=entry,
                                      scanner=secrets_scan.Scanner('s' * 20), data_context='public_approved_sample',
                                      allowlist={'providers': ['google-gemini']}, ledger=budget.CostLedger(100))
        task = rec['tasks'][0]
        self.assertEqual((task['outcome'], task['coverage'], task['answering_model']),
                         ('model_mismatch', 'blocked', 'gemini-2.5-flash'))
        self.assertEqual([p['answering_model'] for p in task['parts']][:2], ['gemini-3-flash-preview', 'gemini-2.5-flash'])
        # what the registered model found in its own part is kept, as with any other blocked part; the other
        # model's candidate in the second part is not
        self.assertEqual([c['part'] for c in rec['candidates']], [1])



class TheReport(unittest.TestCase):
    """A run whose review another model answered: the report is valid and says who answered."""
    def test_the_report_names_the_outcome_and_the_model_that_answered(self):
        from toolkit import report
        from toolkit.tests.test_capability_record import TheCommandLine, Workspace

        class Run(Workspace):
            PROBE_REPLY = TheCommandLine.PROBE_REPLY
            REVIEW_REPLY = {'modelVersion': 'gemini-2.5-flash', 'candidates': [
                {'content': {'parts': [{'text': json.dumps(output())}]}, 'finishReason': 'STOP'}],
                'usageMetadata': {'promptTokenCount': 9, 'candidatesTokenCount': 4, 'totalTokenCount': 13}}
            run_cli = TheCommandLine.run_cli

            def runTest(self):
                pass
        run = Run()
        run.setUp()
        self.addCleanup(run.doCleanups)
        code, sent, doc, err = run.run_cli('mismatch', '--model', 'gemini-flash')
        self.assertEqual(code, 0, err)
        self.assertEqual(report.validate(doc), [])
        tasks = doc['model_review']['tasks']
        self.assertEqual({(t['outcome'], t['coverage'], t['answering_model']) for t in tasks},
                         {('model_mismatch', 'blocked', 'gemini-2.5-flash')})
        del tasks[0]['answering_model']  # every task says who answered, if anyone did
        self.assertTrue(any('answering_model' in p for p in report.validate(doc)), report.validate(doc))
        markdown = (run.work / 'mismatch' / 'report.md').read_text(encoding='utf-8')
        self.assertIn('應答模型不符：gemini-3-flash-preview was asked for; answered by gemini-2.5-flash', markdown)


if __name__ == '__main__':
    unittest.main()
