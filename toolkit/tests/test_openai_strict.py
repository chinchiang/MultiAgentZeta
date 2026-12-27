"""#228: the OpenAI adapter sends the review output format in the strict subset of Structured Outputs, and takes out
of the answer the nulls that subset lets into a field the internal format leaves optional (TK-MOD-003, TK-MOD-008).
Expected values are written from design notes §4.1 ([R66], the strict subset) and the internal format
(toolkit/schemas/review-output-v1.json); the answers are shaped as gpt-6.2-sol's of 2026-12-27 (#228)."""
import copy
import io
import json
import unittest

from toolkit import adapters, budget, model_review, secrets_scan
from toolkit.tests.test_model_review import sample_inventory
from toolkit.tests.test_model_review_path import CANDIDATE, ITEMS, REQUIREMENTS, files, output
from toolkit.tests.test_openai_adapter import REQ, body

# design notes [R66]: the keywords strict mode supports, and the annotations; anything else is refused or unlisted
DOCUMENTED = {'type', 'properties', 'required', 'additionalProperties', 'items', 'enum', 'const', 'anyOf', '$ref',
              '$defs', 'description', 'title', 'minLength', 'maxLength', 'pattern', 'format', 'multipleOf', 'maximum',
              'exclusiveMaximum', 'minimum', 'exclusiveMinimum', 'minItems', 'maxItems'}


def schemas(node):
    """Every schema in a schema, itself first: through properties, items, additionalProperties, anyOf and $defs."""
    if not isinstance(node, dict):
        return
    yield node
    for key, value in node.items():
        if key in ('properties', '$defs') and isinstance(value, dict):
            for sub in value.values():
                yield from schemas(sub)
        elif key in ('items', 'additionalProperties'):
            yield from schemas(value)
        elif key == 'anyOf' and isinstance(value, list):
            for sub in value:
                yield from schemas(sub)


def sent_format(adapter_class=adapters.OpenAIAdapter):
    return json.loads(adapter_class(api_key='k').encode_request(REQ))['text']['format']


def openai_review(answer_text):
    """public.documents of the vulnerable sample reviewed by OpenAIAdapter, the provider answering answer_text."""
    def opener(request, timeout):  # the capability probe first, answered in its own format
        probe = json.loads(request.data)['text']['format']['name'] == 'probe'
        return io.BytesIO(json.dumps(body('{"ok": true}' if probe else answer_text)).encode('utf-8'))
    inv = sample_inventory()
    inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
    rec = model_review.review(inv, files(), REQUIREMENTS, adapters.OpenAIAdapter(api_key='k', opener=opener),
                              scanner=secrets_scan.Scanner('strict-test-salt-0123'),
                              data_context='public_approved_sample', allowlist={'providers': ['openai']},
                              ledger=budget.CostLedger(1))
    return rec['tasks'][0], rec['candidates']


def strict_candidate(**changes):
    """CANDIDATE as the strict subset has the model write it: every property there, the optional ones null."""
    return {**CANDIDATE, 'cwe_id': None, 'path': None, 'confidence': None,
            'location': {**CANDIDATE['location']}, **changes}


class TheSentFormat(unittest.TestCase):
    def test_a_review_is_sent_strict_in_the_converted_format(self):
        fmt = sent_format()
        self.assertEqual((fmt['type'], fmt['strict']), ('json_schema', True))
        self.assertEqual(fmt['schema'], adapters.strict_schema(model_review.OUTPUT_SCHEMA))

    def test_the_converted_format_holds_only_keywords_strict_mode_documents(self):
        for node in schemas(sent_format()['schema']):
            with self.subTest(keys=sorted(node)):
                self.assertLessEqual(set(node), DOCUMENTED)

    def test_every_object_requires_every_property_and_takes_no_other(self):
        objects = [n for n in schemas(sent_format()['schema']) if 'properties' in n]
        self.assertEqual(len(objects), 5)  # the answer, an item state, a candidate, its location, a path step
        for node in objects:
            with self.subTest(properties=sorted(node['properties'])):
                self.assertEqual(node['required'], list(node['properties']))
                self.assertIs(node['additionalProperties'], False)

    def test_an_optional_field_that_took_no_null_takes_one_and_every_other_is_as_it_was(self):
        internal = model_review.OUTPUT_SCHEMA['properties']
        sent = sent_format()['schema']['properties']
        item, candidate = sent['items']['items']['properties'], sent['candidates']['items']['properties']
        self.assertEqual(item['reason'], {'type': ['string', 'null'], 'maxLength': 500})
        self.assertEqual(candidate['path']['type'], ['array', 'null'])
        self.assertEqual(candidate['confidence']['type'], ['number', 'null'])
        internal_candidate = internal['candidates']['items']['properties']
        # optional and null already: cwe_id, a location's symbol; and a required field keeps its constraints
        for name in ('cwe_id', 'object_ref', 'requirement_id', 'claim', 'suggested_template', 'root_cause'):
            with self.subTest(name=name):
                self.assertEqual(candidate[name], internal_candidate[name])
        self.assertEqual(candidate['location']['properties']['symbol'],
                         internal_candidate['location']['properties']['symbol'])
        self.assertEqual(candidate['location']['properties']['lines'],
                         internal_candidate['location']['properties']['lines'])  # minItems 2, maxItems 2 are sent

    def test_the_internal_format_is_not_changed_by_the_conversion(self):
        before = copy.deepcopy(model_review.OUTPUT_SCHEMA)
        sent_format()
        self.assertEqual(model_review.OUTPUT_SCHEMA, before)

    def test_an_enum_a_typed_enum_and_a_schema_with_neither_each_take_null_their_own_way(self):
        schema = {'type': 'object', 'required': ['d'],
                  'properties': {'a': {'enum': ['x']}, 'b': {'$ref': '#/$defs/x'}, 'c': {'type': 'string', 'enum': ['y']},
                                 'd': {'type': 'string'}}}
        props = adapters.strict_schema(schema)['properties']
        self.assertEqual(props['a'], {'enum': ['x', None]})
        self.assertEqual(props['b'], {'anyOf': [{'$ref': '#/$defs/x'}, {'type': 'null'}]})
        self.assertEqual(props['c'], {'type': ['string', 'null'], 'enum': ['y', None]})
        self.assertEqual(props['d'], {'type': 'string'})  # required: no null

    def test_a_schema_that_takes_null_already_is_not_given_a_second_one(self):
        self.assertEqual(adapters._nullable({'type': ['string', 'null'], 'enum': ['x', None]}),
                         {'type': ['string', 'null'], 'enum': ['x', None]})
        self.assertEqual(adapters._nullable({'enum': ['x', None]}), {'enum': ['x', None]})

    def test_the_probe_is_strict_too(self):
        fmt = adapters.OpenAIAdapter(api_key='k').probe_payload()['text']['format']
        self.assertIs(fmt['strict'], True)
        self.assertEqual(fmt['schema'], {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}, 'required': ['ok'],
                                         'additionalProperties': False})

    def test_the_other_adapters_send_the_format_as_before(self):
        compat = json.loads(adapters.OpenAICompatAdapter(api_key='k', model_id='m', endpoint='https://x.test/v1')
                            .encode_request(REQ))['response_format']['json_schema']
        self.assertEqual((compat['strict'], compat['schema']), (False, model_review.OUTPUT_SCHEMA))
        gemini = json.loads(adapters.GeminiAdapter(api_key='k').encode_request(REQ))
        self.assertEqual(gemini['generationConfig']['responseJsonSchema'], model_review.OUTPUT_SCHEMA)
        claude = json.loads(adapters.ClaudeAdapter(api_key='k').encode_request(REQ))['output_config']['format']
        self.assertEqual(claude['schema'], adapters.ClaudeAdapter._supported(model_review.OUTPUT_SCHEMA))


class TheAnswer(unittest.TestCase):
    def test_the_nulls_of_optional_fields_are_taken_out_and_the_candidate_is_accepted(self):
        answer = output([strict_candidate()])
        for item in answer['items']:
            item['reason'] = None
        answer['items'][0]['state'] = 'candidate'
        task, candidates = openai_review(json.dumps(answer))
        self.assertEqual((task['outcome'], task['coverage']), ('answered', 'full'), task['detail'])
        self.assertEqual([s for s in task['item_states'] if 'reason' in s], [])
        self.assertEqual([c['decision'] for c in candidates], ['accepted'])

    def test_a_null_the_internal_format_takes_stays(self):
        taken = []
        restored = adapters.without_added_nulls(output([strict_candidate(location={**CANDIDATE['location'], 'symbol': None})]),
                                                model_review.OUTPUT_SCHEMA, taken)
        candidate = restored['candidates'][0]
        self.assertIsNone(candidate['cwe_id'])
        self.assertIsNone(candidate['location']['symbol'])
        self.assertNotIn('path', candidate)
        self.assertNotIn('confidence', candidate)
        self.assertEqual(sorted(taken), [('candidates', 0, 'confidence'), ('candidates', 0, 'path')])

    def test_an_undetermined_item_whose_reason_is_null_is_still_a_format_error(self):
        answer = output(**{ITEMS[1]: 'undetermined'})
        answer['items'][1]['reason'] = None
        task, _ = openai_review(json.dumps(answer))
        self.assertEqual(task['outcome'], 'format_error')
        self.assertIn('reason', task['detail'])

    def test_the_shape_gpt_6_2_sol_gave_unconstrained_is_still_refused(self):
        # #228, 2026-12-27 with strict: false: no suggested_template, and one line number for two
        seen = {k: v for k, v in CANDIDATE.items() if k != 'suggested_template'}
        seen['location'] = {**CANDIDATE['location'], 'lines': [4]}
        task, candidates = openai_review(json.dumps(output([seen], **{ITEMS[0]: 'candidate'})))
        self.assertEqual(task['coverage'], 'full')
        self.assertEqual([c['decision'] for c in candidates], ['rejected'])
        self.assertIn("'suggested_template' is a required property", candidates[0]['reason'])
        self.assertIn('location/lines: [4] is too short', candidates[0]['reason'])

    def test_three_line_numbers_are_still_refused(self):
        # #228: one candidate of 2026-12-27 gave [3, 12, 17]; the strict subset sends maxItems 2, and the internal
        # format checks it again
        seen = strict_candidate(location={**CANDIDATE['location'], 'lines': [3, 12, 17]})
        _, candidates = openai_review(json.dumps(output([seen], **{ITEMS[0]: 'candidate'})))
        self.assertEqual([c['decision'] for c in candidates], ['rejected'])
        self.assertIn('location/lines', candidates[0]['reason'])

    def test_a_null_in_a_required_field_or_an_unknown_one_is_not_taken_out(self):
        for name, candidate in (('required', strict_candidate(object_ref=None)),
                                ('unknown', strict_candidate(extra_time=None))):
            with self.subTest(name=name):
                taken = []
                restored = adapters.without_added_nulls(output([candidate]), model_review.OUTPUT_SCHEMA, taken)
                self.assertIn(None, restored['candidates'][0].values())
                _, candidates = openai_review(json.dumps(output([candidate], **{ITEMS[0]: 'candidate'})))
                self.assertEqual([c['decision'] for c in candidates], ['rejected'])

    def test_an_answer_with_none_of_those_nulls_is_given_back_as_written(self):
        written = ' {"items": [], "candidates": [] } '
        opener = lambda request, timeout: io.BytesIO(json.dumps(body(written)).encode('utf-8'))  # noqa: E731
        answer = adapters.OpenAIAdapter(api_key='k', opener=opener).review(REQ)
        self.assertEqual((answer.outcome, answer.content), ('answered', written))

    def test_an_answer_nested_deeper_than_is_read_is_given_back_as_written(self):
        deep = '{"items": [], "candidates": [], "x": ' + '[' * 950 + ']' * 950 + ', "y": null}'
        opener = lambda request, timeout: io.BytesIO(json.dumps(body(deep)).encode('utf-8'))  # noqa: E731
        answer = adapters.OpenAIAdapter(api_key='k', opener=opener).review(REQ)
        self.assertEqual((answer.outcome, answer.content), ('answered', deep))

    def test_an_answer_that_is_not_json_is_given_back_as_written(self):
        opener = lambda request, timeout: io.BytesIO(json.dumps(body('{"items": [')).encode('utf-8'))  # noqa: E731
        answer = adapters.OpenAIAdapter(api_key='k', opener=opener).review(REQ)
        self.assertEqual((answer.outcome, answer.content), ('answered', '{"items": ['))
        task, _ = openai_review('{"items": [')
        self.assertEqual((task['outcome'], task['detail']), ('format_error', 'the final content is not JSON'))


if __name__ == '__main__':
    unittest.main()
