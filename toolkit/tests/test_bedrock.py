"""Regional Bedrock tests with no network or AWS SDK dependency."""
from contextlib import redirect_stdout
import io
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

from toolkit import bedrock
from toolkit.tests.test_claude_adapter import body, REQ
from toolkit.tools import bedrock_check

MODEL = 'anthropic.claude-opus-4-8'
ITEM = dict(modelId=MODEL, providerName='Anthropic', modelLifecycle={'status': 'ACTIVE'},
            inferenceTypesSupported=['ON_DEMAND'], inputModalities=['TEXT'], outputModalities=['TEXT'])


class Bedrock(unittest.TestCase):
    def test_model_selection_rejects_cross_region_substitution_and_ambiguity(self):
        self.assertEqual(bedrock.select([ITEM]), MODEL)
        for entries in ([], [dict(ITEM, modelId='global.' + MODEL)], [dict(ITEM, modelId=MODEL + '0')],
                        [dict(ITEM, modelLifecycle={'status': 'LEGACY'})], [dict(ITEM, inferenceTypesSupported=[])],
                        [ITEM, dict(ITEM, modelId=MODEL + '-v1:0')]):
            with self.assertRaises(ValueError):
                bedrock.select(entries)

    def test_invoke_and_review_use_messages_and_never_send_profile(self):
        runtime = Mock()
        adapter = bedrock.BedrockClaude(runtime, MODEL, 'private-profile')
        for probe in (True, False):
            stream = io.BytesIO(json.dumps(body('{"ok":true}', model=MODEL)).encode())
            runtime.invoke_model.return_value = dict(body=stream, contentType='application/json')
            if probe:
                self.assertTrue(adapter.probe()['structured_output'])
            else:
                self.assertEqual(adapter.review(REQ).usage, (11, 2, 7))
            self.assertTrue(stream.closed)
            args = runtime.invoke_model.call_args.kwargs
            data = json.loads(args['body'])
            self.assertNotIn('private-profile', str(args))
            self.assertEqual(args['modelId'], MODEL)
            self.assertNotIn('model', data)
            self.assertEqual(data['anthropic_version'], 'bedrock-2023-05-31')
            self.assertEqual(data['output_config']['format']['type'], 'json_schema')

    @patch.dict(os.environ, AWS_REGION=bedrock.REGION, AWS_PROFILE='test-000000000001',
                AWS_BEARER_TOKEN_BEDROCK='')
    def test_identity_precedes_catalog_and_runtime(self):
        sdk = Mock()
        session = sdk.Session.return_value
        sts, catalog, runtime = Mock(), Mock(), Mock()
        session.client.side_effect = [sts, sts, catalog, runtime]
        catalog.list_foundation_models.return_value = dict(modelSummaries=[ITEM])
        with patch.dict(sys.modules, {'boto3': sdk, 'botocore.config': Mock()}):
            sts.get_caller_identity.return_value = dict(Account='000000000002')
            with self.assertRaises(ValueError):
                bedrock.connect()
            catalog.list_foundation_models.assert_not_called()
            sts.get_caller_identity.return_value = dict(Account='000000000001')
            self.assertIs(bedrock.connect().runtime, runtime)
        for call in session.client.call_args_list:
            self.assertEqual(call.kwargs['endpoint_url'], f'https://{call.args[0]}.{bedrock.REGION}.amazonaws.com')

    def test_no_retry_or_error_text(self):
        runtime = Mock()
        runtime.invoke_model.side_effect = ValueError('secret')
        answer = bedrock.BedrockClaude(runtime, MODEL, 'test').review(REQ)
        self.assertEqual(answer.outcome, 'unavailable')
        self.assertNotIn('secret', str(answer))
        runtime.invoke_model.assert_called_once()

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(bedrock, 'connect')
    def test_requires_two_switches_and_real_usage(self, connect):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(bedrock_check.main(['--live']), 2)
            os.environ['MAZ_LIVE_MODEL_TESTS'] = '1'
            self.assertEqual(bedrock_check.main([]), 2)
            connect.assert_not_called()
            adapter = connect.return_value
            adapter.model_id = MODEL
            adapter.probe.return_value = dict(usage=None, account_available=True, structured_output=True, model_exists=True)
            self.assertEqual(bedrock_check.main(['--live']), 1)
            adapter.probe.return_value['usage'] = (9, 0, 2)
            self.assertEqual(bedrock_check.main(['--live']), 0)
