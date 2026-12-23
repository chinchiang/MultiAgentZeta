"""Opt-in regional Bedrock Claude adapter. Kept out of the priced scan registry."""
import io
import os
import re
from contextlib import closing

from toolkit import transport
from toolkit.adapters import ClaudeAdapter

REGION = 'ap-southeast-1'
OPUS = re.compile(r'anthropic[.]claude-opus-4-8(?:-[0-9]{8})?(?:-v[0-9]+)?(?::[0-9]+)?')


def select(models):
    candidates = {m['modelId'] for m in models if m.get('providerName') == 'Anthropic'
                  and OPUS.fullmatch(m['modelId']) and m['modelLifecycle']['status'] == 'ACTIVE'
                  and 'ON_DEMAND' in m['inferenceTypesSupported']
                  and all('TEXT' in m[k] for k in ('inputModalities', 'outputModalities'))}
    if len(candidates) != 1:
        raise ValueError('need one active regional Opus 4.8 model')
    return candidates.pop()


class BedrockClaude(ClaudeAdapter):
    adapter_id = 'bedrock-claude-messages-v1'
    KEY_ENV = 'AWS_PROFILE'

    def __init__(self, runtime, model, profile):
        if not OPUS.fullmatch(model) or not profile:
            raise ValueError('missing profile or invalid model')
        # The profile is a local readiness marker only. The SDK signs the request.
        super().__init__(model, api_key=profile, endpoint=f'https://bedrock-runtime.{REGION}.amazonaws.com')
        self.runtime = runtime

    def credential_tag(self, salt):
        return None  # a named profile cannot identify rotating credentials

    def _headers(self):
        return {'Content-Type': 'application/json'}

    def _payload(self, text, max_tokens, schema):
        payload = super()._payload(text, max_tokens, schema)
        del payload['model']
        return dict(payload, anthropic_version='bedrock-2023-05-31')

    def _exchange(self, req):
        try:
            result = self.runtime.invoke_model(modelId=self.model_id, body=req.data,
                                               contentType='application/json', accept='application/json')
            with closing(result['body']) as stream:
                if result['contentType'] != 'application/json':
                    raise ValueError('unexpected response type')
                return io.BytesIO(transport.read_bounded(stream))
        except Exception:
            # SDK diagnostics may contain account data or request contents.
            raise OSError('Bedrock request failed') from None


def connect():
    import boto3
    from botocore.config import Config

    profile = os.environ['AWS_PROFILE']
    if (not profile.strip() or os.environ['AWS_REGION'] != REGION
            or os.environ.get('AWS_BEARER_TOKEN_BEDROCK')):
        raise ValueError('expected named AWS profile and regional IAM authentication')
    session = boto3.Session(profile_name=profile, region_name=REGION)
    config = Config(ignore_configured_endpoint_urls=True, connect_timeout=5, read_timeout=50,
                    retries={'total_max_attempts': 1})

    def client(name):
        return session.client(name, config=config, endpoint_url=f'https://{name}.{REGION}.amazonaws.com')

    account = client('sts').get_caller_identity()['Account']
    if not re.fullmatch('[0-9]{12}', account) or not profile.endswith('-' + account):
        raise ValueError('profile suffix must match caller account')
    catalog = client('bedrock').list_foundation_models(byProvider='Anthropic')
    model = select(catalog['modelSummaries'])
    return BedrockClaude(client('bedrock-runtime'), model, profile)
