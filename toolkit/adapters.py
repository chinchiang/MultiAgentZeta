"""Model adapters (TK-MOD-003, TK-MOD-004, TK-MOD-006): the one seam between the toolkit and a model.

Interface of an adapter:
  adapter_id, family         what it is and which model family it speaks to
  review(request) -> Answer  the model's answer to one review task

An Answer is either the final content of the response, as text, or the reason there is none. The adapter takes
the final content out of the provider's response by the type of the response; what the text means is checked
afterwards against the toolkit's own format, which no adapter relaxes (TK-MOD-003).

Replay supplies recorded responses for tests. GeminiAdapter sends a bounded structured-output request.
"""
from dataclasses import dataclass, replace
import json
import os
import urllib.error
import urllib.request

# TK-MOD-006: what a worker can come back with besides an answer. None of them is "nothing found".
FAILURES = ('refusal', 'empty', 'truncated', 'rate_limited', 'timeout', 'unavailable', 'format_error')


@dataclass(frozen=True)
class Answer:
    """The outcome of one call: content is the final text when outcome is 'answered', else None; detail says
    what the provider reported."""
    outcome: str
    content: str | None = None
    detail: str = ''
    dispatched: bool = True
    usage: tuple[int, int, int] | None = None  # total input, cached input, generated (including thoughts)


def final_content(response):
    """The final content of a provider response, by its type (TK-MOD-004), as an Answer.

    Two response shapes are known: a list of typed blocks, where the answer is the text blocks and thinking
    blocks are left out; and a plain text, which is the answer as it stands. No shape is assumed to mark its
    reasoning with a tag, and no reasoning is ever needed to read the answer. stop_reason says how the
    response ended: 'refusal' and 'max_tokens' are not answers."""
    if not isinstance(response, dict):
        return Answer('format_error', detail='the response is not an object')
    err = response.get('error')
    if err in ('rate_limited', 'timeout', 'unavailable'):
        return Answer(err, detail=str(response.get('detail') or ''))
    if err == 'stream_interrupted':
        return Answer('truncated', detail=str(response.get('detail') or 'stream interrupted before completion'))
    if err == 'unsupported_parameter':
        return Answer('format_error', detail=str(response.get('detail') or 'provider rejected an unsupported parameter'))
    stop = response.get('stop_reason')
    if stop == 'refusal':
        return Answer('refusal', detail='the model declined to answer')
    content = response.get('content')
    if isinstance(content, list):
        if not all(isinstance(b, dict) and isinstance(b.get('type'), str) for b in content):
            return Answer('format_error', detail='a content block has no type')
        text = ''.join(b.get('text', '') for b in content if b['type'] == 'text' and isinstance(b.get('text', ''), str))
    elif isinstance(content, str):
        text = content
    else:
        return Answer('format_error', detail='the response has no content of a known type')
    if stop == 'max_tokens':  # cut off: whatever text there is, it is not the whole answer
        return Answer('truncated', detail='the response stopped at the output limit')
    if not text.strip():
        return Answer('empty', detail='the response has no final content')
    return Answer('answered', text)


class Replay:
    """Recorded provider responses, one per review task, given back as they were recorded. A task with no
    recording is answered as unavailable: a missing answer is never an empty one."""
    adapter_id = 'replay-v1'
    family = 'replay'

    def __init__(self, responses):
        self.responses = dict(responses)
        self.requests = []

    def review(self, request):
        self.requests.append(request)
        if request['task']['id'] not in self.responses:
            return Answer('unavailable', detail='no response was recorded for this task')
        return final_content(self.responses[request['task']['id']])


class GeminiAdapter:
    """Real provider adapter for Google Gemini generateContent REST API (TK-MOD-003, TK-MOD-008, #22).

    Uses native structured output (`responseMimeType: application/json`, `responseJsonSchema`) without
    forced tool calling (`TK-MOD-008`). Credentials come from the control zone / environment, never from
    the project under test.
    """
    adapter_id = 'gemini-rest-v1'
    family = 'gemini'
    repository_access = 'none'

    def __init__(self, model_id='gemini-3-flash-preview', *, api_key=None, endpoint=None, timeout=60.0):
        self.model_id = model_id
        self._api_key = api_key if api_key is not None else os.environ.get('GEMINI_API_KEY', '')
        self.endpoint = endpoint or f'https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent'
        self.timeout = timeout

    def _build_payload(self, request):
        prompt = (
            f"{request['prompt']}\n\n"
            f"Checklist:\n{json.dumps(request['checklist'], ensure_ascii=False)}\n\n"
            f"Slice:\n{json.dumps(request['slice'], ensure_ascii=False)}"
        )
        return {
            'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
            'generationConfig': {
                'maxOutputTokens': request['max_output_tokens'],
                'responseMimeType': 'application/json',
                'responseJsonSchema': request['output_format'],
            },
        }

    def encode_request(self, request):
        """The same complete wire payload is bounded before reservation and sent by review()."""
        return json.dumps(self._build_payload(request)).encode('utf-8')

    @staticmethod
    def parse_provider_response(body):
        """Translate a Gemini generateContent JSON response into an Answer (TK-MOD-004, TK-MOD-006)."""
        if not isinstance(body, dict):
            return Answer('format_error', detail='provider body is not a JSON object')
        candidates = body.get('candidates')
        if not isinstance(candidates, list) or not candidates:
            feedback = body.get('promptFeedback') or {}
            if feedback.get('blockReason'):
                return Answer('refusal', detail=f"prompt blocked: {feedback['blockReason']}")
            return Answer('empty', detail='provider returned no candidates')
        cand = candidates[0]
        finish = cand.get('finishReason')
        if finish in ('SAFETY', 'RECITATION', 'BLOCKLIST', 'PROHIBITED_CONTENT', 'SPII'):
            return Answer('refusal', detail=f'finishReason={finish}')
        parts = (cand.get('content') or {}).get('parts') or []
        text = ''.join(p.get('text', '') for p in parts if isinstance(p, dict) and not p.get('thought'))
        if finish == 'MAX_TOKENS':
            return Answer('truncated', detail='response stopped at MAX_TOKENS')
        if not text.strip():
            return Answer('empty', detail='provider response contained no text')
        return Answer('answered', text)

    @staticmethod
    def _usage(body):
        """TK-BUD-001: account only for complete, consistent standard-tier text usage."""
        usage = body.get('usageMetadata') if isinstance(body, dict) else None
        if not isinstance(usage, dict) or usage.get('serviceTier', 'standard') != 'standard':
            return None
        prompt = usage.get('promptTokenCount')
        total = usage.get('totalTokenCount')
        cached = usage.get('cachedContentTokenCount', 0)
        response = usage.get('candidatesTokenCount', 0)
        thoughts = usage.get('thoughtsTokenCount', 0)
        if (not all(type(n) is int and n >= 0 for n in (prompt, total, cached, response, thoughts))
                or cached > prompt or total != prompt + response + thoughts):
            return None
        return prompt, cached, response + thoughts

    def review(self, request):
        if not self._api_key:
            return Answer('unavailable', detail='model capability check failed: GEMINI_API_KEY is not configured in the control zone', dispatched=False, usage=(0, 0, 0))
        payload = self.encode_request(request)
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={'Content-Type': 'application/json', 'x-goog-api-key': self._api_key},
            method='POST',
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode('utf-8'))
            return replace(self.parse_provider_response(body), usage=self._usage(body))
        except urllib.error.HTTPError as e:
            with e:
                if e.code == 429:
                    return Answer('rate_limited', detail='HTTP 429 from provider')
                if e.code == 400:
                    return Answer('format_error', detail='HTTP 400: unsupported parameter or invalid request')
                return Answer('unavailable', detail=f'HTTP {e.code} from provider')
        except TimeoutError:
            return Answer('timeout', detail='provider request timed out')
        except (urllib.error.URLError, ValueError, OSError) as e:
            return Answer('unavailable', detail=f'provider error: {type(e).__name__}')
