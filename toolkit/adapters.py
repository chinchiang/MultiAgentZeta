"""Model adapters (TK-MOD-003, TK-MOD-004, TK-MOD-006): the one seam between the toolkit and a model.

Interface of an adapter:
  adapter_id, family         what it is and which model family it speaks to
  review(request) -> Answer  the model's answer to one review task
  probe() -> dict            〈定義：模型審查的最小路徑〉 執行前能力檢查 (TK-MOD-011): whether the account can be
                             used, the model exists and structured output is supported, each True, False or None
                             (not learned), and 'usage' as review() reports it, or None; ProbeUndetermined when
                             the provider gave no clear answer
  probe_bounds() -> (input tokens, output tokens)   the most a probe can use, for the reservation before it

An Answer is either the final content of the response, as text, or the reason there is none. The adapter takes
the final content out of the provider's response by the type of the response; what the text means is checked
afterwards against the toolkit's own format, which no adapter relaxes (TK-MOD-003).

Replay supplies recorded responses for tests. GeminiAdapter sends a bounded structured-output request.
"""
from dataclasses import dataclass, replace
import http.client
import json
import os
import urllib.error
import urllib.request

from toolkit import transport

# TK-MOD-006: what a worker can come back with besides an answer. None of them is "nothing found".
FAILURES = ('refusal', 'empty', 'truncated', 'rate_limited', 'timeout', 'unavailable', 'format_error')


class ProbeUndetermined(Exception):
    """The capability probe got no clear answer (rate limit, timeout, server error, no final content): nothing is
    learned from it, and a model that could not be checked is not dispatched to (TK-MOD-011)."""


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

    def probe(self):
        """Recorded responses need no account and no model: nothing is sent and nothing is spent."""
        return {'account_available': True, 'model_exists': True, 'structured_output': True, 'usage': (0, 0, 0)}

    def probe_bounds(self):
        return 0, 0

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

    def __init__(self, model_id='gemini-3-flash-preview', *, api_key=None, endpoint=None, timeout=60.0, opener=None):
        self.model_id = model_id
        self._api_key = api_key if api_key is not None else os.environ.get('GEMINI_API_KEY', '')
        self.endpoint = endpoint or f'https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent'
        self.timeout = timeout  # the whole of one request, from the connection to its last byte (〈定義：執行限制的執行〉)
        self._opener = opener  # opener(request, timeout) -> a context manager of the response; transport.exchange

    def _exchange(self, req):
        """The response to req within self.timeout altogether. transport.exchange is looked up at each call, so
        that a test can stand in for the network without an adapter of its own."""
        return (self._opener or transport.exchange)(req, self.timeout)

    def credential_tag(self, salt):
        """What this adapter's credential is known by in the control zone's capability verification record
        (TK-MOD-011): a hash keyed with the project's salt, never the credential. None without a credential."""
        from toolkit import capability_record
        return capability_record.credential_tag(salt, self._api_key)

    def _build_payload(self, request):
        parts = [f"{request['prompt']}\n\n"]
        if request.get('requirements'):
            parts.append(f"Requirements:\n{json.dumps(request['requirements'], ensure_ascii=False)}\n\n")
        parts.append(f"Checklist:\n{json.dumps(request['checklist'], ensure_ascii=False)}\n\n")
        parts.append(f"Slice:\n{json.dumps(request['slice'], ensure_ascii=False)}")
        prompt = ''.join(parts)
        return {
            'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
            'generationConfig': {
                'maxOutputTokens': request['max_output_tokens'],
                'responseMimeType': 'application/json',
                'responseJsonSchema': request['output_format'],
            },
        }

    # TK-MOD-011: the probe holds nothing of the project under test. The output bound leaves room for a model
    # that thinks before it answers; the reservation before the probe is made from these bounds.
    PROBE_MAX_OUTPUT = 1024
    PROBE_PAYLOAD = {
        'contents': [{'role': 'user', 'parts': [{'text': 'Reply with the JSON object {"ok": true}.'}]}],
        'generationConfig': {
            'maxOutputTokens': PROBE_MAX_OUTPUT,
            'responseMimeType': 'application/json',
            'responseJsonSchema': {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}, 'required': ['ok']},
        },
    }

    def probe_bounds(self):
        """Each byte of the request is at most one input token (as the review reservation reckons it)."""
        return len(json.dumps(self.PROBE_PAYLOAD).encode('utf-8')), self.PROBE_MAX_OUTPUT

    def probe(self):
        """One minimal structured-output request (TK-MOD-011). Account, model and structured output are told
        apart by how the provider answers; an answer that settles none of them raises ProbeUndetermined.
        The reading of the provider's status codes follows its documentation and is not verified against the
        live endpoint here."""
        unknown = {'account_available': None, 'model_exists': None, 'structured_output': None, 'usage': None}
        if not self._api_key:  # nothing is sent, so nothing is spent
            return {**unknown, 'account_available': False, 'usage': (0, 0, 0)}
        req = urllib.request.Request(
            self.endpoint, data=json.dumps(self.PROBE_PAYLOAD).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'x-goog-api-key': self._api_key}, method='POST')
        try:
            with self._exchange(req) as resp:
                raw = transport.read_bounded(resp)
            body = json.loads(raw.decode('utf-8'))
        except urllib.error.HTTPError as e:
            with e:
                try:
                    said = e.read(4096).decode('utf-8', 'replace')
                except (OSError, http.client.HTTPException):
                    said = ''
                if e.code in (401, 403) or (e.code == 400 and 'API_KEY_INVALID' in said):
                    return {**unknown, 'account_available': False}
                if e.code == 404:
                    return {**unknown, 'model_exists': False}
                if e.code == 400:  # the request itself was refused: the structured-output parameters
                    return {**unknown, 'structured_output': False}
                raise ProbeUndetermined(f'HTTP {e.code} from provider') from None
        except TimeoutError:
            raise ProbeUndetermined('provider request timed out') from None
        except (urllib.error.URLError, http.client.HTTPException, ValueError, OSError, RecursionError) as e:
            # RecursionError: a body nested too deeply to read is no ValueError (#163); nothing was learned from it
            raise ProbeUndetermined(f'provider error: {type(e).__name__}') from None
        answer = self.parse_provider_response(body)
        if answer.outcome != 'answered':
            raise ProbeUndetermined(f'the probe got no final content: {answer.outcome}')
        try:
            parsed = json.loads(answer.content)
            structured = isinstance(parsed, dict) and parsed.get('ok') is True
        except (ValueError, RecursionError):
            structured = False
        return {'account_available': True, 'model_exists': True, 'structured_output': structured,
                'usage': self._usage(body)}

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
            feedback = body.get('promptFeedback')
            if isinstance(feedback, dict) and feedback.get('blockReason'):
                return Answer('refusal', detail=f"prompt blocked: {feedback['blockReason']}")
            return Answer('empty', detail='provider returned no candidates')
        # a body of an unexpected shape is a format error of the provider, never an exception (TK-MOD-006)
        cand = candidates[0]
        if not isinstance(cand, dict):
            return Answer('format_error', detail='provider candidate is not a JSON object')
        finish = cand.get('finishReason')
        if finish in ('SAFETY', 'RECITATION', 'BLOCKLIST', 'PROHIBITED_CONTENT', 'SPII'):
            return Answer('refusal', detail=f'finishReason={finish}')
        content = cand.get('content') or {}
        parts = content.get('parts') if isinstance(content, dict) else None
        parts = parts or []
        if not isinstance(content, dict) or not isinstance(parts, list):
            return Answer('format_error', detail='provider candidate content is not of the documented shape')
        if not all(isinstance(p.get('text', ''), str) for p in parts if isinstance(p, dict)):
            return Answer('format_error', detail='provider candidate text is not a string')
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
        if not isinstance(usage, dict):
            return None
        tier = usage.get('serviceTier', 'standard')
        if not isinstance(tier, str) or tier.lower() != 'standard':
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
            with self._exchange(req) as resp:
                raw = transport.read_bounded(resp)
            body = json.loads(raw.decode('utf-8'))
            return replace(self.parse_provider_response(body), usage=self._usage(body))
        except urllib.error.HTTPError as e:
            with e:
                if e.code == 429:
                    return Answer('rate_limited', detail='HTTP 429 from provider')
                if e.code == 400:
                    try:
                        said = e.read(4096).decode('utf-8', 'replace').strip()
                    except (OSError, http.client.HTTPException):
                        said = ''
                    detail = f'HTTP 400: {said}' if said else 'HTTP 400: unsupported parameter or invalid request'
                    return Answer('format_error', detail=detail)
                return Answer('unavailable', detail=f'HTTP {e.code} from provider')
        except TimeoutError:
            return Answer('timeout', detail='provider request timed out')
        except http.client.IncompleteRead:  # TK-MOD-006: the connection ended before the whole response arrived
            return Answer('truncated', detail='stream interrupted before the response was complete')
        except RecursionError:  # TK-MOD-006: a body nested too deeply to read is an answer in no usable format
            return Answer('format_error', detail='provider body is nested too deeply to read')
        except (urllib.error.URLError, http.client.HTTPException, ValueError, OSError) as e:
            return Answer('unavailable', detail=f'provider error: {type(e).__name__}')
