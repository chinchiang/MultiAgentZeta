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

Replay supplies recorded responses for tests. GeminiAdapter, OpenAIAdapter and ClaudeAdapter each send a bounded
structured-output request.
"""
from dataclasses import dataclass, replace
import http.client
import json
import os
import re
import urllib.error
import urllib.request

from toolkit import transport

# TK-MOD-006: what a worker can come back with besides an answer. None of them is "nothing found".
FAILURES = ('refusal', 'empty', 'truncated', 'rate_limited', 'timeout', 'unavailable', 'format_error', 'model_mismatch')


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
    model: str | None = None  # the model the response says answered it (#222); None when it says none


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


# TK-MOD-007 (〈定義：模型審查的最小路徑〉 應答模型, #223): what may follow the registered model id in the name of the
# model that answered: a date, or a numeric version with or without a v, in ASCII digits ([0-9], not \d, which takes
# any script's digits). A longer name of the same family (gpt-6.1-sol-mini) is another model.
ANSWERING_SUFFIX = r'(?:-[0-9]{4}-[0-9]{2}-[0-9]{2}|-v?[0-9]+(?:\.[0-9]+)*)?'

# Bytes of an HTTP error body that are read: set by policy; it only has to tell refusals apart (#214).
ERROR_BODY_LIMIT = 4096

class _RestAdapter:
    """What the real provider adapters share: one bounded HTTPS request per call, the capability probe and the
    mapping of transport failures to the outcomes of TK-MOD-006. A provider adapter supplies its credential
    variable (KEY_ENV), _headers(), _build_payload(request), probe_payload(), parse_provider_response(body),
    _usage(body) and _probe_refusal(code, said), the meaning of a refused probe.
    Credentials come from the control zone / environment, never from the project under test."""
    repository_access = 'none'
    KEY_ENV = ''
    PROBE_MAX_OUTPUT = 1024
    MODEL_FIELD = 'model'  # where the response names the model that answered it (#222)
    TAKES_REFUSED_KEYWORDS = False  # #227: whether it takes out what its entry's structured_output.refused_keywords lists
    refused_keywords = frozenset()

    def __init__(self, model_id, *, api_key=None, endpoint, timeout=60.0, opener=None):
        self.model_id = model_id
        self._api_key = api_key if api_key is not None else os.environ.get(self.KEY_ENV, '')
        self.endpoint = endpoint
        self.timeout = timeout  # the whole of one request, from the connection to its last byte (〈定義：執行限制的執行〉)
        self._opener = opener  # opener(request, timeout) -> a context manager of the response; transport.exchange

    def _exchange(self, req):
        """The response to req within self.timeout altogether. transport.exchange is looked up at each call, so
        that a test can stand in for the network without an adapter of its own."""
        return (self._opener or transport.exchange)(req, self.timeout)

    def _request(self, data):
        return urllib.request.Request(self.endpoint, data=data, headers=self._headers(), method='POST')

    @staticmethod
    def _error_body(error):
        """The start of what the provider said with an HTTP error (at most ERROR_BODY_LIMIT bytes, as text), or ''
        when it cannot be read: what it says is read to tell refusals apart, never trusted further. It is read
        before anything is masked, so a body the limit cuts loses its last word, which the cut may have split, and
        says it was cut: a secret across the limit keeps no part of itself too short for a rule to find (#214)."""
        try:
            raw = error.read(ERROR_BODY_LIMIT + 1)
        except (OSError, http.client.HTTPException):
            return ''
        text = raw[:ERROR_BODY_LIMIT].decode('utf-8', 'replace')
        if len(raw) <= ERROR_BODY_LIMIT:
            return text
        whole = text if text[-1:].isspace() else text[:max(text.rfind(c) for c in ' \t\r\n') + 1]
        whole = whole.rstrip()
        return whole + ' [cut]' if whole else ''

    def credential_tag(self, salt):
        """What this adapter's credential is known by in the control zone's capability verification record
        (TK-MOD-011): a hash keyed with the project's salt, never the credential. None without a credential."""
        from toolkit import capability_record
        return capability_record.credential_tag(salt, self._api_key)

    def probe_bounds(self):
        """Each byte of the request is at most one input token (as the review reservation reckons it)."""
        return len(json.dumps(self.probe_payload()).encode('utf-8')), self.PROBE_MAX_OUTPUT

    def probe(self):
        """One minimal structured-output request (TK-MOD-011). Account, model and structured output are told
        apart by how the provider answers; an answer that settles none of them raises ProbeUndetermined.
        The reading of the provider's status codes follows its documentation (_probe_refusal)."""
        unknown = {'account_available': None, 'model_exists': None, 'structured_output': None, 'usage': None}
        if not self._api_key:  # nothing is sent, so nothing is spent
            return {**unknown, 'account_available': False, 'usage': (0, 0, 0)}
        try:
            with self._exchange(self._request(json.dumps(self.probe_payload()).encode('utf-8'))) as resp:
                raw = transport.read_bounded(resp)
            body = transport.loads_bounded(raw)  # nested too deeply: RecursionError on every stack
        except urllib.error.HTTPError as e:
            with e:
                refused = self._probe_refusal(e.code, self._error_body(e))
                if refused is None:
                    raise ProbeUndetermined(f'HTTP {e.code} from provider') from None
                return {**unknown, refused: False}
        except TimeoutError:
            raise ProbeUndetermined('provider request timed out') from None
        except (urllib.error.URLError, http.client.HTTPException, ValueError, OSError, RecursionError) as e:
            # RecursionError: a body nested too deeply to read is no ValueError (#163); nothing was learned from it
            raise ProbeUndetermined(f'provider error: {type(e).__name__}') from None
        answer = self.parse_provider_response(body)
        if answer.outcome != 'answered':
            raise ProbeUndetermined(f'the probe got no final content: {answer.outcome}')
        try:
            parsed = transport.loads_bounded(answer.content)
            structured = isinstance(parsed, dict) and parsed.get('ok') is True
        except (ValueError, RecursionError):
            structured = False
        return {'account_available': True, 'model_exists': True, 'structured_output': structured,
                'usage': self._usage(body)}

    def encode_request(self, request):
        """The same complete wire payload is bounded before reservation and sent by review()."""
        return json.dumps(self._build_payload(request)).encode('utf-8')

    def _confirmed(self, answer, body):
        """answer, unless the response does not confirm it came from this adapter's model (#222, TK-MOD-007): a
        provider or its proxy may hand the request to another model, whose answer is none of the registered one's.
        A name confirms it when it is the model id, or the model id and a date or version (ANSWERING_SUFFIX).
        Every response that was read is checked, whatever it came to (〈定義：模型審查的最小路徑〉 應答模型)."""
        model = body.get(self.MODEL_FIELD) if isinstance(body, dict) else None
        named = isinstance(model, str) and model
        if named and re.fullmatch(re.escape(self.model_id) + ANSWERING_SUFFIX, model):
            return replace(answer, model=model)
        # whatever the response came to, it is said too; the registered model first, before a long name is cut
        who = f'answered by {model}' if named else 'the response names no model'
        return Answer('model_mismatch', detail=f'{self.model_id} was asked for; {who} (the response: {answer.outcome})',
                      usage=answer.usage, model=model if named else None)

    def review(self, request):
        if not self._api_key:
            return Answer('unavailable', detail=f'model capability check failed: {self.KEY_ENV} is not configured '
                                                f'in the control zone', dispatched=False, usage=(0, 0, 0))
        try:
            with self._exchange(self._request(self.encode_request(request))) as resp:
                raw = transport.read_bounded(resp)
            body = transport.loads_bounded(raw)  # nested too deeply: RecursionError on every stack
            return self._confirmed(replace(self.parse_provider_response(body), usage=self._usage(body)), body)
        except urllib.error.HTTPError as e:
            with e:
                if e.code == 429:
                    return Answer('rate_limited', detail='HTTP 429 from provider')
                if e.code == 400:
                    said = self._error_body(e).strip()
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


def without_keywords(schema, refused, also=lambda key, value: False):
    """The schema without the keywords a provider refuses (and those `also` picks out), at every depth. The keys of
    `properties` are names, not keywords; enum, const, default and required hold values, not schemas. Leaving a
    constraint out only widens what the provider is guided to: the answer is checked against the whole internal
    format afterwards, which no adapter relaxes (TK-MOD-003)."""
    if isinstance(schema, list):
        return [without_keywords(s, refused, also) for s in schema]
    if not isinstance(schema, dict):
        return schema
    kept = {}
    for key, value in schema.items():
        if key in refused or also(key, value):
            continue
        if key == 'properties' and isinstance(value, dict):
            kept[key] = {name: without_keywords(prop, refused, also) for name, prop in value.items()}
        elif key in ('enum', 'const', 'default', 'required'):
            kept[key] = value
        else:
            kept[key] = without_keywords(value, refused, also)
    return kept


def _prompt_text(request):
    parts = [f"{request['prompt']}\n\n"]
    if request.get('requirements'):
        parts.append(f"Requirements:\n{json.dumps(request['requirements'], ensure_ascii=False)}\n\n")
    parts.append(f"Checklist:\n{json.dumps(request['checklist'], ensure_ascii=False)}\n\n")
    parts.append(f"Slice:\n{json.dumps(request['slice'], ensure_ascii=False)}")
    return ''.join(parts)


_PROBE_PROMPT = 'Reply with the JSON object {"ok": true}.'
_PROBE_SCHEMA = {'type': 'object', 'properties': {'ok': {'type': 'boolean'}}, 'required': ['ok']}


class GeminiAdapter(_RestAdapter):
    """Real provider adapter for Google Gemini generateContent REST API (TK-MOD-003, TK-MOD-008, #22).

    Uses native structured output (`responseMimeType: application/json`, `responseJsonSchema`) without
    forced tool calling (`TK-MOD-008`).
    """
    adapter_id = 'gemini-rest-v1'
    family = 'gemini'
    MODEL_FIELD = 'modelVersion'  # generateContent's name for the model that answered
    KEY_ENV = 'GEMINI_API_KEY'

    def __init__(self, model_id='gemini-3-flash-preview', *, api_key=None, endpoint=None, timeout=60.0, opener=None):
        super().__init__(model_id, api_key=api_key, timeout=timeout, opener=opener, endpoint=endpoint
                         or f'https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent')

    def _headers(self):
        return {'Content-Type': 'application/json', 'x-goog-api-key': self._api_key}

    def _build_payload(self, request):
        return {
            'contents': [{'role': 'user', 'parts': [{'text': _prompt_text(request)}]}],
            'generationConfig': {
                'maxOutputTokens': request['max_output_tokens'],
                'responseMimeType': 'application/json',
                'responseJsonSchema': request['output_format'],
            },
        }

    def probe_payload(self):
        """TK-MOD-011: the probe holds nothing of the project under test. The output bound leaves room for a model
        that thinks before it answers; the reservation before the probe is made from it (probe_bounds)."""
        return {
            'contents': [{'role': 'user', 'parts': [{'text': _PROBE_PROMPT}]}],
            'generationConfig': {
                'maxOutputTokens': self.PROBE_MAX_OUTPUT,
                'responseMimeType': 'application/json',
                'responseJsonSchema': _PROBE_SCHEMA,
            },
        }

    @staticmethod
    def _probe_refusal(code, said):
        """Which of the three checks a refused probe settles as False, or None when it settles none."""
        if code in (401, 403) or (code == 400 and 'API_KEY_INVALID' in said):
            return 'account_available'
        if code == 404:
            return 'model_exists'
        if code == 400:  # the request itself was refused: the structured-output parameters
            return 'structured_output'
        return None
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


# 〈定義：模型審查的最小路徑〉 供應商轉換 (TK-MOD-003, #228). OpenAI Structured Outputs, strict mode (read 2026-12-27,
# design notes §4.1 [R66]): every property is required and
# every object has additionalProperties false; allOf, not, dependentRequired, dependentSchemas, if, then and else
# return an error. uniqueItems, $schema and $id are not among the keywords listed as supported, and are left out too.
STRICT_REFUSED = frozenset({'allOf', 'not', 'dependentRequired', 'dependentSchemas', 'if', 'then', 'else',
                            'uniqueItems', '$schema', '$id'})


def _accepts_null(schema):
    """Whether a schema lets a value be null: an empty schema, a type or enum that names null, a const null, or an
    anyOf with a branch that does. Any other schema is taken not to, which at worst makes it nullable twice."""
    if schema is True or schema == {}:
        return True
    if not isinstance(schema, dict):
        return False
    if 'const' in schema:
        return schema['const'] is None
    if 'enum' in schema and None not in schema['enum']:
        return False
    kind = schema.get('type')
    if kind is not None:
        return kind == 'null' or (isinstance(kind, list) and 'null' in kind)
    if 'enum' in schema:
        return True
    return isinstance(schema.get('anyOf'), list) and any(_accepts_null(s) for s in schema['anyOf'])


def _nullable(schema):
    """The schema, also letting a value be null: null added to its type (and to its enum, when it has one), or to
    its enum, or else the schema as one branch of an anyOf with null."""
    if 'type' in schema:
        kinds = schema['type'] if isinstance(schema['type'], list) else [schema['type']]
        out = {**schema, 'type': kinds if 'null' in kinds else [*kinds, 'null']}
        if 'enum' in schema and None not in schema['enum']:
            out['enum'] = [*schema['enum'], None]
        return out
    if 'enum' in schema:
        return {**schema, 'enum': [*schema['enum'], *(() if None in schema['enum'] else (None,))]}
    return {'anyOf': [schema, {'type': 'null'}]}


def strict_schema(schema):
    """The schema in OpenAI's strict subset (#228, TK-MOD-003): without the keywords of STRICT_REFUSED; every
    property of every object required and every object closed to other properties; and a property that was optional
    and took no null now takes one, which stands for its absence (without_added_nulls takes it out of the answer).
    This is the OpenAI adapter's conversion, not a format common to every provider. Leaving a constraint out only
    widens what the provider is guided to: the answer is checked against the whole internal format afterwards."""
    def walk(node):
        if isinstance(node, list):
            return [walk(s) for s in node]
        if not isinstance(node, dict):
            return node
        out = {}
        for key, value in node.items():
            if key == 'properties' and isinstance(value, dict):
                out[key] = {name: walk(prop) for name, prop in value.items()}
            elif key in ('enum', 'const', 'default', 'required'):
                out[key] = value
            else:
                out[key] = walk(value)
        if isinstance(out.get('properties'), dict):
            required = set(node.get('required', ()))
            out['properties'] = {name: prop if name in required or _accepts_null(node['properties'][name])
                                 else _nullable(prop) for name, prop in out['properties'].items()}
            out['required'] = list(out['properties'])
            out['additionalProperties'] = False
        elif out.get('type') == 'object':
            out['additionalProperties'] = False
        return out
    return walk(without_keywords(schema, STRICT_REFUSED))


def without_added_nulls(value, schema, taken):
    """value without the nulls strict_schema let in (#228): a null in a property that the internal schema leaves
    optional and that takes no null there stands for the property's absence, and is taken out; its path is added
    to `taken`. A null the internal format takes (cwe_id, a location's symbol) stays, and so does every other
    value, which the internal format then checks as it stands (TK-MOD-003)."""
    def walk(node, sub, path):
        if isinstance(node, list) and isinstance(sub, dict) and isinstance(sub.get('items'), dict):
            return [walk(v, sub['items'], (*path, i)) for i, v in enumerate(node)]
        if isinstance(node, dict) and isinstance(sub, dict) and isinstance(sub.get('properties'), dict):
            props, required = sub['properties'], set(sub.get('required', ()))
            kept = {}
            for key, v in node.items():
                if key in props and v is None and key not in required and not _accepts_null(props[key]):
                    taken.append((*path, key))
                    continue
                kept[key] = walk(v, props[key], (*path, key)) if key in props else v
            return kept
        return node
    return walk(value, schema, ())


class OpenAIAdapter(_RestAdapter):
    """Real provider adapter for the OpenAI Responses API (TK-MOD-003, TK-MOD-008; design notes §4.1).

    Structured output is `text.format` of type `json_schema` without forced tool calling (TK-MOD-008), sent with
    `strict: true` in the strict subset (strict_schema, #228): with `strict: false` the format only guided the model,
    and gpt-6.2-sol left out a required field or gave one line number for two in every candidate. The nulls the
    subset lets into a field the internal format leaves optional are taken out of the answer (without_added_nulls)
    before it is checked against the whole internal format, which no adapter relaxes (TK-MOD-003). `store: false`
    keeps the response from being stored for later retrieval; `service_tier: default` keeps the request at the
    registered standard rates.
    """
    adapter_id = 'openai-responses-v1'
    family = 'openai'
    KEY_ENV = 'OPENAI_API_KEY'

    def __init__(self, model_id='gpt-6.1-sol', *, api_key=None, endpoint=None, timeout=60.0, opener=None):
        super().__init__(model_id, api_key=api_key, timeout=timeout, opener=opener,
                         endpoint=endpoint or 'https://api.openai.com/v1/responses')

    def _headers(self):
        return {'Content-Type': 'application/json', 'Authorization': f'Bearer {self._api_key}'}

    def _payload(self, text, max_output_tokens, schema_name, schema):
        return {
            'model': self.model_id,
            'input': [{'role': 'user', 'content': [{'type': 'input_text', 'text': text}]}],
            'max_output_tokens': max_output_tokens,
            'store': False,
            'service_tier': 'default',
            'text': {'format': {'type': 'json_schema', 'name': schema_name, 'schema': strict_schema(schema),
                                'strict': True}},
        }

    def _build_payload(self, request):
        return self._payload(_prompt_text(request), request['max_output_tokens'], 'review_output',
                             request['output_format'])

    def probe_payload(self):
        """TK-MOD-011: nothing of the project under test; the model is part of the payload."""
        return self._payload(_PROBE_PROMPT, self.PROBE_MAX_OUTPUT, 'probe', _PROBE_SCHEMA)

    @staticmethod
    def _probe_refusal(code, said):
        """Which of the three checks a refused probe settles as False, or None when it settles none."""
        if code in (401, 403):
            return 'account_available'
        if code == 404 or (code == 400 and 'model_not_found' in said):
            return 'model_exists'
        if code == 400:  # the request itself was refused: the structured-output parameters
            return 'structured_output'
        return None

    def review(self, request):
        """The answer, with the nulls the strict subset let in taken out before the internal format checks it
        (without_added_nulls; 〈定義：模型審查的最小路徑〉 供應商轉換, TK-MOD-003, #228). An answer that is not JSON
        (or nested deeper than transport.loads_bounded reads), or that has none of those nulls, is given back as the
        provider wrote it, and the internal format judges it as it stands."""
        answer = super().review(request)
        if answer.outcome != 'answered':
            return answer
        try:
            parsed = transport.loads_bounded(answer.content)
        except (ValueError, RecursionError):  # not JSON: the internal format says so (TK-MOD-003)
            return answer
        taken = []
        restored = without_added_nulls(parsed, request['output_format'], taken)
        if not taken:
            return answer
        # read by loads_bounded, so at most its 900 levels deep: json.dumps writes that back on every stack
        return replace(answer, content=json.dumps(restored, ensure_ascii=False))

    @staticmethod
    def parse_provider_response(body):
        """Translate a Responses API JSON response into an Answer (TK-MOD-004, TK-MOD-006): the text of the
        `output_text` parts of the `message` items; reasoning items are left out."""
        if not isinstance(body, dict):
            return Answer('format_error', detail='provider body is not a JSON object')
        status = body.get('status')
        if status == 'incomplete':
            details = body.get('incomplete_details')
            reason = details.get('reason') if isinstance(details, dict) else None
            if reason == 'content_filter':
                return Answer('refusal', detail='incomplete: content_filter')
            if reason == 'max_output_tokens':  # TK-MOD-006 截斷: stopped at the output limit
                return Answer('truncated', detail='incomplete: max_output_tokens')
            # any other reason, or none: the provider did not finish, and did not say it was the output limit
            return Answer('unavailable', detail=f'the provider reported the response incomplete: {reason!r}')
        if status == 'failed':
            return Answer('unavailable', detail='the provider reported the response as failed')
        if status != 'completed':
            return Answer('format_error', detail=f'provider response status is {status!r}, not completed')
        output = body.get('output')
        if not isinstance(output, list) or not all(isinstance(i, dict) for i in output):
            return Answer('format_error', detail='provider output is not of the documented shape')
        texts = []
        for item in output:
            if item.get('type') != 'message':
                continue
            content = item.get('content')
            if not isinstance(content, list) or not all(isinstance(c, dict) for c in content):
                return Answer('format_error', detail='provider message content is not of the documented shape')
            for part in content:
                if part.get('type') == 'refusal':
                    return Answer('refusal', detail='the model declined to answer')
                if part.get('type') == 'output_text':
                    if not isinstance(part.get('text'), str):
                        return Answer('format_error', detail='provider output text is not a string')
                    texts.append(part['text'])
        text = ''.join(texts)
        if not text.strip():
            return Answer('empty', detail='provider response contained no text')
        return Answer('answered', text)

    @staticmethod
    def _usage(body):
        """TK-BUD-001: account only for complete, consistent default-tier text usage. Cache writes have a rate of
        their own that the registry does not hold, so a response with any is left uncertain."""
        usage = body.get('usage') if isinstance(body, dict) else None
        if not isinstance(usage, dict) or body.get('service_tier', 'default') != 'default':
            return None
        prompt, output, total = usage.get('input_tokens'), usage.get('output_tokens'), usage.get('total_tokens')
        details = usage.get('input_tokens_details', {})
        if not isinstance(details, dict):
            return None
        cached, written = details.get('cached_tokens', 0), details.get('cache_write_tokens', 0)
        if (not all(type(n) is int and n >= 0 for n in (prompt, output, total, cached, written))
                or written or cached > prompt or total != prompt + output):
            return None
        return prompt, cached, output  # output_tokens includes the reasoning tokens


class ClaudeAdapter(_RestAdapter):
    """Real provider adapter for the Claude Messages API (#205; TK-MOD-003, TK-MOD-008; design notes §4.1).

    Structured output is `output_config.format` of type `json_schema`, without tools or forced tool calling
    (TK-MOD-008). No sampling parameters and no `thinking` are sent: the model thinks adaptively by default, and
    thinking blocks are no part of the answer (TK-MOD-004).
    """
    adapter_id = 'anthropic-messages-v1'
    family = 'claude'
    KEY_ENV = 'ANTHROPIC_API_KEY'

    def __init__(self, model_id='claude-sonnet-5-5', *, api_key=None, endpoint=None, timeout=60.0, opener=None):
        super().__init__(model_id, api_key=api_key, timeout=timeout, opener=opener,
                         endpoint=endpoint or 'https://api.anthropic.com/v1/messages')

    # Structured outputs schema rules (checked 2026-12-20): numerical and string constraints, array constraints but
    # a minItems of 0 or 1, return a 400. if/then and the $schema/$id identifiers are not listed as supported and are
    # left out too. Leaving a constraint out only widens what the provider is guided to; the answer is then checked
    # against the whole internal format, which no adapter relaxes (TK-MOD-003).
    _REFUSED_KEYWORDS = frozenset({'minLength', 'maxLength', 'minimum', 'maximum', 'exclusiveMinimum',
                                   'exclusiveMaximum', 'multipleOf', 'maxItems', 'uniqueItems', 'if', 'then', 'else',
                                   '$schema', '$id'})

    @classmethod
    def _supported(cls, schema):
        """The schema without the keywords the provider refuses, and without a minItems other than 0 or 1."""
        return without_keywords(schema, cls._REFUSED_KEYWORDS, lambda key, value: key == 'minItems' and value not in (0, 1))

    def _payload(self, text, max_tokens, schema):
        return {
            'model': self.model_id,
            'max_tokens': max_tokens,
            'messages': [{'role': 'user', 'content': text}],
            'output_config': {'format': {'type': 'json_schema', 'schema': self._supported(schema)}},
        }

    def _headers(self):
        # the API version of the examples in the structured outputs documentation (design notes [R25])
        return {'Content-Type': 'application/json', 'x-api-key': self._api_key, 'anthropic-version': '2026-10-21'}

    def _build_payload(self, request):
        return self._payload(_prompt_text(request), request['max_output_tokens'], request['output_format'])

    def probe_payload(self):
        """TK-MOD-011: nothing of the project under test; the model is part of the payload. The output bound
        leaves room for the model's thinking before it answers."""
        return self._payload(_PROBE_PROMPT, self.PROBE_MAX_OUTPUT, _PROBE_SCHEMA)

    @staticmethod
    def _probe_refusal(code, said):
        """Which of the three checks a refused probe settles as False, or None when it settles none. A 429 is
        also a monthly spend limit, so it settles none."""
        if code in (401, 403):
            return 'account_available'
        if code == 404:  # not_found_error: the model is not found or not available to the organization
            return 'model_exists'
        if code == 400:  # the request itself was refused: the structured-output parameters
            return 'structured_output'
        return None

    @staticmethod
    def parse_provider_response(body):
        """Translate a Messages API JSON response into an Answer (TK-MOD-004, TK-MOD-006): the text of the `text`
        blocks; thinking blocks are left out. stop_reason says how it ended: a request with no tools, server tools
        or stop sequences ends in end_turn (an answer), refusal or max_tokens (cut off, whatever text there is);
        any other stop reason is not the documented shape of its response."""
        if not isinstance(body, dict):
            return Answer('format_error', detail='provider body is not a JSON object')
        content = body.get('content')
        if not isinstance(content, list) or not all(isinstance(b, dict) and isinstance(b.get('type'), str)
                                                    for b in content):
            return Answer('format_error', detail='provider content is not of the documented shape')
        if not all(isinstance(b.get('text'), str) for b in content if b['type'] == 'text'):
            return Answer('format_error', detail='provider text block is not a string')
        stop = body.get('stop_reason')
        if stop == 'refusal':
            details = body.get('stop_details')
            category = details.get('category') if isinstance(details, dict) else None
            return Answer('refusal', detail=f'the model declined to answer (category {category!r})')
        if stop == 'max_tokens':
            return Answer('truncated', detail='the response stopped at max_tokens')
        if stop != 'end_turn':
            return Answer('format_error', detail=f'provider stop_reason is {stop!r}, not end_turn')
        text = ''.join(b['text'] for b in content if b['type'] == 'text')
        if not text.strip():
            return Answer('empty', detail='provider response contained no text')
        return Answer('answered', text)

    @staticmethod
    def _usage(body):
        """TK-BUD-001: account only for complete, consistent standard-tier usage. input_tokens leaves out the
        tokens read from or written to the cache, so the total input is the sum of the three. Cache writes have a
        rate of their own that the registry does not hold (and no request here asks for one), so a response with
        any is left uncertain. output_tokens includes the thinking."""
        usage = body.get('usage') if isinstance(body, dict) else None
        if not isinstance(usage, dict) or usage.get('service_tier', 'standard') != 'standard':
            return None
        prompt, output = usage.get('input_tokens'), usage.get('output_tokens')
        read, written = usage.get('cache_read_input_tokens', 0), usage.get('cache_creation_input_tokens', 0)
        if not all(type(n) is int and n >= 0 for n in (prompt, output, read, written)) or written:
            return None
        return prompt + read, read, output


class OpenAICompatAdapter(_RestAdapter):
    """Real provider adapter for OpenAI Chat Completions-compatible self-hosted/intranet endpoints
    (vLLM, LM Studio, LiteLLM, SGLang; TK-MOD-003, TK-MOD-004, TK-MOD-006, TK-MOD-008).

    Uses `/v1/chat/completions` with `response_format` of type `json_schema` (`strict: false` because
    the internal review schema has optional fields; the toolkit validates the full schema afterwards).
    Reasoning fields (`reasoning_content`, `reasoning`) are never treated as the final answer (TK-MOD-004).
    """
    adapter_id = 'openai-compat-v1'
    family = 'openai-compat'
    TAKES_REFUSED_KEYWORDS = True
    KEY_ENV = 'OPENAI_COMPAT_API_KEY'
    DEFAULT_MODEL = 'local-served-model'
    DEFAULT_ENDPOINT = 'http://127.0.0.1:8000/v1/chat/completions'

    def __init__(self, model_id=None, *, api_key=None, endpoint=None, timeout=60.0, opener=None,
                 reasoning_effort=None, refused_keywords=()):
        # #227: what the service's structured output refuses, from the registry entry (structured_output)
        self.refused_keywords = frozenset(refused_keywords)
        resolved_model = model_id or os.environ.get('OPENAI_COMPAT_MODEL_ID') or self.DEFAULT_MODEL
        resolved_endpoint = endpoint or os.environ.get('OPENAI_COMPAT_BASE_URL') or self.DEFAULT_ENDPOINT
        self.reasoning_effort = (reasoning_effort if reasoning_effort is not None
                                 else os.environ.get('OPENAI_COMPAT_REASONING_EFFORT') or None)
        super().__init__(resolved_model, api_key=api_key, timeout=timeout, opener=opener,
                         endpoint=resolved_endpoint)

    def _headers(self):
        return {'Content-Type': 'application/json', 'Authorization': f'Bearer {self._api_key}'}

    def _payload(self, text, max_tokens, schema_name, schema):
        body = {
            'model': self.model_id,
            'messages': [{'role': 'user', 'content': text}],
            'max_tokens': max_tokens,
            'temperature': 0,
            'response_format': {
                'type': 'json_schema',
                'json_schema': {'name': schema_name, 'strict': False, 'schema': schema},
            },
        }
        if self.reasoning_effort:
            body['reasoning_effort'] = self.reasoning_effort
        return body

    def _build_payload(self, request):
        return self._payload(_prompt_text(request), request['max_output_tokens'], 'review_output',
                             without_keywords(request['output_format'], self.refused_keywords))

    def probe_payload(self):
        """TK-MOD-011: nothing of the project under test; the model is part of the payload."""
        return self._payload(_PROBE_PROMPT, self.PROBE_MAX_OUTPUT, 'probe', _PROBE_SCHEMA)

    @staticmethod
    def _probe_refusal(code, said):
        """Which of the three checks a refused probe settles as False, or None when it settles none."""
        lower = said.lower()
        if code == 401:
            return 'account_available'
        if code == 403:
            if 'model' in lower and ('not available' in lower or 'invalid' in lower or 'access_denied' in lower):
                return 'model_exists'
            return 'account_available'
        if code == 404 or (code == 400 and 'model_not_found' in lower):
            return 'model_exists'
        if code in (400, 422):
            return 'structured_output'
        return None

    @staticmethod
    def parse_provider_response(body):
        """Translate a Chat Completions JSON response into an Answer (TK-MOD-004, TK-MOD-006)."""
        if not isinstance(body, dict):
            return Answer('format_error', detail='provider body is not a JSON object')
        choices = body.get('choices')
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return Answer('format_error', detail='provider response has no choices')
        choice = choices[0]
        msg = choice.get('message')
        if not isinstance(msg, dict):
            return Answer('format_error', detail='provider choice has no message object')
        refusal = msg.get('refusal')
        if isinstance(refusal, str) and refusal.strip():
            return Answer('refusal', detail=refusal.strip())  # masked, then cut, by model_review (#214)
        finish = choice.get('finish_reason')
        if finish == 'content_filter':
            return Answer('refusal', detail='provider filtered the response')
        if finish == 'length':
            return Answer('truncated', detail='the response stopped at max_tokens')
        if finish != 'stop':
            return Answer('format_error', detail=f'provider finish_reason is {finish!r}, not stop')
        content = msg.get('content')
        if not isinstance(content, str):
            return Answer('format_error', detail='provider message content is not a string')
        if not content.strip():
            return Answer('empty', detail='provider response contained no text')
        return Answer('answered', content)

    @staticmethod
    def _usage(body):
        """TK-BUD-001: account only for complete, consistent token usage."""
        usage = body.get('usage') if isinstance(body, dict) else None
        if not isinstance(usage, dict):
            return None
        prompt, completion = usage.get('prompt_tokens'), usage.get('completion_tokens')
        details = usage.get('prompt_tokens_details')
        cached = details.get('cached_tokens', 0) if isinstance(details, dict) else 0
        if not all(type(n) is int and n >= 0 for n in (prompt, cached, completion)) or cached > prompt:
            return None
        return prompt, cached, completion


# The real adapters by the provider of a registry entry: what `--model` can dispatch to.
# A provider added here also changes (0e01cbc added OpenAI, 31de8c4 Claude; 220377c added what 31de8c4 missed):
#   - toolkit/model-registry.json: its entry, adapter_version equal to the adapter's adapter_id, pricing.source;
#   - GLOSSARY.md, 適配器: how many adapters there are, and their providers;
#   - README.md: the --model sentence in the 已實作的工作階段 item, and the --model step under 執行一次掃描
#     (provider, credential variable, endpoint host for network_allowlist);
#   - docs/toolkit/design-notes.md: the provider's row of §4.1 (checked facts and integration status), the known
#     limits of chapter 6 (probe reading unverified, usage left uncertain), and new [R] references in chapter 7;
#   - a test file of its own, as test_openai_adapter.py and test_claude_adapter.py are (Gemini's tests are in
#     test_real_adapter.py): the request, the response, the capability probe, the command line, LiveProvider
#     (TK-MOD-009);
#   - its first live run: toolkit/tools/capture_live.py keeps the responses as fixtures (CODING_STANDARDS.md rule 22).
PROVIDERS = {'google-gemini': GeminiAdapter, 'openai': OpenAIAdapter, 'anthropic': ClaudeAdapter,
             'local-vllm': OpenAICompatAdapter, 'openai-compat': OpenAICompatAdapter}  # an intranet LiteLLM, say


def for_entry(entry, **options):
    """The adapter of a registry entry, its endpoint resolved (model_registry.with_endpoint): its provider's class,
    for its model and endpoint. The keywords an OpenAI-compatible service refuses come from the entry's
    structured_output.refused_keywords (#227, TK-MOD-010); no other adapter takes them."""
    adapter_class = PROVIDERS[entry['provider']]
    if adapter_class.TAKES_REFUSED_KEYWORDS:
        options.setdefault('refused_keywords', (entry.get('structured_output') or {}).get('refused_keywords') or ())
    return adapter_class(model_id=entry['model_id'], endpoint=entry['endpoint'], **options)
