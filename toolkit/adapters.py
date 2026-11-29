"""Model adapters (TK-MOD-003, TK-MOD-004, TK-MOD-006): the one seam between the toolkit and a model.

Interface of an adapter:
  adapter_id, family         what it is and which model family it speaks to
  review(request) -> Answer  the model's answer to one review task

An Answer is either the final content of the response, as text, or the reason there is none. The adapter takes
the final content out of the provider's response by the type of the response; what the text means is checked
afterwards against the toolkit's own format, which no adapter relaxes (TK-MOD-003).

This version has one adapter: Replay, which gives recorded responses back. It is the test double of the
model seam; no provider is called.
"""
from dataclasses import dataclass

# TK-MOD-006: what a worker can come back with besides an answer. None of them is "nothing found".
FAILURES = ('refusal', 'empty', 'truncated', 'rate_limited', 'timeout', 'unavailable', 'format_error')


@dataclass(frozen=True)
class Answer:
    """The outcome of one call: content is the final text when outcome is 'answered', else None; detail says
    what the provider reported."""
    outcome: str
    content: str | None = None
    detail: str = ''


def final_content(response):
    """The final content of a provider response, by its type (TK-MOD-004), as an Answer.

    Two response shapes are known: a list of typed blocks, where the answer is the text blocks and thinking
    blocks are left out; and a plain text, which is the answer as it stands. No shape is assumed to mark its
    reasoning with a tag, and no reasoning is ever needed to read the answer. stop_reason says how the
    response ended: 'refusal' and 'max_tokens' are not answers."""
    if not isinstance(response, dict):
        return Answer('format_error', detail='the response is not an object')
    if response.get('error') in ('rate_limited', 'timeout', 'unavailable'):
        return Answer(response['error'], detail=str(response.get('detail') or ''))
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
