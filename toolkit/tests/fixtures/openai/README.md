# openai-sol-6.2 (gpt-6.2-sol), 20261227

The responses of one live review of public.documents, written by `toolkit/tools/capture_live.py`.

| # | request | HTTP status or error | seconds | bytes as given | fixture |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | probe | 200 | 2.3 | 2589 | `probe-20261227.json` |
| 2 | review | 200 | 12.7 | 17155 | `review-20261227.json` |

Each fixture is the body as the provider gave it, but these strings are replaced by `<removed: N characters>`:

- in every body: `thoughtSignature`, `signature`, `encrypted_content`, `id`, `responseId`;
- in a review: `text`, `thinking`, `refusal`.

The probe keeps its answer: it answers the fixed probe prompt and holds nothing of the project. The usage is as
given. Status and seconds were measured by the tool; `exchanges.json` holds them too.
