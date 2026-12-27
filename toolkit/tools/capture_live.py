"""Run one live review of public.documents and keep the provider's responses (CODING_STANDARDS.md rule 22).

    python3 -I toolkit/tools/capture_live.py MODEL FIXTURE_DIR RAW_DIR [--date YYYYMMDD]

MODEL is the id of an entry in toolkit/model-registry.json; its provider's adapter is used with the credential
its KEY_ENV names. The review is the one the live smoke tests run: the probe, then one task.
This sends real requests and costs money.

FIXTURE_DIR gets, for each exchange, KIND-DATE.json (KIND is probe or review): the body with these strings
replaced by `<removed: N characters>`:
  - in every body, the provider's signatures and identifiers: thoughtSignature, signature, encrypted_content,
    id, responseId;
  - in a review, the answer and the reasoning: text, thinking, refusal.
A probe keeps its answer: it answers the fixed probe prompt and holds nothing of the project, and probe() reads
it. Everything else, the usage included, is as the provider gave it.

RAW_DIR gets each body as given, written first, and both directories get exchanges.json (status, seconds, bytes,
whether the body is JSON). A body that is not JSON (a gateway's HTML page) is kept raw only: it has no fixture.
A request that got no whole answer (it timed out, the connection failed, or it ended mid-response) is listed
with no status, the name of its error and the seconds it waited; it has no body, so no raw file and no fixture.
Each request waits TIMEOUT seconds. FIXTURE_DIR also gets a README saying what was kept and removed. Exit 0 when
every request was answered, whatever the provider answered; 1 when one got no answer; 2 when the tool refused
before sending anything.
"""
import argparse
import http.client
from datetime import datetime, timedelta, timezone
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from toolkit import adapters, budget, model_registry, model_review, secrets_scan, transport  # noqa: E402

ALWAYS_REMOVED = ('thoughtSignature', 'signature', 'encrypted_content', 'id', 'responseId')
REVIEW_REMOVED = ('text', 'thinking', 'refusal')
# A reasoning model's review took 54 s of the adapters' default 60 (intranet-glm, 2026-12-26): about three
# times that leaves room for a slower answer without waiting on a dead connection for long.
TIMEOUT = 180.0


def _redacted(node, keys):
    if isinstance(node, list):
        return [_redacted(n, keys) for n in node]
    if not isinstance(node, dict):
        return node
    return {k: f'<removed: {len(v)} characters>' if k in keys and isinstance(v, str) else _redacted(v, keys)
            for k, v in node.items()}


class Refused(Exception):
    """Nothing is sent and nothing is written."""


def _kept_by_git(path):
    """Whether path is in this repository and not ignored by git, so that a commit could take it."""
    path = path.resolve()
    if not path.is_relative_to(REPO):
        return False
    ignored = subprocess.run(['git', '-C', str(REPO), 'check-ignore', '-q', str(path)], capture_output=True)
    return ignored.returncode != 0


def _refusals(args):
    """The registry entry, its endpoint resolved, or Refused before anything is sent."""
    entry = model_registry.find_model(model_registry.load_registry(), args.model)
    if entry is None:
        raise Refused(f'model {args.model!r} is not in toolkit/model-registry.json')
    adapter_class = adapters.PROVIDERS.get(entry['provider'])
    if adapter_class is None:
        raise Refused(f'{args.model}: provider {entry["provider"]!r} has no adapter')
    if not os.environ.get(adapter_class.KEY_ENV):
        raise Refused(f'{adapter_class.KEY_ENV} is not set')
    problems = model_registry.entry_problems(entry)  # what for_entry reads is checked first (TK-MOD-010)
    if problems:
        raise Refused(f'{args.model}: ' + '; '.join(problems))
    try:
        entry = model_registry.with_endpoint(entry)  # env:NAME: the operator's intranet URL
    except ValueError as e:
        raise Refused(str(e)) from e
    if args.raw_dir.resolve().is_relative_to(args.fixture_dir.resolve()):
        raise Refused(f'{args.raw_dir} is inside the fixture directory {args.fixture_dir}')
    if _kept_by_git(args.raw_dir):
        raise Refused(f'{args.raw_dir} is a path git would keep: raw responses hold the answers')
    return entry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('model')
    parser.add_argument('fixture_dir', type=Path)
    parser.add_argument('raw_dir', type=Path)
    parser.add_argument('--date', default=datetime.now(timezone(timedelta(hours=8))).strftime('%Y%m%d'))
    args = parser.parse_args(argv)
    try:
        entry = _refusals(args)
    except Refused as e:
        print(f'capture_live: {e}; nothing was sent', file=sys.stderr)
        return 2
    exchanges = []

    def opener(req, timeout):
        kind = 'probe' if json.loads(req.data) == adapter.probe_payload() else 'review'
        started = time.monotonic()
        try:
            with transport.exchange(req, timeout) as resp:
                raw, status = resp.read(), resp.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
            exchanges.append({'kind': kind, 'status': status, 'seconds': round(time.monotonic() - started, 1), 'raw': raw})
            raise urllib.error.HTTPError(e.url, e.code, e.reason, e.headers, io.BytesIO(raw)) from None
        except (OSError, http.client.HTTPException) as e:  # a timeout, URLError, IncompleteRead: no whole answer
            exchanges.append({'kind': kind, 'status': None, 'seconds': round(time.monotonic() - started, 1),
                              'error': _error_name(e)})
            raise
        exchanges.append({'kind': kind, 'status': status, 'seconds': round(time.monotonic() - started, 1), 'raw': raw})
        return io.BytesIO(raw)

    adapter = adapters.for_entry(entry, opener=opener, timeout=TIMEOUT)
    from toolkit.tests.test_model_review_path import REQUIREMENTS, files, sample_inventory
    inv = sample_inventory()
    inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
    model_review.review(inv, files(), REQUIREMENTS, adapter, scanner=secrets_scan.Scanner('live-test-salt-012345'),
                        data_context='public_approved_sample', allowlist={'providers': [entry['provider']]},
                        ledger=budget.CostLedger(1))
    args.fixture_dir.mkdir(parents=True, exist_ok=True)
    args.raw_dir.mkdir(parents=True, exist_ok=True)
    listed = []
    for n, x in enumerate(exchanges, 1):
        if 'error' in x:
            listed.append({'n': n, 'kind': x['kind'], 'status': None, 'seconds': x['seconds'], 'bytes': 0,
                           'json': False, 'fixture': None, 'error': x['error']})
            continue
        (args.raw_dir / f'exchange-{n}-{x["kind"]}.json').write_bytes(x['raw'])  # first: it is what was paid for
        name = None
        try:
            body, is_json = json.loads(x['raw']), True  # null is JSON too
        except (ValueError, RecursionError):  # a gateway's HTML page, say: kept raw, and no fixture
            is_json = False
        if is_json:
            keys = ALWAYS_REMOVED + (REVIEW_REMOVED if x['kind'] == 'review' else ())
            name = f'{x["kind"]}-{args.date}.json'
            (args.fixture_dir / name).write_text(json.dumps(_redacted(body, keys), indent=2, ensure_ascii=False) + '\n',
                                                 encoding='utf-8')
        listed.append({'n': n, 'kind': x['kind'], 'status': x['status'], 'seconds': x['seconds'],
                       'bytes': len(x['raw']), 'json': is_json, 'fixture': name})
    for directory in (args.fixture_dir, args.raw_dir):
        (directory / 'exchanges.json').write_text(json.dumps(listed, indent=2) + '\n', encoding='utf-8')
    (args.fixture_dir / 'README.md').write_text(_readme(args, entry, listed), encoding='utf-8')
    for x in listed:
        if 'error' in x:
            print(f'#{x["n"]} {x["kind"]}: no answer ({x["error"]}) after {x["seconds"]}s')
        else:
            print(f'#{x["n"]} {x["kind"]}: HTTP {x["status"]} in {x["seconds"]}s, {x["bytes"]} bytes -> {x["fixture"]}')
    return 1 if any('error' in x for x in listed) else 0


def _error_name(e):
    """The error's class, and for a URLError its reason's: not the message, which can name the host."""
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        return f'{type(e).__name__}({type(e.reason).__name__})'
    return type(e).__name__


def _names(keys):
    return ', '.join(f'`{k}`' for k in keys)


def _readme(args, entry, listed):
    def fixture(x):
        if 'error' in x:
            return 'none: no answer'
        return f'`{x["fixture"]}`' if x['fixture'] else 'none: the body is not JSON'
    rows = '\n'.join(
        f'| {x["n"]} | {x["kind"]} | {x.get("error") or x["status"]} | {x["seconds"]} | {x["bytes"]} | {fixture(x)} |'
        for x in listed)
    return f"""# {entry['id']} ({entry['model_id']}), {args.date}

The responses of one live review of public.documents, written by `toolkit/tools/capture_live.py`.

| # | request | HTTP status or error | seconds | bytes as given | fixture |
| :--- | :--- | :--- | :--- | :--- | :--- |
{rows}

Each fixture is the body as the provider gave it, but these strings are replaced by `<removed: N characters>`:

- in every body: {_names(ALWAYS_REMOVED)};
- in a review: {_names(REVIEW_REMOVED)}.

The probe keeps its answer: it answers the fixed probe prompt and holds nothing of the project. The usage is as
given. Status and seconds were measured by the tool; `exchanges.json` holds them too.
"""


if __name__ == '__main__':
    sys.exit(main())
