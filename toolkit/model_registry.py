"""Model registry and pre-run capability checks (TK-MOD-001, TK-MOD-008, TK-MOD-010, TK-MOD-011).

Interface:
  load_registry(path=None) -> dict
  entry_problems(entry) -> [problem]
  find_model(registry, model_key) -> entry | None
  check_capabilities(entry, *, now=None, probe=None, ledger=None, ttl_hours=24) -> (ok, record)

A model with any missing registry field or non-active status cannot be dispatched (TK-MOD-010).
Before dispatching, capability verification is checked against its TTL; when expired or missing,
a minimal probe without sensitive data is executed and its cost is reserved on the ledger (TK-MOD-011).
"""
import json
import os
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path

REGISTRY_FILE = Path(__file__).with_name('model-registry.json')

REQUIRED_FIELDS = (
    'id', 'provider', 'model_id', 'endpoint', 'allowed_data_classes',
    'processing_region', 'retention_policy', 'context_limit', 'max_output_tokens',
    'pricing', 'structured_output', 'tool_calling', 'prompt_cache',
    'adapter_version', 'status', 'deprecation',
)
VALID_STATUSES = ('active', 'deprecated', 'retired', 'disabled')


def _nonempty_str(v):
    return isinstance(v, str) and bool(v.strip())


def load_registry(path=None):
    """Load externalized model registry configuration (TK-MOD-001)."""
    target = Path(path) if path is not None else REGISTRY_FILE
    return json.loads(target.read_text(encoding='utf-8'))


def entry_problems(entry):
    """Why a model registry entry cannot be dispatched (TK-MOD-010); empty list when valid."""
    if not isinstance(entry, dict):
        return ['model entry must be an object']
    problems = []
    for field in REQUIRED_FIELDS:
        if field not in entry or entry[field] is None:
            problems.append(f'missing required registry field {field!r}')
    for sfield in ('id', 'provider', 'model_id', 'endpoint', 'processing_region', 'retention_policy', 'adapter_version'):
        if sfield in entry and entry[sfield] is not None and not _nonempty_str(entry[sfield]):
            problems.append(f'registry field {sfield!r} must be a non-empty string')
    if not isinstance(entry.get('allowed_data_classes'), list) or not entry['allowed_data_classes']:
        problems.append('allowed_data_classes must be a non-empty list')
    for ifield in ('context_limit', 'max_output_tokens'):
        v = entry.get(ifield)
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
            problems.append(f'{ifield} must be a positive integer')
    pricing = entry.get('pricing')
    if not isinstance(pricing, dict):
        problems.append('pricing must be an object')
    else:
        rates = ['input_per_1m_usd', 'output_per_1m_usd']
        if 'cached_input_per_1m_usd' in pricing:
            rates.append('cached_input_per_1m_usd')
        for pfield in rates:
            pv = pricing.get(pfield)
            if isinstance(pv, bool) or not isinstance(pv, (int, float)) or not math.isfinite(pv) or pv < 0:
                problems.append(f'pricing.{pfield} must be a non-negative number')
        if not _nonempty_str(pricing.get('effective_date')):
            problems.append('pricing.effective_date must be a non-empty string')
    for bdict, key in (('structured_output', 'supported'), ('tool_calling', 'supported')):
        obj = entry.get(bdict)
        if not isinstance(obj, dict) or not isinstance(obj.get(key), bool):
            problems.append(f'{bdict}.{key} must be a boolean')
    problems += _refused_keywords_problems(entry)
    cache = entry.get('prompt_cache')
    if not isinstance(cache, dict):
        problems.append('prompt_cache must be an object')
    else:
        for k in ('enabled_by_default', 'can_disable', 'disclosed'):
            if not isinstance(cache.get(k), bool):
                problems.append(f'prompt_cache.{k} must be a boolean')
        if not _nonempty_str(cache.get('retention_policy')):
            problems.append('prompt_cache.retention_policy must be a non-empty string')
    if entry.get('status') not in VALID_STATUSES:
        problems.append(f'status must be one of {VALID_STATUSES}')
    if not isinstance(entry.get('deprecation'), dict) or not isinstance(entry['deprecation'].get('announced'), bool):
        problems.append('deprecation.announced must be a boolean')
    return problems


def _refused_keywords_problems(entry):
    """TK-MOD-010 (〈定義：模型審查的最小路徑〉 執行前能力檢查 step 1, #227): structured_output.refused_keywords, when
    given, names the keywords of the output format the service's structured output refuses, at least one and each
    once; only an adapter that takes them out (adapters.for_entry) may be given them."""
    from toolkit import adapters
    obj = entry.get('structured_output')
    if not isinstance(obj, dict) or 'refused_keywords' not in obj:
        return []
    refused = obj['refused_keywords']
    if (not isinstance(refused, list) or not refused or not all(_nonempty_str(k) for k in refused)
            or len(set(refused)) != len(refused)):
        return ['structured_output.refused_keywords must be a non-empty list of distinct keyword names']
    adapter_class = adapters.PROVIDERS.get(entry.get('provider'))
    if adapter_class is None or not adapter_class.TAKES_REFUSED_KEYWORDS:
        return [f'structured_output.refused_keywords is taken out only by an OpenAI-compatible adapter, '
                f'not for provider {entry.get("provider")!r}']
    return []


ENV_PREFIX = 'env:'  # an endpoint the operator gives: env:NAME names the variable that holds the URL


def with_endpoint(entry):
    """entry with its endpoint as a URL (TK-MOD-001): an endpoint env:NAME is read from the environment variable
    NAME when the entry is used, so an intranet URL is the operator's and never written in this public registry.
    ValueError when that variable is not set. The registry entry itself is left as it is."""
    endpoint = entry.get('endpoint') if isinstance(entry, dict) else None
    if not (isinstance(endpoint, str) and endpoint.startswith(ENV_PREFIX)):
        return entry
    name = endpoint[len(ENV_PREFIX):]
    value = os.environ.get(name, '').strip()
    if not value:
        raise ValueError(f'{name} is not set: the endpoint of {entry.get("id")!r} is the operator\'s to give')
    return {**entry, 'endpoint': value}


def find_model(registry, model_key):
    """Find a model entry by 'id' or 'model_id'."""
    if not isinstance(registry, dict) or not isinstance(registry.get('models'), list):
        raise ValueError('model registry must contain a model list')
    for m in registry['models']:
        if not isinstance(m, dict):
            raise ValueError('model registry entries must be objects')
        if m.get('id') == model_key or m.get('model_id') == model_key:
            return m
    return None


def _parse_utc(ts):
    if not _nonempty_str(ts) or not ts.endswith('Z'):
        return None
    try:
        return datetime.fromisoformat(ts[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def moment(value):
    """value as an aware UTC datetime, or None when it is no time: a datetime (one without a zone is taken as
    UTC, as control.utc_text takes it) or ISO 8601 text ending in Z or in an offset (#179)."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value[:-1] + '+00:00' if value.endswith('Z') else value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def first_step_problems(entry):
    """〈定義：模型審查的最小路徑〉 執行前能力檢查 step 1 (TK-MOD-010, TK-MOD-008): why the registry entry itself
    cannot be used, the first reason only: fields missing, a status other than active, no structured output without
    forced tool calling. [] when it can. It comes before the route, the ledger and any probe."""
    problems = entry_problems(entry)
    if problems:
        return problems
    if entry.get('status') != 'active':
        return [f'model status is {entry.get("status")!r}, not active']
    structured = entry.get('structured_output')
    if not (isinstance(structured, dict) and structured.get('supported') is True):
        return ['model does not support structured output without forced tool calling (TK-MOD-008)']
    return []


def check_capabilities(entry, *, now=None, probe=None, ledger=None, ttl_hours=24, probe_cost_usd=0.001):
    """Pre-run capability check (TK-MOD-011): checks registry completeness, active status, structured output
    support (without forced tool calling, TK-MOD-008), and verification freshness.

    Account availability, model existence, capability support, and data policy compliance are kept as
    separate checks in `checks`. If cached verification is missing, expired or dated in the future, runs
    `probe(entry)` (a minimal non-sensitive probe) and reserves `probe_cost_usd`, the most it can cost, on
    `ledger` if provided. The probe returns account_available, model_exists and structured_output, each True,
    False or None (not learned), and cost_usd, or None when what it cost is not known: the reservation then
    stays as uncertain. Every one of the three must be True.
    Returns (ok: bool, record: dict); record['verification'] says how the cached verification stood.
    """
    now_dt = datetime.now(timezone.utc) if now is None else moment(now)
    problems = entry_problems(entry)
    record = {
        'model_id': entry.get('model_id') if isinstance(entry, dict) else None,
        'checks': {
            'registry_valid': not problems,
            'model_active': isinstance(entry, dict) and entry.get('status') == 'active',
            'structured_output_supported': (
                isinstance(entry, dict)
                and isinstance(entry.get('structured_output'), dict)
                and entry['structured_output'].get('supported') is True
            ),
            'account_available': None,
            'capability_fresh': False,
        },
        'verification': None,
        'probed': False,
        'probe_reserved_usd': 0.0,
        'problems': list(problems),
    }
    if now_dt is None:  # #179: a time that cannot be read is a problem of the check, not an error of the program
        record['problems'].append(f'the time of the check ({now!r}) is not a time')
        return False, record
    if problems:
        return False, record
    first = first_step_problems(entry)
    if first:
        record['problems'] += first
        return False, record

    verified_at = _parse_utc(entry.get('capability_verified_at'))
    age = None if verified_at is None else now_dt - verified_at
    # A verification dated after now was not made: it is no more valid than a missing one (TK-MOD-011)
    record['verification'] = ('missing' if age is None else 'in_future' if age < timedelta(0)
                              else 'fresh' if age <= timedelta(hours=ttl_hours) else 'expired')
    fresh = record['verification'] == 'fresh'
    record['checks']['capability_fresh'] = fresh
    if fresh:
        record['checks']['account_available'] = True
        return True, record

    if probe is None:
        record['problems'].append(f'cached capability verification is {record["verification"].replace("_", " ")} '
                                  'and no probe was provided')
        return False, record

    probe_job = f'probe:{entry["id"]}'
    if ledger is not None:
        ok, why = ledger.reserve(probe_job, probe_cost_usd, provider_supports_cap=entry.get('supports_per_call_cap') is True)
        if not ok:
            record['problems'].append(f'cannot reserve probe budget: {why}')
            return False, record
        record['probe_reserved_usd'] = probe_cost_usd

    record['probed'] = True
    try:
        probe_res = probe(entry)
    except Exception as e:
        if ledger is not None:
            ledger.settle(probe_job, probe_cost_usd, uncertain=True)
        record['checks']['account_available'] = False
        record['problems'].append(f'capability probe failed: {type(e).__name__}: {e}')
        return False, record

    probe_res = probe_res if isinstance(probe_res, dict) else {}
    actual_cost = probe_res.get('cost_usd')
    known = isinstance(actual_cost, (int, float)) and not isinstance(actual_cost, bool) and math.isfinite(actual_cost)
    if ledger is not None:  # TK-BUD-001: a cost that is not known is not taken for the estimate
        ledger.settle(probe_job, actual_cost if known else 0.0, uncertain=not known)

    # Three separate answers (TK-MOD-011): None is "the probe did not learn it", which is not a yes
    found = {name: probe_res.get(name) if isinstance(probe_res.get(name), bool) else None
             for name in ('account_available', 'model_exists', 'structured_output')}
    record['checks']['account_available'] = found['account_available']
    record['checks']['model_exists'] = found['model_exists']
    record['checks']['model_active'] = found['model_exists'] is True and record['checks']['model_active']
    record['checks']['structured_output_supported'] = found['structured_output'] is True
    record['checks']['capability_fresh'] = all(v is True for v in found.values())
    if not record['checks']['capability_fresh']:
        said = {'account_available': 'the account cannot be used', 'model_exists': 'the model does not exist',
                'structured_output': 'structured output is not supported'}
        no = [said[name] for name, v in found.items() if v is False]
        unlearned = [name for name, v in found.items() if v is None]
        record['problems'].append('capability probe: ' + '; '.join(
            no + ([f'not learned: {", ".join(unlearned)}'] if unlearned else [])))
        return False, record
    return True, record
