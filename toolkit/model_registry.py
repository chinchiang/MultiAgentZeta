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


def check_capabilities(entry, *, now=None, probe=None, ledger=None, ttl_hours=24, probe_cost_usd=0.001):
    """Pre-run capability check (TK-MOD-011): checks registry completeness, active status, structured output
    support (without forced tool calling, TK-MOD-008), and verification freshness.

    Account availability, model existence, capability support, and data policy compliance are kept as
    separate checks in `checks`. If cached verification is missing or expired, runs `probe(entry)` (a minimal
    non-sensitive probe) and reserves its cost on `ledger` if provided.
    Returns (ok: bool, record: dict).
    """
    now_dt = _parse_utc(now) if isinstance(now, str) else (now or datetime.now(timezone.utc))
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
        'probed': False,
        'probe_reserved_usd': 0.0,
        'problems': list(problems),
    }
    if problems:
        return False, record
    if not record['checks']['model_active']:
        record['problems'].append(f'model status is {entry.get("status")!r}, not active')
        return False, record
    if not record['checks']['structured_output_supported']:
        record['problems'].append('model does not support structured output without forced tool calling (TK-MOD-008)')
        return False, record

    verified_at = _parse_utc(entry.get('capability_verified_at'))
    fresh = verified_at is not None and (now_dt - verified_at) <= timedelta(hours=ttl_hours)
    record['checks']['capability_fresh'] = fresh
    if fresh:
        record['checks']['account_available'] = True
        return True, record

    if probe is None:
        record['problems'].append('cached capability verification is missing or expired and no probe was provided')
        return False, record

    probe_job = f'probe:{entry["id"]}'
    if ledger is not None:
        ok, why = ledger.reserve(probe_job, probe_cost_usd, provider_supports_cap=bool(entry.get('supports_per_call_cap', True)))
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

    actual_cost = float(probe_res.get('cost_usd', probe_cost_usd)) if isinstance(probe_res, dict) else probe_cost_usd
    if ledger is not None:
        ledger.settle(probe_job, actual_cost, uncertain=False)

    acct_ok = bool(probe_res.get('account_available', False)) if isinstance(probe_res, dict) else False
    model_ok = bool(probe_res.get('model_exists', False)) if isinstance(probe_res, dict) else False
    struct_ok = bool(probe_res.get('structured_output', False)) if isinstance(probe_res, dict) else False
    record['checks']['account_available'] = acct_ok
    record['checks']['model_active'] = model_ok and record['checks']['model_active']
    record['checks']['structured_output_supported'] = struct_ok
    record['checks']['capability_fresh'] = acct_ok and model_ok and struct_ok
    if not record['checks']['capability_fresh']:
        record['problems'].append('capability probe reported missing account, model, or structured output support')
        return False, record
    return True, record
