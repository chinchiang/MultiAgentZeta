"""Data routing, provider allowlist, and prompt cache policy (〈定義：資料情境與預設路由〉;
TK-RTE-001 to TK-RTE-005, TK-MOD-007, TK-REV-010).

Interface:
  decide_route(data_context, entry, *, data_type='source', legal_isolation=False,
               allowlist=None, is_fallback=False, from_local=False, masked=False) -> dict
"""

from urllib.parse import urlparse

DATA_CONTEXTS = (
    'public_approved_sample',
    'internal_allow_external',
    'restricted',
    'unknown',
)
DATA_TYPES = (
    'source', 'prompt', 'test_data', 'traffic', 'evidence',
    'embedding', 'cache', 'logs', 'error_tracking',
)


def _is_local(entry):
    return isinstance(entry, dict) and entry.get('processing_region') == 'local'


def check_allowlist(entry, allowlist):
    """Verify provider, origin exclusion policy, host/endpoint, and model against allowlist (TK-RTE-005).
    Local/open-source entries are NOT exempted."""
    if not isinstance(entry, dict):
        return False, 'model entry missing'
    if allowlist is None:
        return True, None
    providers = allowlist.get('providers')
    if providers is not None and entry.get('provider') not in providers:
        return False, f'provider {entry.get("provider")!r} is not in allowlist'
    origins = allowlist.get('excluded_origins') or ()
    if entry.get('provider_origin') in origins:
        return False, f'provider origin {entry.get("provider_origin")!r} is excluded by policy'
    allowed_models = allowlist.get('models')
    if allowed_models is not None and entry.get('model_id') not in allowed_models and entry.get('id') not in allowed_models:
        return False, f'model {entry.get("model_id")!r} is not in allowlist'
    allowed_hosts = allowlist.get('hosts')
    if allowed_hosts is not None:
        endpoint = entry.get('endpoint')
        parsed = urlparse(endpoint) if isinstance(endpoint, str) else None
        if parsed is None or parsed.scheme != 'local':
            scheme = parsed.scheme.lower() if parsed is not None and parsed.scheme else ''
            host = parsed.hostname if parsed is not None else None
            if parsed is None or parsed.username is not None or parsed.password is not None:
                return False, 'endpoint URL must not contain userinfo (TK-RTE-005)'
            if scheme != 'https' and not (scheme == 'http' and host in ('127.0.0.1', '::1', 'localhost')):
                return False, f'endpoint scheme {scheme!r} is not allowed (TK-RTE-005)'
            allowed = {h.strip().lower() for h in allowed_hosts if isinstance(h, str) and h.strip()}
            if not host or host.lower() not in allowed:
                return False, f'endpoint host {host!r} is not in network_allowlist (TK-RTE-005)'
    return True, None


def cache_policy(entry, data_context):
    """Determine whether prompt caching is allowed and whether the endpoint is safe for restricted data (TK-REV-010)."""
    cache = (entry or {}).get('prompt_cache') or {}
    disclosed = bool(cache.get('disclosed'))
    enabled_default = bool(cache.get('enabled_by_default'))
    can_disable = bool(cache.get('can_disable'))
    if not disclosed:
        return False, 'prompt cache retention policy is undisclosed; treated as unsafe for restricted data'
    if data_context in ('restricted', 'unknown'):
        if enabled_default and not can_disable:
            return False, 'endpoint enables prompt cache by default and cannot disable it (TK-REV-010)'
        return False, None  # cache must stay disabled, but endpoint is allowed if local
    return True, None


def decide_route(
    data_context,
    entry,
    *,
    data_type='source',
    legal_isolation=False,
    allowlist=None,
    is_fallback=False,
    from_local=False,
    masked=False,
):
    """Decide whether content in `data_context` and `data_type` may be sent to `entry` (TK-RTE-001..005, TK-MOD-007).

    Note: `masked=True` is recorded for audit only; secret masking never grants external routing permission (TK-RTE-003,
    TK-SEC-004). Returns a route decision record: {'allowed', 'reason', 'data_context', 'data_type', 'provider',
    'model_id', 'processing_region', 'cache_enabled', 'is_fallback', 'masked'}.
    """
    decision = {
        'allowed': False,
        'reason': None,
        'data_context': data_context,
        'data_type': data_type,
        'provider': entry.get('provider') if isinstance(entry, dict) else None,
        'model_id': entry.get('model_id') if isinstance(entry, dict) else None,
        'processing_region': entry.get('processing_region') if isinstance(entry, dict) else None,
        'cache_enabled': False,
        'is_fallback': is_fallback,
        'masked': masked,
    }
    if data_type not in DATA_TYPES:
        decision['reason'] = f'unknown data_type {data_type!r}: blocked by default (TK-RTE-003)'
        return decision
    if data_context not in DATA_CONTEXTS or data_context == 'unknown':
        decision['reason'] = 'data classification or applicability is unknown: external send blocked (TK-RTE-002)'
        return decision

    ok, why = check_allowlist(entry, allowlist)
    if not ok:
        decision['reason'] = why
        return decision

    local = _is_local(entry)
    if is_fallback and from_local and not local and data_context in ('restricted', 'unknown'):
        decision['reason'] = 'local model failed: automatic fallback to external model is forbidden (TK-RTE-001)'
        return decision

    if legal_isolation and not local:
        decision['reason'] = 'legal isolation conservative default: cross-region external send is forbidden (TK-RTE-004)'
        return decision

    if data_context == 'restricted' and not local:
        decision['reason'] = 'restricted data must stay in approved local/in-region deployment (TK-RTE-002)'
        return decision

    if data_context not in (entry.get('allowed_data_classes') or []):
        decision['reason'] = f'model {entry.get("model_id")!r} is not approved for data_context {data_context!r}'
        return decision

    cache_ok, cache_problem = cache_policy(entry, data_context)
    if cache_problem:
        decision['reason'] = cache_problem
        return decision

    decision['allowed'] = True
    decision['cache_enabled'] = cache_ok and not legal_isolation
    return decision
