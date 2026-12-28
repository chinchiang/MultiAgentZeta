"""Observer: reads actual state for judgement, as the dedicated read-only role (TK-IDN-004, TK-IDN-012).

Runs in the control area only. Observation is by template (TK-IDN-006): callers
pick a template and a resource, never SQL. The observer connects to the db
address on the toolkit network, where the image checks the role's password.
"""
import hashlib
import json
import re
import secrets
import subprocess
import urllib.parse

from toolkit import transport as real_transport

MARKER = re.compile(r'\A[A-Z0-9-]{1,64}\Z')


class ObservationFailed(Exception):
    """The observer could not read the state; a judgement must not treat this as a pass (TK-IDN-009)."""


# Time limit of one observer query; env.observer['timeout_seconds'] overrides it (self-validation, TK-VAL-001).
QUERY_TIMEOUT_SECONDS = 60
# The project's migrations run as postgres in the database the observer reads. postgres is not a superuser in the
# pinned image, but they may define functions and operators of their own, e.g. public.||(text, uuid), which an
# exact type match prefers over the built-in one. The session sees pg_catalog only, and psql reads no startup file
# (#111); what else they could put in the observer's way is checked by e1 after start and each reset
# (〈定義：E1 隔離〉 判定所讀的資料庫物件).
SESSION_OPTIONS = '-c search_path=pg_catalog'


OBSERVER_FAULTS = ('observer-unavailable', 'observer-timeout')


def inject(env, fault):
    """〈定義：故障注入〉: make the observer unable to read, for one case of a self-validation run, and return the
    function that undoes it. The observer's login is changed here and nowhere else: a run never reads or
    rewrites the password (TK-IDN-005). Without an observer role there is nothing to inject into, which is a
    missing observation capability like any other (TK-IDN-009)."""
    obs = env.observer
    if not obs or 'password' not in obs:
        raise ObservationFailed(f'no observer role in this environment; the fault {fault} cannot be injected')
    if fault == 'observer-unavailable':
        saved = obs['password']
        obs['password'] = 'wrong-' + secrets.token_hex(8)
        obs.setdefault('earlier_passwords', []).append(saved)  # still redacted while the wrong one is in use

        def restore():
            obs['password'] = saved
            obs['earlier_passwords'].remove(saved)
        return restore
    if fault == 'observer-timeout':  # a query time limit no read can meet (TK-IDN-009)
        obs['timeout_seconds'] = 0.000001

        def no_limit_override():
            obs.pop('timeout_seconds', None)
        return no_limit_override
    raise ValueError(f'not an observer fault: {fault}')


REDACTED = '[observer password]'


def _password_forms(obs):
    """Every way the observer's password may be written in what a container says, longest first: the password in
    use and the one a fault put aside (〈定義：故障注入〉), each as it is, URL-encoded and JSON-escaped."""
    forms = set()
    for password in [obs.get('password'), *obs.get('earlier_passwords', [])]:
        if not password:
            continue
        escaped = json.dumps(password)[1:-1]
        forms |= {password, urllib.parse.quote(password, safe=''), urllib.parse.quote(password),
                  urllib.parse.quote_plus(password), escaped, escaped.replace('/', '\\/'),
                  json.dumps(password, ensure_ascii=False)[1:-1]}
    return sorted(forms, key=len, reverse=True)


def _without_password(text, obs):
    """text without the observer's password (TK-IDN-005). What a query answers, and what went wrong with it, comes
    from a container of the application under test, which was handed the password: nothing it says is recorded
    or reported with the password in it, in any of the forms _password_forms gives."""
    if not isinstance(text, str):
        return text
    for form in _password_forms(obs):
        text = text.replace(form, REDACTED)
    return text


# TK-ARC-003, TK-IDN-007: the observer uses a separate read channel, never an actor request.
def _query(env, sql, transport):
    obs = env.observer
    if not obs:
        raise ObservationFailed('no observer role in this environment')
    limit = obs.get('timeout_seconds', QUERY_TIMEOUT_SECONDS)
    try:
        r = transport.docker_exec(f'supabase_db_{env.project_id}',
                                  ['psql', '-X', '-h', obs['host'], '-U', obs['role'], '-d', 'postgres', '-At', '-F', '\t',
                                   '-v', 'ON_ERROR_STOP=1', '-c', sql],
                                  env={'PGPASSWORD': obs['password'], 'PGOPTIONS': SESSION_OPTIONS}, timeout=limit)
    except subprocess.TimeoutExpired as e:  # TK-IDN-009: a read that did not finish is not a read
        raise ObservationFailed(f'observer query timed out after {limit} s') from e
    except OSError as e:  # the container tool cannot be started (TK-IDN-009)
        raise ObservationFailed(_without_password(f'container tool unavailable: {e.strerror or e}', obs)) from None
    except UnicodeDecodeError as e:  # output that is not text cannot be read (TK-IDN-009)
        raise ObservationFailed(f'observer output is not text ({e.reason})') from e
    if r.returncode:
        raise ObservationFailed(_without_password(r.stderr or r.stdout, obs).strip()[-500:])
    return [line.split('\t') for line in _without_password(r.stdout, obs).splitlines()]


# Each row is encoded as a JSON array (#111): a NULL column is `null` instead of turning the whole row into NULL,
# which string_agg would then leave out, and the column boundaries are kept, so text moved from one column to the
# next is a change. Every function is pg_catalog's (SESSION_OPTIONS makes no other schema visible).
TARGET_ROW_SQL = ("select owner_id, tenant_id, shared, pg_catalog.md5(pg_catalog.jsonb_build_array(title, body)"
                  "::pg_catalog.text) from public.documents where title = '{marker}'")
TABLE_SQL = ("select pg_catalog.count(*), coalesce(pg_catalog.md5(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array("
             "id, owner_id, tenant_id, title, body, shared) order by id)::pg_catalog.text), '') from public.documents")


def document_row_state(env, marker, transport=real_transport):
    """Template document-row-state-v1: the target row (existence, sharing flag, digest) and a digest
    of the whole documents table, so that changes to other rows are seen as side effects. A column that is NULL
    and the boundary between columns are part of the digests (#111)."""
    if not isinstance(marker, str) or not MARKER.fullmatch(marker):
        raise ObservationFailed(f'invalid resource marker {marker!r}')
    rows = _query(env, TARGET_ROW_SQL.format(marker=marker), transport)
    table = _query(env, TABLE_SQL, transport)
    try:
        state = {'template': 'document-row-state-v1', 'table_rows': int(table[0][0]),
                 'table_digest': hashlib.sha256(table[0][1].encode()).hexdigest()}
        if not rows:
            return {**state, 'resource_exists': False}
        owner, tenant, shared, digest = rows[0]
    except (IndexError, ValueError) as e:  # output not in the template's shape: no reliable state (TK-IDN-009)
        raise ObservationFailed(f'observer output is not in the expected shape: {e}') from e
    return {**state, 'resource_exists': True, 'shared': shared == 't',
            'state_digest': hashlib.sha256(f'{owner}|{tenant}|{shared}|{digest}'.encode()).hexdigest()}
