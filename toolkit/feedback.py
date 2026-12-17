"""Bounded feedback limits and stop conditions (〈定義：有界回饋流程〉, 〈定義：觀測紀錄〉; TK-RUN-010, TK-RUN-011, #196).

Interface:
  validate_policy(limits) -> [problem]
  manifest_problems(manifest) -> [problem]   a ScanManifest carries no feedback state: the control zone keeps it
  state_problems(state) -> [problem]         what makes a round's state unusable
  StateRecord(path, source_root)             the control zone's feedback state record: .read() -> (prior, how),
                                             .write(state) -> why it was not written, or None
  normalize_route(subject) -> normalized route string
  observation_digest(commit, target_digest, kind, normalized_subject) -> sha256 digest
  scope_digest(scope) -> sha256 digest
  Target(commit, target_digest, scope)  what a round is of: its scope_digest, changed_since(prior), digest_of(...)
  evaluate(observations, policy, *, target, env_failed, run_cost_usd, run_duration_seconds, prior=None,
           prior_unavailable=None, items=None, declaration_map=None, declared=(), room=PER_RUN) -> (record, groups)

In-scope dynamic observations follow the exact same controlled path as model candidates: they only propose
candidate test declarations for human confirmation and a later run, never triggering execution in the current
run (TK-RUN-010). When limits.feedback is not configured in ScanManifest, no observation-derived candidate
declarations are generated (TK-RUN-011).
"""
import math
import re
from dataclasses import dataclass

from toolkit import candidate_declarations, control, threats

RULE = threats.FEEDBACK_RULE
POLICY_KEYS = ('max_rounds', 'max_new_declarations', 'max_total_cost_usd', 'max_total_duration_seconds')
PRIOR_KEYS = ('round', 'commit', 'target_digest', 'scope_digest', 'total_cost_usd', 'total_duration_seconds', 'seen_digests')
STOP_REASONS = (
    'feedback_state_unavailable',
    'environment_failed',
    'scope_changed',
    'max_rounds_exceeded',
    'max_total_cost_exceeded',
    'max_total_duration_exceeded',
    'no_new_information',
    'max_new_declarations_reached',
)

_UUID_SEG = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
_INT_SEG = re.compile(r'^\d+$')
_HEX_SEG = re.compile(r'^[0-9a-f]{8,}$', re.I)
_OPAQUE_ID_SEG = re.compile(r'^(?=.*\d)[A-Za-z0-9_-]{16,}$')
_SHA256 = re.compile(r'^sha256:[0-9a-f]{64}$')


def _pos_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


def _nonneg_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def _pos_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v > 0


def validate_policy(limits):
    """Validate optional ScanManifest limits.feedback (TK-RUN-011). Absent means feedback is disabled."""
    if not isinstance(limits, dict) or 'feedback' not in limits or limits['feedback'] is None:
        return []
    given = limits['feedback']
    if not isinstance(given, dict):
        return ['limits.feedback must be an object with max_rounds, max_new_declarations, max_total_cost_usd and max_total_duration_seconds']
    problems = []
    extra = sorted(set(given) - set(POLICY_KEYS))
    if extra:
        problems.append(f'limits.feedback has unknown fields {extra}')
    checks = {
        'max_rounds': (_pos_int, 'a positive integer'),
        'max_new_declarations': (_pos_int, 'a positive integer'),
        'max_total_cost_usd': (_nonneg_num, 'a number >= 0'),
        'max_total_duration_seconds': (_pos_num, 'a number > 0'),
    }
    for name, (ok, expected) in checks.items():
        if name not in given:
            problems.append(f'limits.feedback.{name} is missing: all four feedback limits must be set (TK-RUN-011)')
        elif not ok(given[name]):
            problems.append(f'limits.feedback.{name} must be {expected}, got {given[name]!r}')
    return problems


def manifest_problems(manifest):
    """A ScanManifest holds no feedback state (TK-RUN-011): the control zone's state record does (StateRecord), so
    that the limits across rounds do not depend on the operator carrying a state over by hand."""
    if isinstance(manifest, dict) and 'feedback_state' in manifest:
        return ['feedback_state is not read from the ScanManifest: the control zone keeps the feedback state '
                '(scan_cli --feedback-state)']
    return []


def state_problems(st):
    """Why the state of a round cannot be carried on from (TK-RUN-011); [] when it can."""
    if not isinstance(st, dict):
        return ['the feedback state must be an object']
    problems = []
    extra = sorted(set(st) - set(PRIOR_KEYS))
    if extra:
        problems.append(f'the feedback state has unknown fields {extra}')
    missing = [k for k in PRIOR_KEYS if k not in st]
    if missing:
        problems.append(f'the feedback state is missing {missing}')
        return problems
    if not (isinstance(st['round'], int) and not isinstance(st['round'], bool) and st['round'] >= 0):
        problems.append('the feedback state round must be an integer >= 0')
    if not _nonneg_num(st['total_cost_usd']):
        problems.append('the feedback state total_cost_usd must be a number >= 0')
    if not _nonneg_num(st['total_duration_seconds']):
        problems.append('the feedback state total_duration_seconds must be a number >= 0')
    if not isinstance(st['seen_digests'], list) or not all(isinstance(d, str) and _SHA256.fullmatch(d) for d in st['seen_digests']):
        problems.append('the feedback state seen_digests must be a list of sha256 digests')
    return problems


STATE_SCHEMA = 'feedback-state-v1'
STATE_WHAT = 'feedback state record'


class StateRecord:
    """The feedback state record of the control zone (〈定義：有界回饋流程〉 跨輪狀態, TK-RUN-011): the state the last
    round left, read before a round and written after it, so that rounds, cost, time and the observations seen add
    up across runs without anybody carrying them over. Like every record of the control zone it is never inside the
    source under test. A file that does not exist is no earlier round; one that cannot be read is no state to go on
    from, and is not written over: it may be someone's other record."""

    def __init__(self, path, source_root):
        self.path, self.source_root = path, source_root

    def read(self):
        """(the state of the last round or None, how it was read): 'read', 'absent' (no earlier round), or the
        reason it could not be read."""
        try:
            path = control.outside_source(self.path, self.source_root, STATE_WHAT)
            if not path.exists():
                return None, 'absent'
            doc = control.current(path, self.source_root, STATE_WHAT)
        except control.RecordUnusable as e:
            return None, str(e)
        if not isinstance(doc, dict) or doc.get('schema') != STATE_SCHEMA or set(doc) != {'schema', 'state'}:
            return None, f'{self.path} is not a {STATE_WHAT} ({STATE_SCHEMA})'
        problems = state_problems(doc['state'])
        if problems:
            return None, f'{self.path}: ' + '; '.join(problems)
        return doc['state'], 'read'

    def write(self, state):
        """Write the state of this round; why it was not written, or None."""
        try:
            control.write(self.path, {'schema': STATE_SCHEMA, 'state': state}, self.source_root, STATE_WHAT)
        except (control.RecordUnusable, OSError) as e:
            return f'{self.path} cannot be written: {e}'
        return None


def normalize_route(subject):
    """Collapse dynamic path identifiers (UUIDs, integers, hex/opaque tokens) to <id> to prevent infinite-ID loops (TK-RUN-011)."""
    if not isinstance(subject, str):
        return ''
    parts = subject.split('/')
    out = []
    for seg in parts:
        if not seg:
            out.append(seg)
        elif _UUID_SEG.fullmatch(seg) or _INT_SEG.fullmatch(seg) or _HEX_SEG.fullmatch(seg) or _OPAQUE_ID_SEG.fullmatch(seg):
            out.append('<id>')
        else:
            out.append(seg)
    return '/'.join(out)


def observation_digest(commit, target_digest, kind, normalized_subject):
    """Deterministic deduplication digest binding commit, target, observation kind, and normalized subject (TK-RUN-011)."""
    return control.json_digest({
        'commit': commit,
        'target_digest': target_digest,
        'kind': kind,
        'subject': normalized_subject,
    })


def scope_digest(scope):
    """Digest of the approved scope fields used to detect scope changes across feedback rounds (TK-RUN-011)."""
    scope = scope if isinstance(scope, dict) else {}
    return control.json_digest({
        'endpoints': scope.get('endpoints'),
        'resources': scope.get('resources'),
        'allowed_operations': scope.get('allowed_operations'),
        'data_scope': scope.get('data_scope'),
    })


@dataclass(frozen=True)
class Target:
    """What a feedback round is of (TK-RUN-011): the commit, the digest of the source under test and the approved
    scope. A round goes on from the previous one only while all three are the same, and an observation is the same
    observation only for the same three."""
    commit: str | None
    target_digest: str | None
    scope: dict

    @property
    def scope_digest(self):
        return scope_digest(self.scope)

    def changed_since(self, prior):
        """The names of what differs from the state of the previous round, in a fixed order; [] when none does."""
        return [name for name, was, now in (('commit', prior.get('commit'), self.commit),
                                            ('target_digest', prior.get('target_digest'), self.target_digest),
                                            ('scope', prior.get('scope_digest'), self.scope_digest)) if was != now]

    def digest_of(self, kind, normalized_subject):
        return observation_digest(self.commit, self.target_digest, kind, normalized_subject)


def _resource_for_route(subject, scope):
    """Match an in-scope route (e.g. /rest/v1/documents/export) to a declared resource name in scope.resources."""
    if not isinstance(scope, dict) or not isinstance(subject, str):
        return None
    resources = []
    for r in scope.get('resources') or []:
        name = r.get('name') if isinstance(r, dict) else r
        if isinstance(name, str) and name.strip():
            resources.append(name.strip())
    endpoints = [e.rstrip('/') for e in (scope.get('endpoints') or []) if isinstance(e, str) and e.startswith('/')]
    for ep in endpoints:
        if subject.startswith(ep + '/'):
            tail = ep.rsplit('/', 1)[-1]
            for res in resources:
                if threats.table_of(res) == threats.table_of(tail) or res == tail:
                    return res
    return None


def _state(round_num, target, cost, duration, seen):
    return {
        'round': round_num,
        'commit': target.commit,
        'target_digest': target.target_digest,
        'scope_digest': target.scope_digest,
        'total_cost_usd': round(cost, 12),
        'total_duration_seconds': round(duration, 6),
        'seen_digests': sorted(seen),
    }


def _observation_group(group_id, obs, norm, requirement_id, resource, result, reason, *, truncated=0, kept=()):
    """A candidate group of the candidate declarations file for one in-scope observation (〈定義：有界回饋流程〉):
    the fields a group from the model has (candidate_declarations.propose), with the observation in its place."""
    return {
        'group_id': group_id,
        'threat_id': f'OBS:{obs["id"]}',
        'candidate_id': obs['id'],
        'candidate_ids': [obs['id']],
        'checklist_item': 'observation:route',
        'weakness': f'observed-in-scope-route:{norm}',
        'rule': RULE,
        'requirement_id': requirement_id,
        'resource': resource,
        'result': result,
        'reason': reason,
        'truncated': truncated,
        'limit': candidate_declarations.LIMIT if result == 'listed' else None,
        'declarations': [{'declaration': d, 'digest': control.json_digest(d)} for d in kept],
    }


def evaluate(observations, policy, *, target, env_failed, run_cost_usd, run_duration_seconds,
             prior=None, prior_unavailable=None, items=None, declaration_map=None, declared=(),
             room=candidate_declarations.PER_RUN):
    """Evaluate bounded feedback for a run's observations (TK-RUN-010, TK-RUN-011).
    Returns (feedback_record, proposed_groups). None of the proposed declarations is executed in this run.
    prior is the state the last round left (None for the first round); prior_unavailable says why there is no state
    to go on from, when there is none: a round that cannot know what came before it proposes nothing, or the limits
    across rounds would not hold. room is how many declarations the candidate declarations file can still take
    (PER_RUN less what the model's groups listed)."""
    prior_round = prior['round'] if isinstance(prior, dict) else 0
    current_round = prior_round + 1
    prior_cost = float(prior['total_cost_usd']) if isinstance(prior, dict) else 0.0
    prior_dur = float(prior['total_duration_seconds']) if isinstance(prior, dict) else 0.0
    cum_cost = round(prior_cost + float(run_cost_usd or 0.0), 12)
    cum_dur = round(prior_dur + float(run_duration_seconds or 0.0), 6)
    seen = set(prior['seen_digests']) if isinstance(prior, dict) else set()
    obs_list = list(observations or [])
    out_of_scope_held = sum(1 for o in obs_list if isinstance(o, dict) and o.get('scope') != 'in_scope')

    def done(stopped, reason, detail, *, enabled=True, in_scope_new=0, duplicates=0, groups=(), truncated=0):
        return ({
            'rule': RULE,
            'enabled': enabled,
            'round': current_round if enabled else 0,
            'limits': dict(policy) if isinstance(policy, dict) else None,
            'cumulative_cost_usd': cum_cost,
            'cumulative_duration_seconds': cum_dur,
            'observations_seen': len(obs_list),
            'in_scope_new': in_scope_new,
            'duplicates_skipped': duplicates,
            'out_of_scope_held': out_of_scope_held,
            'proposed_groups': len(groups),
            'proposed_declarations': sum(len(g['declarations']) for g in groups),
            'truncated': truncated,
            'stopped': stopped,
            'stop_reason': reason,
            'stop_detail': detail,
            'state': _state(current_round if enabled else prior_round, target, cum_cost, cum_dur, seen),
        }, list(groups))

    # Without limits.feedback there is no round, and no feedback record (scan does not call this then)
    if not isinstance(policy, dict):
        raise ValueError('evaluate() needs the limits.feedback of the ScanManifest: without it there is no round')

    # 1. No state of the earlier rounds to go on from -> nothing is proposed (TK-RUN-011)
    if prior_unavailable:
        return done(True, 'feedback_state_unavailable', prior_unavailable, enabled=False)

    # 2. Environment failed -> stop immediately (TK-RUN-011)
    if env_failed:
        return done(True, 'environment_failed',
                    'the test environment failed or was blocked; bounded feedback stopped without proposing new declarations')

    # 3. Scope, commit, or target changed since prior round -> stop immediately (TK-RUN-011)
    if isinstance(prior, dict):
        diffs = target.changed_since(prior)
        if diffs:
            return done(True, 'scope_changed',
                        f'feedback stopped because {", ".join(diffs)} changed since the previous round')

    # 4. Round, cumulative cost, or cumulative duration limit exceeded -> stop immediately (TK-RUN-011)
    if current_round > policy['max_rounds']:
        return done(True, 'max_rounds_exceeded',
                    f'feedback round {current_round} exceeds max_rounds ({policy["max_rounds"]})')
    if cum_cost > policy['max_total_cost_usd']:
        return done(True, 'max_total_cost_exceeded',
                    f'cumulative cost ${cum_cost:.6f} exceeds max_total_cost_usd (${policy["max_total_cost_usd"]:.6f})')
    if cum_dur > policy['max_total_duration_seconds']:
        return done(True, 'max_total_duration_exceeded',
                    f'cumulative duration {cum_dur:.2f}s exceeds max_total_duration_seconds ({policy["max_total_duration_seconds"]}s)')

    # 5. Filter in-scope observations and deduplicate by (commit, target_digest, kind, normalized_subject)
    in_scope = [o for o in obs_list if isinstance(o, dict) and o.get('scope') == 'in_scope']
    # An observation is recorded as seen only once all its declarations were proposed (below): the per-round cap
    # throttles, and what it cut off comes back in the next round instead of being taken for a repeat.
    novel, duplicates, this_round = [], 0, set()
    for obs in in_scope:
        norm = normalize_route(obs.get('subject', ''))
        dig = target.digest_of(obs.get('kind', 'route'), norm)
        if dig in seen or dig in this_round:
            duplicates += 1
            continue
        this_round.add(dig)
        novel.append((obs, norm, dig))

    if not novel:
        detail = ('all in-scope observations matched previously seen normalized routes' if duplicates
                  else 'no new in-scope observations were recorded' + (' (out-of-scope redirects remain held)' if out_of_scope_held else ''))
        return done(True, 'no_new_information', detail, in_scope_new=0, duplicates=duplicates)

    # 6. Propose candidate test declarations for novel in-scope observations. A group lists at most PER_GROUP, as a
    # group from the model does, and what that cuts is the group's (TK-RUN-008). The round lists at most
    # max_new_declarations, and no more than the room left in the file (PER_RUN in all): what those cut comes back
    # in the next round, and the round stops for it (TK-RUN-011).
    items = items or {}
    cap = min(policy['max_new_declarations'], max(room, 0))
    left = cap
    groups = []
    total_truncated = 0
    capped = False
    for obs, norm, dig in novel:
        obs_truncated = 0
        resource = _resource_for_route(obs.get('subject', ''), target.scope)
        matching_items = [
            it for it in items.values()
            if isinstance(it, dict) and not it.get('out_of_scope')
            and it.get('status') in ('accepted', 'modified')
            and it.get('clause_id')
            and resource is not None
            and threats.table_of(it.get('resource') or '') == threats.table_of(resource)
        ]
        if not matching_items:
            groups.append(_observation_group(f'FB-{dig[7:15]}', obs, norm, 'observation:unmapped', resource or norm,
                                             'unsupported', f'no confirmed S2 confirmation item matched observed route {norm}'))
            seen.add(dig)
            continue
        for idx, item in enumerate(matching_items):
            gid = f'FB-{dig[7:15]}' if idx == 0 else f'FB-{dig[7:15]}-{idx + 1}'
            pseudo_threat = {
                'group_id': gid,
                'threat_id': f'OBS:{obs["id"]}',
                'requirement_id': item['item_id'],
                'resource': resource,
            }
            result, reason, made = candidate_declarations.declarations_for(pseudo_threat, items, declaration_map, declared)
            in_group = made[:candidate_declarations.PER_GROUP]
            kept = in_group[:left]
            cut = len(in_group) - len(kept)  # by the round's cap: comes back next round
            if cut > 0:
                capped = True
                total_truncated += cut
                obs_truncated += cut
            if result == 'listed' and not kept:
                result = 'not_listed'
                reason = (f'feedback round lists at most {cap} new declarations (max_new_declarations '
                          f'{policy["max_new_declarations"]}, room left in the file {max(room, 0)}); cap reached')
            left -= len(kept)
            groups.append(_observation_group(gid, obs, norm, item['item_id'], resource, result, reason,
                                             truncated=len(made) - len(kept), kept=kept))
        if not obs_truncated:
            seen.add(dig)

    if capped:
        return done(True, 'max_new_declarations_reached',
                    f'per-round cap max_new_declarations ({policy["max_new_declarations"]}) reached; {total_truncated} declarations truncated',
                    in_scope_new=len(novel), duplicates=duplicates, groups=groups, truncated=total_truncated)
    return done(False, None, None, in_scope_new=len(novel), duplicates=duplicates, groups=groups, truncated=0)
