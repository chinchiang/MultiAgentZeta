"""Offline acceptance controls. These functions never authorize network access or release."""
from copy import deepcopy
import secrets

from toolkit import authorization


class OwnershipChallenge:
    """TK-ENV-010. Controller-side comparison of a single run's read-only evidence.

    The caller supplies trusted administrator-only settings and domain bindings.
    This replay control does not contact a provider or establish that trust.
    """

    def __init__(self, manifest, grant, now, ttl):
        self._manifest = deepcopy(manifest)
        self._grant = deepcopy(grant)
        self._issued = now
        self._expires = now + ttl
        self._nonce = secrets.token_hex(32)
        self._used = False

    @property
    def nonce(self):
        return self._nonce

    def verify(self, manifest, grant, denied, observation, now):
        if self._used:
            return False
        self._used = True
        if (not isinstance(manifest, dict) or not isinstance(grant, dict) or not isinstance(observation, dict)
                or not {'project', 'region', 'run', 'hosts'} <= manifest.keys()):
            return False
        if (not self._issued <= now < self._expires or manifest != self._manifest or grant != self._grant
                or authorization.validate(grant) or authorization.period_problem(grant, now)
                or authorization.target_problem(grant, manifest['project'], 'E2')):
            return False
        project = manifest['project']
        hosts = manifest['hosts']
        if (not all(isinstance(manifest[k], str) and manifest[k].strip() for k in ('run', 'project', 'region'))
                or not isinstance(denied, (set, frozenset)) or project in denied
                or not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h for h in hosts)
                or len(hosts) != len(set(hosts)) or manifest.get('test') is not True):
            return False
        return (observation.get('run') == manifest['run'] and observation.get('project') == project
                and observation.get('region') == manifest['region'] and observation.get('test') is True
                and observation.get('admin_only') is True and observation.get('method') == 'GET'
                and observation.get('redirected') is False
                and observation.get('bindings') == dict.fromkeys(hosts, project)
                and observation.get('nonce') == self._nonce)


def baseline_comparison(approved, confirmed, required_gaps, repaired, previous, current, explained, today):
    """TK-GAT-006. Compare fingerprints against already approved, in-scope expiry dates only."""
    reasons = set()
    if confirmed & repaired:
        reasons.add('recurrence')
    if confirmed - repaired - approved.keys():
        reasons.add('new_finding')
    if required_gaps - approved.keys():
        reasons.add('new_required_gap')
    if any(expiry <= today for expiry in approved.values()):
        reasons.add('expired')
    if previous - current - explained:
        reasons.add('unexplained_coverage_loss')
    return {'decision': 'blocked' if reasons else 'no_regression', 'reasons': sorted(reasons),
            'baseline_count': len(approved)}


class BaselineLedger:
    """TK-GAT-004, TK-GAT-005. Replay controller-owned events for one scope.

    The controller provides authenticated human account IDs, issue severity,
    approved risk exceptions and verified regression results. Never use model
    output for those inputs. This ledger has no effect on the release gate.
    """

    def __init__(self, scope, approvers, max_days):
        if (not isinstance(scope, str) or not scope.strip() or not approvers
                or not all(type(i) is int and i > 0 for i in approvers)
                or type(max_days) is not int or max_days <= 0):
            raise ValueError('invalid baseline policy')
        self.scope, self.approvers, self.max_days = scope, frozenset(approvers), max_days
        self._active = {}
        self._retired = {}
        self._events = []

    def approve(self, entry, *, author, reviewer, today, major, exceptions):
        from datetime import date
        fields = {'fingerprint', 'state', 'owner', 'reason', 'control', 'scope', 'created', 'expires'}
        if (set(entry) != fields or any(not isinstance(v, str) or not v.strip() for v in entry.values())
                or entry['scope'] != self.scope or type(author) is not int or author <= 0
                or type(reviewer) is not int or reviewer not in self.approvers or reviewer == author
                or entry['state'] not in ('confirmed', 'blocked', 'unsupported', 'pending')
                or type(major) is not bool):
            raise ValueError('invalid baseline approval')
        key = entry['fingerprint']
        expires = date.fromisoformat(entry['expires'])
        if (date.fromisoformat(entry['created']) != today or not 0 < (expires - today).days <= self.max_days
                or key in self._retired or (key in self._active and self._active[key]['expires_on'] > today)):
            raise ValueError('invalid baseline term or duplicate')
        if major and exceptions.get((self.scope, key), date.min) < expires:
            raise ValueError('missing matching risk exception')
        item = dict(entry, author=author, approver=reviewer, expires_on=expires)
        self._active[key] = item
        self._events.append(dict(action='approve', entry=dict(entry), author=author, approver=reviewer))

    def reconcile(self, fixed, passed, revision):
        """Both observations must concern the same fingerprint and exact commit."""
        import re
        if not re.fullmatch('[0-9a-f]{40}', revision):
            raise ValueError('missing regression revision')
        for key in sorted((fixed.keys() & passed.keys()) - self._retired.keys()):
            if fixed[key] == passed[key] == revision:
                # TK-GAT-005. Archived approvals no longer authorize anything,
                # but their verified repair history still identifies a recurrence.
                prior = self._active.pop(key, None)
                self._retired[key] = revision
                self._events.append(dict(action='remove' if prior else 'prior_repair',
                                         fingerprint=key, revision=revision))

    def evaluate(self, today, confirmed, required_gaps, previous, current, explained):
        approved = {key: item['expires_on'] for key, item in self._active.items()}
        comparison = baseline_comparison(approved, confirmed, required_gaps, self._retired.keys(),
                                         previous, current, explained, today)
        for key, item in self._active.items():
            if ((key in confirmed and item['state'] != 'confirmed') or
                    (key in required_gaps and item['state'] not in ('blocked', 'unsupported'))):
                comparison['decision'] = 'blocked'
                comparison['reasons'].append('baseline_state_changed')
                break
        return dict(comparison, events=deepcopy(self._events),
                    growth_warning=bool(self._events) and not self._retired)


def baseline_status(revision, today):
    """TK-GAT-004 through TK-GAT-006. Only controller observations may remove an approved item."""
    import datetime as dt
    import re
    from toolkit.tools import independent_review as ir
    from toolkit import transport

    def load(path):
        return transport.loads_bounded(ir.trusted_path(path).read_bytes(), object_pairs_hook=ir.unique)

    path = ir.CONTROL / 'baseline-observations.json'
    try:
        data = load(path)
    except transport.MISSING:
        return {'decision': 'blocked', 'reasons': ['baseline_not_supplied']}
    if (not re.fullmatch('[a-f0-9]{40}', revision) or data['revision'] != revision
            or not isinstance(data['proposals'], list)):
        raise ValueError('missing or stale baseline observations')
    ledger = BaselineLedger(data['scope'], data['approvers'], data['max_days'])
    receipts = []
    for proposal in data['proposals']:
        entry = proposal['entry']
        author, major, origin = proposal['author'], proposal['major'], proposal['revision']
        subject = ir.digest([origin, entry, author, major])
        exceptions = {}
        if major:
            # The controller supplies a separately approved, scoped risk exception.
            exception = load(ir.CONTROL / 'exceptions' / (subject + '.json'))
            if (exception['subject'] != subject or exception['approved'] is not True
                    or type(exception['approver']) is not int or exception['approver'] == author
                    or exception['approver'] not in data['risk_approvers']):
                raise ValueError('invalid risk approval')
            exceptions[(data['scope'], entry['fingerprint'])] = dt.date.fromisoformat(exception['expires'])
        receipts.append(ir.approve_baseline(
            ledger, entry, revision=origin, author=author, major=major, exceptions=exceptions, today=today,
            directory=ir.CONTROL / 'baselines' / subject))

    def identifiers(name):
        items = data[name]
        if not isinstance(items, list) or any(not isinstance(k, str) or not k.strip() for k in items):
            raise ValueError('invalid baseline observations')
        return set(items)

    for name in ('fixed', 'passed'):
        if not isinstance(data[name], dict) or any(not re.fullmatch('[a-f0-9]{40}', value)
                                                   for value in data[name].values()):
            raise ValueError('invalid baseline revision map')
    # TK-GAT-005. The protected maps retain earlier repair/retest evidence.
    for commit in sorted(set(data['fixed'].values()) & set(data['passed'].values())):
        ledger.reconcile(data['fixed'], data['passed'], commit)
    result = ledger.evaluate(today, *(identifiers(name) for name in
                                      ('confirmed', 'required_gaps', 'previous', 'current', 'explained')))
    return dict(result, receipts=receipts, revision=revision)
