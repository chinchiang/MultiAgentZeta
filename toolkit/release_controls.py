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
