"""TK-VAL-010, TK-VAL-011. Controller-only, preregistered project-level proportions.

One designated observation per held-out project, metric and class. E1 tests,
endpoints and repeated runs are not independent projects.
"""
from datetime import datetime, timezone
import hashlib
import math
import os
import re
from statistics import NormalDist

from toolkit import transport
from toolkit.tools import independent_review as review

Z = NormalDist().inv_cdf(0.975)
CLASSES = {'object_authorization': ('detection', 'precision', 'endpoint', 'reproduction'),
           'indeterminate': ('correct_abstention',)}
METRICS = {name for group in CLASSES.values() for name in group}


def minimum(width):
    """Worst-case Wilson half-width occurs at p=0.5. Width is a policy input."""
    if type(width) not in (float, int) or not 0 < width < 0.5:
        raise ValueError('invalid half width')
    return max(1, math.ceil(Z**2 * (1 / (4 * width**2) - 1)))


def interval(successes, total, policy):
    """TK-VAL-011. Report both limits even for an undersized nonempty cohort."""
    target, width = policy['target'], policy['half_width']
    needed = minimum(width)
    if (type(target) not in (float, int) or not 0 < target < 1 or type(policy['minimum']) is not int
            or policy['minimum'] != needed or type(total) is not int or type(successes) is not int
            or not 0 <= successes <= total):
        raise ValueError('invalid proportion or registration')
    row = dict(successes=successes, total=total, needed=needed, target=target, half_width=width,
               lower=None, upper=None, result='insufficient')
    if total:
        rate = successes / total
        center = (successes + Z**2 / 2) / (total + Z**2)
        margin = Z * math.sqrt(total * rate * (1-rate) + Z**2 / 4) / (total + Z**2)
        low, high = max(0, center-margin), min(1, center+margin)
        row.update(lower=low, upper=high)
        if total >= needed and margin <= width:
            if low >= target:
                row['result'] = 'passed'
            elif high < target:
                row['result'] = 'failed'
    return row


def projects(names):
    if (not isinstance(names, list) or any(not isinstance(x, str) or not x.strip() or x != x.strip() for x in names)
            or len(set(names)) != len(names)):
        raise ValueError('invalid independent project list')
    return set(names)


def evaluate(plan, data, revision, registered, now):
    """TK-VAL-006, TK-VAL-012. The controller authenticates the population and freeze time."""
    started = datetime.fromisoformat(data['started'])
    if (not re.fullmatch('[a-f0-9]{40}', revision) or data['revision'] != revision
            or plan['revision'] != revision or data['registration'] != review.digest(plan)
            or not datetime.fromisoformat(plan['registered']) <= registered < started <= now
            or plan['method'] != 'wilson95' or plan['unit'] != 'project'
            or not all(isinstance(x, dict) for x in (plan['metrics'], plan['holdout'], data['observations']))
            or set(plan['metrics']) != set(METRICS) or set(plan['holdout']) != set(CLASSES)
            or set(data['observations']) != set(CLASSES) or not re.fullmatch('[a-f0-9]{64}', plan['dataset'])
            or data['dataset'] != plan['dataset'] or not isinstance(plan['reason'], str) or not plan['reason'].strip()
            or not isinstance(plan['configuration'], str) or not plan['configuration'].strip()
            or type(plan['budget_seconds']) is not int or plan['budget_seconds'] <= 0
            or type(plan['repeats']) is not int or plan['repeats'] <= 0
            or type(plan['owner']) is not int or plan['owner'] <= 0):
        raise ValueError('unbound evaluation or late registration')
    seen = projects(plan['development'])
    if not seen:
        raise ValueError('missing development set')
    rows = {}
    for category, metrics in CLASSES.items():
        expected = projects(plan['holdout'][category])
        observed = data['observations'][category]
        if expected & seen or not isinstance(observed, dict) or set(observed) != expected:
            raise ValueError('missing, duplicate or leaked project')
        seen.update(expected)
        for outcome in observed.values():
            if (not isinstance(outcome, dict) or set(outcome) != set(metrics) or any(type(v) is not bool for v in outcome.values())):
                raise ValueError('incomplete project outcome')
        rows[category] = {metric: interval(sum(v[metric] for v in observed.values()), len(expected),
                                          plan['metrics'][metric]) for metric in metrics}
    results = {r['result'] for group in rows.values() for r in group.values()}
    return dict(result='failed' if 'failed' in results else 'passed' if results == {'passed'} else 'insufficient',
                method=plan['method'], registration=data['registration'], dataset=data['dataset'],
                unit=plan['unit'], started=data['started'], registered=registered.isoformat(), classes=rows)


def status(revision):
    """Never use self-reported dates alone. Replacing the plan resets the freeze time."""
    try:
        path = review.trusted_path(review.CONTROL / 'confidence-plan.json')
        with path.open('rb') as stream:
            registered = datetime.fromtimestamp(os.fstat(stream.fileno()).st_ctime, timezone.utc)
            plan = transport.loads_bounded(stream.read(), object_pairs_hook=review.unique)
        raw = review.trusted_path(review.CONTROL / 'confidence-results.json').read_bytes()
        data = transport.loads_bounded(raw, object_pairs_hook=review.unique)
        return dict(evaluate(plan, data, revision, registered, datetime.now(timezone.utc)),
                    observations_sha256=hashlib.sha256(raw).hexdigest())
    except transport.MISSING:
        return dict(result='missing')
    except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError, ArithmeticError):
        return dict(result='invalid')
