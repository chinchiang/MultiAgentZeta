"""TK-VAL-011. Synthetic policy and population, never release evidence."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from toolkit import confidence as c
from toolkit.tools import compiler_review


class Confidence(unittest.TestCase):
    def setUp(self):
        self.policy = dict(target=.90, half_width=.10, minimum=93)
        self.revision = 'a' * 40
        self.freeze = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.now = datetime(2026, 1, 3, tzinfo=timezone.utc)
        groups = {k: [k + str(i) for i in range(100)] for k in c.CLASSES}
        self.plan = dict(method='wilson95', unit='project', metrics=dict.fromkeys(c.METRICS, self.policy),
                         registered=self.freeze.isoformat(), holdout=groups, development=['dev'], dataset='b'*64,
                         owner=1, revision=self.revision, configuration='replay', reason='test', repeats=1,
                         budget_seconds=1)
        self.data = dict(started='2026-01-02T00:00:00Z', revision=self.revision, dataset='b'*64,
                         registration=c.review.digest(self.plan), observations={
                             k: {p: dict.fromkeys(c.CLASSES[k], True) for p in group} for k, group in groups.items()})

    def evaluate(self):
        return c.evaluate(self.plan, self.data, self.revision, self.freeze, self.now)

    def test_minimum_and_bounds(self):
        self.assertEqual(c.minimum(.05), 381)
        for hits, total, result in [(0, 0, 'insufficient'), (92, 92, 'insufficient'), (90, 100, 'insufficient'),
                                    (100, 100, 'passed'), (50, 100, 'failed')]:
            self.assertEqual(c.interval(hits, total, self.policy)['result'], result)
        self.assertAlmostEqual(c.interval(100, 100, self.policy)['lower'], .9630065, places=6)
        with self.assertRaises(ValueError):
            c.interval(100, 100, dict(self.policy, minimum=1))

    def test_each_class_is_decided_independently(self):
        self.assertEqual(self.evaluate()['result'], 'passed')
        rows = self.data['observations']['indeterminate']
        for row in rows.values():
            row['correct_abstention'] = False
        self.assertEqual(self.evaluate()['result'], 'failed')
        rows.pop('indeterminate0')
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_registration_binding_and_independent_groups(self):
        for key, value in [('started', self.freeze.isoformat()), ('dataset', 'd'*64), ('registration', 'x')]:
            with patch.dict(self.data, {key: value}), self.assertRaises(ValueError):
                self.evaluate()
        self.plan['development'].append('indeterminate0')
        self.data['registration'] = c.review.digest(self.plan)
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_backdated_registration_file_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as root, patch.object(c.review, 'CONTROL', Path(root)):
            self.assertEqual(c.status(self.revision)['result'], 'missing')
            for name, data in [('plan', self.plan), ('results', self.data)]:
                (Path(root) / ('confidence-' + name + '.json')).write_text(json.dumps(data))
            self.assertEqual(c.status(self.revision)['result'], 'invalid')

    def test_vendor_review_never_changes_blockers(self):
        lock = dict(packages={'builder.status': [['linux-libc-dev', '7.3.11-1']]}, files={'headers.list': 'digest'})
        tracker = {'linux': {key: {'releases': {'sid': release}} for key, release in [
            ('fixed', dict(status='resolved', fixed_version='7.3.10-1')),
            ('open', dict(status='open')), ('later', dict(status='resolved', fixed_version='7.4-1'))]}}
        rows = [dict(package='linux-libc-dev', version='7.3.11-1', target='postgrest-compiler@x',
                     id=key, blocking=True) for key in ('fixed', 'open', 'later', 'missing')]
        compiler_review.vendor_comparisons(rows, tracker, lock)
        self.assertEqual([r['vendor']['comparison'] for r in rows],
                         ['at_or_above', 'unverified', 'below', 'unverified'])
        self.assertTrue(all(r['blocking'] and r['vendor']['host_kernel'] == 'not_evaluated' for r in rows))
        with self.assertRaises(ValueError):
            compiler_review.vendor_comparisons([dict(rows[0], version='other')], tracker, lock)

    def test_compiler_controls_are_required_before_distribution_review(self):
        """TK-SUP-002. Verify the retained control and discarded symbol pairs independently."""
        lock = dict(files={'core.modules': 'sum'}, rest='bin')
        links = [state + ' Numeric_' + symbol + '_' + kind + ' addr'
                 for state, symbol in [('linked', 'readHex'), ('discarded', 'readFloat')]
                 for kind in ('info', 'closure')]
        builder = dict(evidence=lock['files'], output_sha256='bin', numeric_link_map=links,
                       native_comparisons=dict.fromkeys(['libc.a', 'libpq.a', 'libssl.a', 'libcrypto.a']),
                       pre_optimization=dict(dumps=1, modules_sha256='sum', readFloat_matches=0))
        self.assertTrue(compiler_review.matches_build(builder, lock))
        for change in [dict(output_sha256='other'), dict(native_comparisons={}), dict(numeric_link_map=links[:-1]),
                       dict(pre_optimization=dict(builder['pre_optimization'], readFloat_matches=1))]:
            self.assertFalse(compiler_review.matches_build(dict(builder, **change), lock))
