"""toolkit/tools/ci_status.py: one look at a commit's CI runs, with when each one still running should end (GMT+8)."""
import unittest
from datetime import datetime, timezone

from toolkit.tools import ci_status

NOW = datetime(2026, 12, 19, 3, 20, 0, tzinfo=timezone.utc)  # 11:20:00 GMT+8


def run(name, status, conclusion='', started='2026-12-19T03:06:54Z', updated='2026-12-19T03:07:40Z'):
    return {'name': name, 'status': status, 'conclusion': conclusion, 'databaseId': 1,
            'startedAt': started, 'updatedAt': updated}


class Estimate(unittest.TestCase):
    def test_median_of_past_durations(self):
        self.assertEqual(ci_status.typical([2600, 2500, 2700]), 2600)
        self.assertEqual(ci_status.typical([2500, 2700]), 2600)

    def test_no_past_runs_gives_no_estimate(self):
        self.assertIsNone(ci_status.typical([]))

    def test_duration_from_a_past_run(self):
        self.assertEqual(ci_status.duration(run('env-tests', 'completed', 'success',
                                                '2026-12-19T01:37:47Z', '2026-12-19T02:21:43Z')), 2636)


class Report(unittest.TestCase):
    def test_running_run_says_when_it_should_end_in_gmt8(self):
        lines, wake = ci_status.report([run('env-tests', 'in_progress')], {'env-tests': [2640]}, NOW)
        self.assertEqual(len(lines), 1)
        self.assertIn('env-tests', lines[0])
        self.assertIn('started 11:06:54 GMT+8', lines[0])
        self.assertIn('13m elapsed', lines[0])
        self.assertIn('usually 44m', lines[0])
        self.assertIn('ends about 11:50:54 GMT+8', lines[0])
        self.assertIn('30m left', lines[0])
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 50, 54, tzinfo=timezone.utc))

    def test_run_past_its_usual_time_says_so(self):
        lines, wake = ci_status.report([run('env-tests', 'in_progress', started='2026-12-19T02:30:00Z')],
                                       {'env-tests': [2640]}, NOW)
        self.assertIn('past its usual 44m by 6m', lines[0])
        self.assertIsNone(wake)

    def test_running_run_without_history_has_no_estimate(self):
        lines, wake = ci_status.report([run('env-tests', 'in_progress')], {}, NOW)
        self.assertIn('no past successful run to estimate from', lines[0])
        self.assertIsNone(wake)

    def test_completed_run_gives_its_conclusion_and_times(self):
        lines, wake = ci_status.report([run('docs-check', 'completed', 'success')], {}, NOW)
        self.assertIn('docs-check', lines[0])
        self.assertIn('success', lines[0])
        self.assertIn('11:06:54-11:07:40 GMT+8 (46s)', lines[0])
        self.assertIsNone(wake)

    def test_wake_is_the_latest_end_of_the_running_runs(self):
        runs = [run('env-tests', 'in_progress'), run('other', 'in_progress')]
        _, wake = ci_status.report(runs, {'env-tests': [2640], 'other': [600]}, NOW)
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 50, 54, tzinfo=timezone.utc))

    def test_queued_run_says_since_when(self):
        lines, _ = ci_status.report([run('env-tests', 'queued', started='2026-12-19T03:18:00Z')],
                                    {'env-tests': [2640]}, NOW)
        self.assertIn('queued since 11:18:00 GMT+8', lines[0])


class Outcome(unittest.TestCase):
    def test_exit_codes(self):
        ok = run('a', 'completed', 'success')
        skipped = run('b', 'completed', 'skipped')
        failed = run('c', 'completed', 'failure')
        running = run('d', 'in_progress')
        self.assertEqual(ci_status.exit_code([ok, skipped]), 0)
        self.assertEqual(ci_status.exit_code([ok, failed, running]), 1)
        self.assertEqual(ci_status.exit_code([ok, running]), 3)
        self.assertEqual(ci_status.exit_code([]), 3)


if __name__ == '__main__':
    unittest.main()
