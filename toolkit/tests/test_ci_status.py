"""toolkit/tools/ci_status.py: one look at a commit's CI runs, with when each one still running should end (GMT+8)."""
import contextlib
import io
import json
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from toolkit.tools import ci_status

FIXTURES = Path(__file__).with_name('fixtures') / 'ci'  # gh output as gh gave it, captured 2026-12-19

NOW = datetime(2026, 12, 19, 3, 20, 0, tzinfo=timezone.utc)  # 11:20:00 GMT+8


def run(name, status, conclusion='', started='2026-12-19T03:06:54Z', updated='2026-12-19T03:07:40Z', created=None):
    return {'name': name, 'status': status, 'conclusion': conclusion, 'databaseId': 1,
            'createdAt': created or started or updated, 'startedAt': started, 'updatedAt': updated}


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
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 25, 0, tzinfo=timezone.utc))  # look again in 5m

    def test_running_run_without_history_has_no_estimate(self):
        lines, wake = ci_status.report([run('env-tests', 'in_progress')], {}, NOW)
        self.assertIn('no past successful run to estimate from', lines[0])
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 25, 0, tzinfo=timezone.utc))

    def test_queued_run_without_history_looks_again_in_5m(self):
        _, wake = ci_status.report([run('env-tests', 'queued', started='')], {}, NOW)
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 25, 0, tzinfo=timezone.utc))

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

    def test_no_run_yet_looks_again_in_a_minute(self):
        lines, wake = ci_status.report([], {}, NOW)
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 21, 0, tzinfo=timezone.utc))

    def test_queued_run_says_since_when(self):
        lines, _ = ci_status.report([run('env-tests', 'queued', started='2026-12-19T03:18:00Z')],
                                    {'env-tests': [2640]}, NOW)
        self.assertIn('queued since 11:18:00 GMT+8', lines[0])

    def test_queued_run_without_a_start_time_says_since_it_was_created(self):
        lines, wake = ci_status.report([run('env-tests', 'queued', started='', created='2026-12-19T03:18:00Z')],
                                       {'env-tests': [2640]}, NOW)
        self.assertIn('queued since 11:18:00 GMT+8', lines[0])
        self.assertEqual(wake, datetime(2026, 12, 19, 4, 4, 0, tzinfo=timezone.utc))  # now + its usual 44m


class Outcome(unittest.TestCase):
    def test_exit_codes(self):
        ok = run('a', 'completed', 'success')
        skipped = run('b', 'completed', 'skipped')
        failed = run('c', 'completed', 'failure')
        running = run('d', 'in_progress')
        self.assertEqual(ci_status.exit_code([ok, skipped], NOW), 0)
        self.assertEqual(ci_status.exit_code([ok, failed, running], NOW), 1)
        self.assertEqual(ci_status.exit_code([ok, running], NOW), 3)
        self.assertEqual(ci_status.exit_code([], NOW), 3)

    def test_runs_created_under_a_minute_ago_may_not_be_all_of_them(self):
        fresh = run('docs-check', 'completed', 'success', started='2026-12-19T03:19:30Z',
                    updated='2026-12-19T03:19:50Z')
        self.assertEqual(ci_status.exit_code([fresh], NOW), 3)
        lines, wake = ci_status.report([fresh], {}, NOW)
        self.assertIn('created under 1m ago: more runs may still appear', lines[-1])
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 20, 30, tzinfo=timezone.utc))  # a minute after it

    def test_the_reminder_gives_the_settle_time_it_uses(self):
        fresh = run('docs-check', 'completed', 'success', started='2026-12-19T03:19:00Z',
                    updated='2026-12-19T03:19:20Z')
        with mock.patch.object(ci_status, 'SETTLE', timedelta(minutes=2)):
            lines, wake = ci_status.report([fresh], {}, NOW)
        self.assertIn('created under 2m ago', lines[-1])
        self.assertEqual(wake, datetime(2026, 12, 19, 3, 21, 0, tzinfo=timezone.utc))


class Main(unittest.TestCase):
    """main() with git and gh replaced: what it does when gh's output cannot be read."""

    def main_with_gh_output(self, stdout, view='{"jobs": []}'):
        def fake(argv, **kwargs):  # gh run view gives a run's jobs; every gh run list gives stdout
            out = 'a' * 40 + '\n' if argv[0] == 'git' else view if argv[1:3] == ['run', 'view'] else stdout
            return subprocess.CompletedProcess(argv, 0, stdout=out, stderr='')
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(ci_status.subprocess, 'run', fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ci_status.main([])
        return code, out.getvalue(), err.getvalue()

    def test_a_run_still_going_is_timed_from_when_its_job_started_not_from_its_wait_in_the_queue(self):
        # env-tests 954d3e5: created 11:01:39 UTC behind another run on main, its job started 11:21:34
        queued = json.dumps([{'databaseId': 7, 'name': 'env-tests', 'status': 'in_progress', 'conclusion': '',
                              'createdAt': '2026-12-19T11:01:39Z', 'startedAt': '2026-12-19T11:01:39Z',
                              'updatedAt': '2026-12-19T11:21:40Z'}])
        jobs = json.dumps({'jobs': [{'name': 'env-tests', 'status': 'in_progress',
                                     'startedAt': '2026-12-19T11:21:34Z'}]})
        code, out, err = self.main_with_gh_output(queued, view=jobs)
        self.assertEqual((code, err), (3, ''))
        self.assertIn('env-tests (run 7): in progress, started 19:21:34 GMT+8', out)

    def test_a_completed_run_is_timed_from_when_its_job_started_not_from_its_wait_in_the_queue(self):
        # env-tests 954d3e5 as it ended: created 11:01:39 UTC, job started 11:21:34, ended 12:03:11
        ended = json.dumps([{'databaseId': 7, 'name': 'env-tests', 'status': 'completed', 'conclusion': 'success',
                             'createdAt': '2026-12-19T11:01:39Z', 'startedAt': '2026-12-19T11:01:39Z',
                             'updatedAt': '2026-12-19T12:03:11Z'}])
        jobs = json.dumps({'jobs': [{'name': 'env-tests', 'status': 'completed',
                                     'startedAt': '2026-12-19T11:21:34Z'}]})
        code, out, err = self.main_with_gh_output(ended, view=jobs)
        self.assertEqual((code, err), (0, ''))
        self.assertIn('env-tests (run 7): success, 19:21:34-20:03:11 GMT+8 (41m)', out)

    def test_a_job_with_a_zero_start_time_does_not_start_the_run_before_itself(self):
        # a job that never ran may carry Go's zero time; the run then starts no earlier than its own start
        ended = json.dumps([{'databaseId': 7, 'name': 'docs-check', 'status': 'completed', 'conclusion': 'success',
                             'createdAt': '2026-12-19T12:46:15Z', 'startedAt': '2026-12-19T12:46:15Z',
                             'updatedAt': '2026-12-19T13:28:47Z'}])
        jobs = json.dumps({'jobs': [{'name': 'a', 'status': 'completed', 'startedAt': '0001-01-01T00:00:00Z'},
                                    {'name': 'b', 'status': 'completed', 'startedAt': '2026-12-19T12:46:22Z'}]})
        code, out, err = self.main_with_gh_output(ended, view=jobs)
        self.assertIn('docs-check (run 7): success, 20:46:15-21:28:47 GMT+8 (42m)', out)

    def test_a_job_of_an_earlier_attempt_does_not_start_the_run_before_itself(self):
        # a re-run may list a job of an earlier attempt that was not run again, with its old start
        going = json.dumps([{'databaseId': 7, 'name': 'env-tests', 'status': 'in_progress', 'conclusion': '',
                             'createdAt': '2026-12-19T10:00:00Z', 'startedAt': '2026-12-19T12:46:00Z',
                             'updatedAt': '2026-12-19T12:47:00Z'}])
        jobs = json.dumps({'jobs': [{'name': 'a', 'status': 'completed', 'startedAt': '2026-12-19T10:00:05Z'},
                                    {'name': 'b', 'status': 'in_progress', 'startedAt': '2026-12-19T12:46:22Z'}]})
        code, out, err = self.main_with_gh_output(going, view=jobs)
        self.assertIn('env-tests (run 7): in progress, started 20:46:00 GMT+8', out)

    def test_gh_output_that_is_not_json_is_an_error_of_the_tool(self):
        code, out, err = self.main_with_gh_output('not json')
        self.assertEqual(code, 2)
        self.assertIn('ci_status:', err)

    def test_gh_time_in_another_format_is_an_error_of_the_tool(self):
        bad = '[{"databaseId": 1, "name": "x", "status": "completed", "conclusion": "failure", ' \
              '"createdAt": "2026-12-19T03:00:00.5Z", "startedAt": "2026-12-19T03:00:00.5Z", ' \
              '"updatedAt": "2026-12-19T03:01:00.5Z"}]'
        code, out, err = self.main_with_gh_output(bad)
        self.assertEqual(code, 2)
        self.assertIn('ci_status:', err)


    def test_gh_times_too_far_apart_to_add_are_an_error_of_the_tool(self):
        far = '[{"databaseId": 1, "name": "x", "status": "queued", "conclusion": "", ' \
              '"createdAt": "2026-12-19T03:00:00Z", "startedAt": "0001-01-01T00:00:00Z", ' \
              '"updatedAt": "9999-12-31T00:00:00Z"}]'  # its usual time, from now, is past year 9999
        code, out, err = self.main_with_gh_output(far)
        self.assertEqual(code, 2)
        self.assertIn('ci_status:', err)

    def test_a_time_to_look_again_past_what_gmt8_can_show_is_an_error_of_the_tool(self):
        # a queued run whose usual time, from now, ends late on 9999-12-31 UTC: in GMT+8 that is year 10000
        usual = datetime(9999, 12, 31, 20, 0, tzinfo=timezone.utc) - datetime.now(timezone.utc)
        start = datetime(2000, 1, 1, tzinfo=timezone.utc)
        when = lambda dt: dt.strftime('%Y-%m-%dT%H:%M:%SZ')
        late = json.dumps([{'databaseId': 1, 'name': 'x', 'status': 'queued', 'conclusion': '',
                            'createdAt': '2026-12-19T03:00:00Z', 'startedAt': when(start),
                            'updatedAt': when(start + usual)}])
        code, out, err = self.main_with_gh_output(late)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('ci_status:', err)

    def test_gh_json_nested_too_deeply_is_an_error_of_the_tool(self):
        code, out, err = self.main_with_gh_output('[' * 100000)
        self.assertEqual(code, 2)
        self.assertIn('ci_status:', err)

    def test_gh_giving_an_object_not_a_list_of_runs_is_an_error_of_the_tool(self):
        code, out, err = self.main_with_gh_output('{}')
        self.assertEqual(code, 2)
        self.assertIn('ci_status:', err)


class RealGhOutput(unittest.TestCase):
    """main() on gh's own output for runs of this repository: gh run list --commit with ci_status.FIELDS,
    and gh run view <id> --json jobs for each run. Expected lines are worked out by hand from those times."""

    def look(self, commit):
        def fake(argv, **kwargs):
            if argv[0] == 'git':
                out = commit + '0' * (40 - len(commit)) + '\n'
            elif argv[1:3] == ['run', 'view']:
                out = (FIXTURES / f'run-view-{argv[3]}-jobs.json').read_text()
            elif '--workflow' in argv:  # the past successful runs of a workflow of a run still going
                out = (FIXTURES / f"run-list-history-{argv[argv.index('--workflow') + 1]}.json").read_text()
            else:  # gh run list --commit: the runs of the commit
                out = (FIXTURES / f'run-list-{commit}.json').read_text()
            return subprocess.CompletedProcess(argv, 0, stdout=out, stderr='')
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(ci_status.subprocess, 'run', fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ci_status.main([])
        return code, out.getvalue(), err.getvalue()

    def test_a_run_that_waited_in_the_queue_is_timed_from_its_first_job(self):
        # 954d3e5: env-tests created 11:01:39 UTC behind another run; its jobs: env-tests from 11:21:34, and
        # report-nightly-failure skipped, with a real start (12:03:10), not a zero time
        code, out, err = self.look('954d3e5')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('docs-check (run 50479328477): success, 19:01:45-19:06:33 GMT+8 (4m)', out)
        self.assertIn('env-tests (run 50479328423): success, 19:21:34-20:03:11 GMT+8 (41m)', out)

    def test_a_failed_run_fails_the_commit_while_another_still_goes_and_says_when_to_look_again(self):
        # 5a78dd5 at 16:04:43 UTC: env-tests failed pulling a build image (the registry's data limit), docs-check
        # was still going with both its jobs. The history of docs-check was captured later, so it holds that run
        # as passed too; now is long after, so docs-check is past its usual time and looked at again in RECHECK.
        code, out, err = self.look('5a78dd5')
        self.assertEqual((code, err), (1, ''))
        self.assertIn('env-tests (run 50508468523): failure, 00:02:40-00:03:47 GMT+8 (1m)', out)
        self.assertIn('docs-check (run 50508468386): in progress, started 00:02:41 GMT+8', out)
        self.assertIn('look again at', out.splitlines()[-1])

    def test_a_run_cancelled_before_any_job_started_keeps_its_own_start_and_fails_the_commit(self):
        # 87bf523: env-tests cancelled while it waited (no jobs at all); docs-check passed
        code, out, err = self.look('87bf523')
        self.assertEqual((code, err), (1, ''))
        self.assertIn('env-tests (run 50007932573): cancelled, 16:13:38-16:31:49 GMT+8 (18m)', out)
        self.assertIn('docs-check (run 50007932564): success, 16:13:40-16:18:20 GMT+8 (4m)', out)

    def test_runs_cancelled_after_their_jobs_started_are_timed_from_them(self):
        # a55688f: one pair of runs passed at 08:07 UTC, a second pair was cancelled a minute and a half in
        code, out, err = self.look('a55688f')
        self.assertEqual((code, err), (1, ''))
        for line in ('env-tests (run 48741979024): success, 16:07:05-16:54:39 GMT+8 (47m)',
                     'env-tests (run 48751031362): cancelled, 17:07:06-17:08:41 GMT+8 (1m)',
                     'docs-check (run 48741979058): success, 16:07:06-16:11:23 GMT+8 (4m)',
                     'docs-check (run 48751031366): cancelled, 17:07:06-17:08:41 GMT+8 (1m)'):
            self.assertIn(line, out)
        self.assertNotIn('look again', out)

if __name__ == '__main__':
    unittest.main()
