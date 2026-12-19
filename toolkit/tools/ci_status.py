"""One look at a commit's CI runs: each run's state and, for one still running, when it should end (GMT+8).

    python3 -I toolkit/tools/ci_status.py [COMMIT]    # COMMIT defaults to HEAD

Reads the runs with `gh run list --commit`, and for a run going or completed when its first job started
(`gh run view`), so that a wait in the queue is not counted in its start or its time; never before the run's
own start (a job that never ran may carry a zero time, one of an earlier attempt its old start). A run still
going is estimated from its workflow's usual time: the median of the last PAST successful runs of that
workflow on main, each from the run's own startedAt to updatedAt (on purpose: a job start for each would take
PAST more gh calls, and the median takes in a past run that waited in the queue); a queued one ends no sooner
than its usual time from now. While any run is not completed, the first was created under SETTLE ago, or
there is no run yet, the last line says when to look again, so one background `sleep` covers every run: the
latest estimated end, RECHECK from now for a run with no estimate ahead of it (no past successful run, or
already past its usual time), or SETTLE from now when there is no run. The `sleep` it gives is 60 s past that
time, so the runs have ended by the next look.

Exit codes, the first that holds: 2 a wrong command line, or git or gh failed or gave what this cannot
read (nothing is printed on stdout); 1 a run failed (or was cancelled or timed out), even while others
are still going (the last line then still says when to look again); 3 a run is still going, the commit
has no run yet, or its first run was created under SETTLE ago (more may still appear); 0 every run
completed and none failed.
A commit that changes only docs starts no env-tests (.github/workflows/env-tests.yml `paths`).
"""
import json
import statistics
import subprocess
import sys
from datetime import datetime, timedelta, timezone

GMT8 = timezone(timedelta(hours=8))
PAST = 5
SETTLE = timedelta(minutes=1)  # runs of one push are created within it; until then more may appear
RECHECK = timedelta(minutes=5)  # when to look again at a run with no estimate ahead of it
FIELDS = 'databaseId,name,status,conclusion,createdAt,startedAt,updatedAt'
PASSED = ('success', 'skipped', 'neutral')


def _time(text):
    return datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def _clock(dt):
    return dt.astimezone(GMT8).strftime('%H:%M:%S')


def _span(seconds):
    seconds = int(seconds)
    return f'{seconds // 60}m' if seconds >= 60 else f'{seconds}s'


def duration(r):
    return int((_time(r['updatedAt']) - _time(r['startedAt'])).total_seconds())


def typical(durations):
    return int(statistics.median(durations)) if durations else None


def report(runs, history, now):
    """Lines for the runs, and when to look again: when the last one not completed should end, or RECHECK from
    now for one with no estimate ahead of it, or SETTLE from now when there is no run (None when every run is
    completed). history maps a workflow name to the durations, in seconds, of its past successful runs."""
    lines, ends = [], []
    for r in sorted(runs, key=lambda r: r['name']):
        head = f"{r['name']} (run {r['databaseId']}):"
        usual = typical(history.get(r['name'], []))
        if r['status'] not in ('completed', 'in_progress'):  # queued, waiting, ...: gh may give no startedAt yet
            lines.append(f"{head} {r['status']} since {_clock(_time(r['createdAt']))} GMT+8")
            # it ends no sooner than its usual time from now
            ends.append(now + (RECHECK if usual is None else timedelta(seconds=usual)))
            continue
        started = _time(r['startedAt'])
        if r['status'] == 'completed':
            lines.append(f"{head} {r['conclusion']}, {_clock(started)}-{_clock(_time(r['updatedAt']))} GMT+8"
                         f" ({_span(duration(r))})")
            continue
        elapsed = (now - started).total_seconds()
        line = f"{head} in progress, started {_clock(started)} GMT+8, {_span(elapsed)} elapsed; "
        if usual is None:
            lines.append(line + 'no past successful run to estimate from')
            ends.append(now + RECHECK)
            continue
        end = started + timedelta(seconds=usual)
        if end > now:
            ends.append(end)
            lines.append(line + f'usually {_span(usual)}, ends about {_clock(end)} GMT+8, '
                                f'{_span((end - now).total_seconds())} left')
        else:
            lines.append(line + f'past its usual {_span(usual)} by {_span(elapsed - usual)}')
            ends.append(now + RECHECK)
    if not runs:  # none created yet, or none will be: look again once the push's runs would be there
        ends.append(now + SETTLE)
    settled = _settled_at(runs)
    if settled > now:
        lines.append(f'the first run was created under {_span(SETTLE.total_seconds())} ago: more runs may still appear')
        ends.append(settled)
    return lines, max(ends) if ends else None


def _settled_at(runs):
    return min(_time(r['createdAt']) for r in runs) + SETTLE if runs else datetime.min.replace(tzinfo=timezone.utc)


def exit_code(runs, now):
    if any(r['status'] == 'completed' and r['conclusion'] not in PASSED for r in runs):
        return 1
    if not runs or _settled_at(runs) > now or any(r['status'] != 'completed' for r in runs):
        return 3
    return 0


def _gh(*args):
    data = json.loads(subprocess.run(['gh', *args], check=True, capture_output=True, text=True).stdout)
    if not isinstance(data, list):
        raise ValueError(f'not a list of runs: {type(data).__name__}')
    return data


def _job_start(run_id):
    """When the first job of a run started (None before any did): a run's own startedAt also counts its wait
    in the queue, e.g. behind another run on main in the same concurrency group."""
    data = json.loads(subprocess.run(['gh', 'run', 'view', str(run_id), '--json', 'jobs'], check=True,
                                     capture_output=True, text=True).stdout)
    starts = [j['startedAt'] for j in data['jobs'] if j['status'] in ('in_progress', 'completed')]
    return min(starts, key=_time) if starts else None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) > 1 or (argv and argv[0].startswith('-')):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        sha = subprocess.run(['git', 'rev-parse', '--verify', (argv or ['HEAD'])[0] + '^{commit}'], check=True,
                             capture_output=True, text=True).stdout.strip()
        runs = _gh('run', 'list', '--commit', sha, '--json', FIELDS)
        for r in runs:
            if r['status'] in ('in_progress', 'completed'):  # a queued run has no job started yet
                job = _job_start(r['databaseId'])
                # never before the run's own start: a job that never ran may carry a zero time, and one of an
                # earlier attempt that was not run again its old start
                if job and _time(job) > _time(r['startedAt']):
                    r['startedAt'] = job
        history = {}
        for name in {r['name'] for r in runs if r['status'] != 'completed'}:
            past = _gh('run', 'list', '--workflow', name, '--branch', 'main', '--status', 'success',
                       '--limit', str(PAST), '--json', FIELDS)
            history[name] = [duration(p) for p in past]
        now = datetime.now(timezone.utc)
        lines, wake = report(runs, history, now)
        code = exit_code(runs, now)
        # every line is made before any is printed: one that cannot be made prints nothing (exit 2)
        out = [f'{sha[:7]} at {_clock(now)} GMT+8']
        if not runs:
            out.append('no run yet (none started, or no workflow covers what the commit changes)')
        out += lines
        if wake:
            out.append(f'look again at {_clock(wake)} GMT+8: sleep {int((wake - now).total_seconds()) + 60}')
    except (OSError, subprocess.CalledProcessError) as e:
        print(f'ci_status: {getattr(e, "stderr", None) or e}'.strip(), file=sys.stderr)
        return 2
    # gh gave what this cannot read: not JSON, nested too deeply, not runs as expected, or times out of range
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as e:
        print(f'ci_status: cannot read what gh gave: {e!r}', file=sys.stderr)
        return 2
    print('\n'.join(out))
    return code


if __name__ == '__main__':
    sys.exit(main())
