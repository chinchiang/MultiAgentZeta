"""Why a run's cases have no verdict, for the failure message of a test that compares results.

A report keeps the reasons; a test that only compares results would print "blocked" and nothing more, and a CI
log would then not say why (8774d1d's env-tests). Shared by test_scan, test_scan_cli and test_acceptance.
"""


def why_not_judged(rep):
    """Each case without a verdict with its error, the run's status reason, the abort's reason, and every stage
    that ended without completing (a stage that was not run says nothing of its own)."""
    lines = [f'{e["test_id"]}: {e["result"]}: {e.get("error")}' for e in rep.get('execution_records', [])
             if e.get('result') not in ('passed', 'failed')]
    if rep.get('status_reason'):
        lines.append(f'run {rep.get("status")}: {rep["status_reason"]}')
    if rep.get('abort'):
        lines.append(f'abort by the {rep["abort"]["source"]}: {rep["abort"]["reason"]}')
    lines += [f'stage {s["stage"]} {s["status"]}: {s["reason"]}' for s in rep.get('stages', [])
              if s.get('status') not in ('completed', 'not_run') and s.get('reason')]
    return 'why not judged:\n  ' + '\n  '.join(lines) if lines else 'every case was judged'
