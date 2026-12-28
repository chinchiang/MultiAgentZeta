"""Execute the supplemental release controls. A passing selection is not full conformance."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from toolkit import transport

# Each selection runs under the same Python as the acceptance set on a clean E1 host.
# E2 is outside v0.1. Synthetic readback cannot certify an actual project.
SUITES = {
    'AG-03': ('sandbox.SandboxEnv', 'e1.IsolationProblems', 'e1.BuildInTheSandboxEnv'),
    'AG-04': ('budget.CostLedgerTests', 'model_review_path.AModelCannotRaiseTheRunsLimits'),
    'AG-05': ('resume', 'e1.StoppingTheStackIsNotBrokenInto', 'scan.AbortedRunEnv', 'report.AbortAndCleanup'),
    'AG-06': ('report.TheMinimumEvidencePackage', 'report.EvidenceReferences', 'scan.CommitBindingEnv'),
    'AG-07': ('coverage', 'report.UnsupportedItems'),
    'AG-09': ('release_controls.Ownership', 'authorization.RunProblem.test_the_sample_and_the_environment_must_be_targets',),
    'AG-10': ('observation_isolation', 'e1.ObserverRoleEnv', 'scan.EvidenceChannelsEnv'),
    'AG-11': ('model_review', 'budget.InputBudgetTests', 'model_review_path.WhatATaskComesTo'),
    'AG-12': ('confirmation_list_cli', 'review.ApplyToReport', 'review.SyncIgnoresWhatIsNotADecision', 'second_approval.ProposingAndApproving'),
    'AG-13': ('confirmation', 'policy', 'scan.PendingS2VulnerableEnv'),
    'AG-14': ('report.TheWholeReportIsTyped', 'candidate_dedup', 'model_review_path.TheGateIntoTheThreatList'),
    'AG-15': ('model_registry', 'openai_adapter.TheRequest', 'openai_adapter.TheResponse',
              'openai_adapter.TheCapabilityProbe', 'openai_adapter.TheCommandLine',
              'claude_adapter.TheRequest', 'claude_adapter.TheResponse',
              'claude_adapter.TheCapabilityProbe', 'claude_adapter.TheRegistryAndTheCommandLine'),
    'AG-18': ('routing',),
    'AG-19': ('authorization.Validate', 'e1.RecipeRequired', 'e1.ServiceImageGate', 'e1.ResetEnv'),
    'AG-20': ('threats', 'injection.TheControllerAdoptsNoRequestOfTheModel'),
    'AG-22': ('acceptance.TheGroundTruth', 'acceptance.CriticalCases', 'acceptance.TheRepositorysOwnCases'),
    'AG-23': ('inventory', 'injection.SecondOrderInjection', 'e1.OneEnvironmentPerHost'),
}
PRIMARY = {'AG-01', 'AG-02', 'AG-08', 'AG-16', 'AG-17', 'AG-21'}


class Results(unittest.TextTestResult):
    def __init__(self, *args):
        super().__init__(*args)
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def cases(suite):
    for case in suite:
        if isinstance(case, unittest.TestSuite):
            yield from cases(case)
        else:
            yield case.id()


def check(selectors, stream):
    loaded = [unittest.TestLoader().loadTestsFromName('toolkit.tests.test_' + name) for name in selectors]
    expected = [list(cases(suite)) for suite in loaded]
    ids = sum(expected, [])
    result = unittest.TextTestRunner(stream=stream, resultclass=Results).run(unittest.TestSuite(loaded))
    ok = (bool(ids) and all(expected) and len(ids) == len(set(ids)) and result.wasSuccessful()
          and not result.skipped and not result.expectedFailures and sorted(result.passed) == sorted(ids))
    return {'result': 'passed' if ok else 'not_passed', 'selected': ids, 'passed': result.passed,
            'skipped': len(result.skipped), 'errors': len(result.errors), 'failures': len(result.failures)}


def collect():
    definitions = transport.read_json(ROOT / 'docs/toolkit/tools/groups.json')['groups']
    expected = {g['id'] for g in definitions}
    if set(SUITES) | PRIMARY != expected or set(SUITES) & PRIMARY:
        raise ValueError('acceptance group selection differs from the specification')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    groups = {}
    for group, selectors in SUITES.items():
        record = groups[group] = check(selectors, sys.stderr)
        print(group, record['result'], len(record['passed']), '/', len(record['selected']), flush=True)
    passed = all(r['result'] == 'passed' for r in groups.values())
    doc = {'commit': revision, 'groups': groups, 'selected_checks_passed': passed,
           'scope': 'supplemental v0.1 controls only, not release approval',
           'limitations': ['AG-09 replays synthetic ownership evidence only', 'AG-15 uses offline adapter fixtures',
                           'AG-22 checks finite controls only, not population inference']}
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    doc = collect()
    args.out.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    return 0 if doc['selected_checks_passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
