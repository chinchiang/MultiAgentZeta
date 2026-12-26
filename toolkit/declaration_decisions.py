"""The confirmation record of candidate test declarations (〈定義：候選測試宣告的確認紀錄〉, #193; TK-HRV-003,
TK-THR-004).

Interface:
  validate(record) -> the problems of a record, [] when it can be used
  last(record, commit, group_id, digest) -> the decision that holds for a declaration, or None
  proposals_problem(doc) -> why a candidate declarations file is not one, or None
  listed(proposals) -> the declarations of a candidate declarations file a person may decide on
  decide(record, proposals, test_ids, decision, confirmer, reason, now) -> the record with the decisions added
  decide_file(...) -> the same on the record in the control zone; returns its digest
  accepted(proposals, record) -> the accepted declarations as a ScanManifest takes them
  main(argv, out, err) -> the command line of toolkit/tools/declaration_decisions.py

A rule lists candidate test declarations (toolkit.candidate_declarations); none of them is used until a person
accepts it. A decision is bound to the commit, the candidate group and the digest of the declaration: a
declaration of another commit or group, or one whose content was changed, has no decision. The record only
grows, and the last decision on a declaration holds. The confirmer is a name the record declares: nothing here
asks a platform who that is, and whoever may write to the control zone may write an acceptance. What keeps
that from happening is who may write there, not this record.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import jsonschema

from toolkit import candidate_declarations, control, transport

FILE = 'declaration-decisions.json'
DECISIONS = ('accept', 'reject')
WHAT = 'confirmation record of candidate test declarations'
SCHEMA = json.loads((Path(__file__).parent / 'schemas' / 'declaration-decisions-v1.json').read_text(encoding='utf-8'))
_VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


# what a group with declarations says of its threat, for the run that uses one of them (threats.carried)
_OF_THE_THREAT = ('threat_id', 'requirement_id', 'resource', 'candidate_id', 'checklist_item', 'weakness', 'rule')


class Refused(Exception):
    """A decision the tool does not write: nothing was written or changed."""


def validate(record):
    """The problems of a confirmation record, [] when it can be used."""
    problems = [f'{"/".join(map(str, e.absolute_path)) or "(record)"}: {e.message}' for e in _VALIDATOR.iter_errors(record)]
    if problems:
        return problems
    return [f'decisions/{i}/decided_at: {d["decided_at"]!r} is not an ISO 8601 UTC time'
            for i, d in enumerate(record['decisions']) if control.utc_time(d['decided_at']) is None]


def last(record, commit, group_id, digest):
    """The decision that holds for the declaration with this digest, listed for this group at this commit: the
    last one the record has for the three together, or None. An earlier one stays in the record and is not it."""
    found = [d for d in record['decisions']
             if (d['commit'], d['group_id'], d['declaration_digest']) == (commit, group_id, digest)]
    return found[-1] if found else None


def proposals_problem(doc):
    """Why a candidate declarations file is not one this tool decides on, or None."""
    if not isinstance(doc, dict) or doc.get('rule') != candidate_declarations.RULE:
        return f'it is not a candidate declarations file of the rule {candidate_declarations.RULE}'
    if not all(control.nonempty_str(doc.get(k)) for k in ('commit', 'run_id')) or not isinstance(doc.get('groups'), list):
        return 'it has no commit, no run_id or no groups'
    seen = set()
    for g in doc['groups']:
        if not (isinstance(g, dict) and control.nonempty_str(g.get('group_id')) and isinstance(g.get('declarations'), list)
                and g.get('result') in candidate_declarations.RESULTS):
            return 'one of its groups has no group_id, no result or no declarations'
        if g['declarations'] and not (all(control.nonempty_str(g.get(k)) for k in _OF_THE_THREAT)
                                      and isinstance(g.get('candidate_ids'), list)):
            return f'the group {g["group_id"]} does not say which threat and candidates it was listed for'
        for entry in g['declarations']:
            said = entry.get('declaration') if isinstance(entry, dict) else None
            if not isinstance(said, dict) or not control.nonempty_str(said.get('test_id')):
                return f'a declaration of {g["group_id"]} is not a declaration with a test_id'
            if entry.get('digest') != control.json_digest(said):  # the content was changed after the rule listed it
                return (f'the declaration {said["test_id"]} of {g["group_id"]} does not have the digest the file gives '
                        f'it: its content was changed after it was listed')
            if said['test_id'] in seen:
                return f'the declaration {said["test_id"]} is in the file twice'
            seen.add(said['test_id'])
    return None


def listed(proposals):
    """The declarations of a candidate declarations file that a person may decide on, by test_id:
    {'group_id', 'result', 'declaration', 'digest'}. Refused when the file is not one, or was changed."""
    problem = proposals_problem(proposals)
    if problem:
        raise Refused(f'the candidate declarations file is not used: {problem}')
    return {entry['declaration']['test_id']: {'group_id': g['group_id'], 'result': g['result'],
                                              'declaration': entry['declaration'], 'digest': entry['digest']}
            for g in proposals['groups'] for entry in g['declarations']}


def decide(record, proposals, test_ids, decision, confirmer, reason, now):
    """The record with one decision added for each of the declarations named, in the order given. Refused, with
    nothing added, when the decision has no reason or no confirmer, names no declaration, names one the file does
    not hold or names one twice, or the group of one was not listed."""
    if decision not in DECISIONS:
        raise Refused(f'a decision is one of {", ".join(DECISIONS)}, not {decision!r}')
    if not control.nonempty_str(reason):
        raise Refused('a decision needs a reason; one without it is not written')
    if not control.nonempty_str(confirmer):
        raise Refused('a decision needs the name of who made it')
    if not test_ids:
        raise Refused('a decision names the declarations it is on, one by one; none was named')
    twice = sorted({t for t in test_ids if test_ids.count(t) > 1})
    if twice:
        raise Refused(f'{", ".join(twice)} named more than once')
    known = listed(proposals)
    unknown = [t for t in test_ids if t not in known]
    if unknown:
        raise Refused(f'{", ".join(unknown)} not in the candidate declarations file; a declaration the rule did not '
                      f'list cannot be decided on')
    unlisted = [t for t in test_ids if known[t]['result'] != 'listed']
    if unlisted:
        raise Refused(f'{", ".join(unlisted)} of a group whose result is not listed')
    added = [{'decision': decision, 'confirmer': confirmer.strip(), 'decided_at': now, 'reason': reason.strip(),
              'commit': proposals['commit'], 'group_id': known[t]['group_id'], 'declaration_digest': known[t]['digest']}
             for t in test_ids]
    return {'schema_version': '1', 'decisions': [*record['decisions'], *added]}


def _current(path, source_root):
    record = control.current(path, source_root, WHAT)
    problems = validate(record)
    if problems:
        raise control.RecordUnusable(f'{path} is not a valid {WHAT}: ' + '; '.join(problems))
    return record


def decide_file(path, proposals, test_ids, decision, confirmer, reason, now, source_root, new=False):
    """decide() on the record at path, a control-zone record outside source_root. new starts a record and never
    replaces one; without it the record must exist, since a new one in its place would drop the decisions in
    it. Returns the record's digest, for the ScanManifest to reference."""
    if new:  # where the record may be is checked when it is written (control.write)
        if control.present(path):  # RecordUnusable when one may be there but cannot be reached
            raise control.RecordUnusable(f'{path} exists; a new record never replaces one, which would drop the '
                                         f'decisions in it')
        record = {'schema_version': '1', 'decisions': []}
    else:
        record = _current(path, source_root)
    record = decide(record, proposals, test_ids, decision, confirmer, reason, now)
    try:
        return control.write(path, record, source_root, WHAT)
    except OSError as e:
        raise control.RecordUnusable(f'{path} cannot be written: {e}') from e


def _seal_key(manifest):
    """The key of the seal of the report directory, from the ScanManifest of its run (scan_cli.seal_key); refused
    when it gives none, so a run that referenced no secret salt has no declarations to decide on
    (〈定義：候選測試宣告的確認紀錄〉 寫入, #218)."""
    from toolkit import scan_cli  # not at the top: the scan is not needed to read a record
    try:
        return scan_cli.seal_key(manifest)
    except ValueError as e:
        raise Refused(str(e)) from e


def _proposals_file(path, key):
    """The candidate declarations file at path, from a report directory whose seal still holds under key: a file
    changed after the run wrote it is not decided on, and neither is one whose seal was made again (#218)."""
    from toolkit import scan_cli  # not at the top: the scan is not needed to read a record
    path = Path(path)
    if path.name != candidate_declarations.FILE:
        raise Refused(f'{path} is not a {candidate_declarations.FILE} of a report directory')
    changed = scan_cli.seal_problems(path.parent, key)
    if changed:
        raise Refused(f'the report directory {path.parent} does not match its seal: ' + '; '.join(changed))
    try:
        return transport.read_json(path)
    except transport.MISSING as e:  # missing, which is not unreadable
        raise Refused(f'{path} does not exist') from e
    except (OSError, ValueError) as e:
        raise Refused(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e


def _parser():
    parser = argparse.ArgumentParser(
        prog='python3 -I toolkit/tools/declaration_decisions.py',
        description='Accept or reject candidate test declarations (〈定義：候選測試宣告的確認紀錄〉).')
    actions = parser.add_subparsers(dest='action', required=True)
    for name in (*DECISIONS, 'list', 'export'):
        p = actions.add_parser(name)
        p.add_argument('--proposals', required=True, help=f'the {candidate_declarations.FILE} of a sealed report directory')
        p.add_argument('--record', required=True, help='the confirmation record, in the control zone')
        p.add_argument('--project', required=True, help='the sample source, which the record must stay out of')
        p.add_argument('--manifest', required=True,
                       help="the ScanManifest of the run that wrote the report directory; its secret salt keys the seal")
        if name in ('list', 'export'):
            continue
        p.add_argument('--declaration', action='append', default=[], metavar='TEST_ID',
                       help='the test_id of a declaration to decide on; give it once for each declaration')
        p.add_argument('--confirmer', required=True, help='who decides: the name the record will carry')
        p.add_argument('--reason', required=True, help='why; a decision without a reason is not written')
        p.add_argument('--new', action='store_true', help='start a new confirmation record; never replaces one')
    return parser


def _list(proposals, record, out):
    """Each declaration of the file with the decision that holds for it."""
    for test_id, entry in listed(proposals).items():
        held = last(record, proposals['commit'], entry['group_id'], entry['digest']) if record else None
        state = f'{held["decision"]} by {held["confirmer"]} at {held["decided_at"]}' if held else 'undecided'
        if entry['result'] != 'listed':
            state = f'not open to a decision: its group is {entry["result"]}'
        said = entry['declaration']
        print(f'{test_id}\t{entry["group_id"]}\t{said.get("template_id")}\t{said.get("actor_ref")}\t'
              f'{said.get("resource_ref")}\t{state}', file=out)


def accepted(proposals, record):
    """The declarations of the file whose decision that holds is an acceptance, each with the candidate_group
    field a ScanManifest gives it (〈定義：威脅清單與受控轉換〉 候選來源的宣告), in the order of the file."""
    return [{**entry['declaration'], 'candidate_group': entry['group_id']} for entry in listed(proposals).values()
            if (last(record, proposals['commit'], entry['group_id'], entry['digest']) or {}).get('decision') == 'accept']


def _export(proposals_path, proposals, record_path, record, out):
    """What a ScanManifest takes to use the accepted declarations: the two references and the declarations."""
    json.dump({'candidate_declarations': {'path': str(Path(proposals_path).resolve()), 'digest': control.file_digest(proposals_path)},
               'declaration_decisions': {'path': str(Path(record_path).resolve()), 'digest': control.file_digest(record_path)},
               'tests': accepted(proposals, record)}, out, ensure_ascii=False, indent=2)
    out.write('\n')


def main(argv, out, err=None, now=None):
    """The command line. accept and reject write one decision for each --declaration and print the record's new
    digest on out, for the ScanManifest; list prints the declarations and what holds for each; export prints the
    two references and the accepted declarations as a ScanManifest takes them. Why nothing was
    done goes to err (out when none is given). Returns the exit status: 0, or 1 when nothing was written."""
    err = out if err is None else err
    args = _parser().parse_args(argv)
    try:
        proposals = _proposals_file(args.proposals, _seal_key(args.manifest))
        if args.action == 'export':  # read only: what to put in the ScanManifest of the run that uses them
            _export(args.proposals, proposals, args.record, _current(args.record, args.project), out)
            return 0
        if args.action == 'list':
            control.outside_source(args.record, args.project, WHAT)
            _list(proposals, _current(args.record, args.project) if control.present(args.record) else None, out)
            return 0
        digest = decide_file(args.record, proposals, args.declaration, args.action, args.confirmer, args.reason,
                             now or control.utc_text(datetime.now(timezone.utc)), args.project, new=args.new)
    except (Refused, control.RecordUnusable) as e:
        print(f'nothing was written: {e}', file=err)
        return 1
    print(f'{args.action}ed {len(args.declaration)} declaration(s)', file=out)
    print(f'confirmation record {args.record}: {digest}', file=out)
    return 0
