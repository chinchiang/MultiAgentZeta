"""The review record (〈定義：覆核紀錄〉): review decisions kept in the control zone.

Decisions come only from the platform's structured events: a predefined label, and the account the
platform reports as having added it. The roles record says which accounts may make which review;
free text is kept as the reason and never read as a decision (TK-HRV-003, TK-HRV-004).
"""
import argparse
import copy
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jsonschema

from toolkit import control, report

SCHEMAS = Path(__file__).parent / 'schemas'
SCHEMA = json.loads((SCHEMAS / 'review-record-v1.json').read_text(encoding='utf-8'))
ROLES_SCHEMA = json.loads((SCHEMAS / 'review-roles-v1.json').read_text(encoding='utf-8'))
_VALIDATORS = {
    id(SCHEMA): jsonschema.Draft202012Validator(SCHEMA),
    id(ROLES_SCHEMA): jsonschema.Draft202012Validator(ROLES_SCHEMA),
}

# 〈定義：覆核紀錄〉 選項: the predefined platform label of each option of 候選問題覆核.
OPTION_OF_LABEL = {'review:approve': 'approve', 'review:reject': 'reject',
                   'review:evidence-pending': 'evidence_pending'}
ROLE_FOR = {'candidate_finding': 'security'}  # 〈定義：覆核類型〉 候選問題覆核: 資安人員
# 〈定義：覆核紀錄〉 期限與逾期: from when the review starts; 原型量測後核定 (TK-HRV-008).
DEADLINES = {'candidate_finding': timedelta(days=7)}

# 〈定義：第二人核准〉 (TK-REQ-014): a relaxation is proposed by the application owner and approved or rejected
# by security or the designated second approver, never by an account that proposed it.
RELAXATION = 'relaxation'
RELAXATION_OPTION_OF_LABEL = {'relaxation:propose': 'propose', 'relaxation:approve': 'approve', 'relaxation:reject': 'reject'}
RELAXATION_ROLES = {'propose': {'app_owner'}, 'approve': {'security', 'second_approver'},
                    'reject': {'security', 'second_approver'}}
LABELS_OF = {'candidate_finding': OPTION_OF_LABEL, RELAXATION: RELAXATION_OPTION_OF_LABEL}
# 定期覆核: how long a relaxation may stay approved by one person before the report marks it overdue.
PERIODIC_REVIEW = timedelta(days=30)


def _schema_problems(schema, doc):
    validator = _VALIDATORS.get(id(schema)) or jsonschema.Draft202012Validator(schema)
    return [f'{"/".join(map(str, e.absolute_path)) or "(record)"}: {e.message}'
            for e in validator.iter_errors(doc)]


def _roles(path, digest, source_root):
    """The review roles record at path (〈定義：覆核紀錄〉 角色), checked against its schema."""
    roles = control.read(path, digest, source_root, 'review roles record')
    problems = _schema_problems(ROLES_SCHEMA, roles)
    if not problems and control.utc_time(roles['issued_at']) is None:
        problems = [f'issued_at: {roles["issued_at"]!r} is not an ISO 8601 UTC time']
    if problems:
        raise control.RecordUnusable(f'{path} is not a valid review roles record: ' + '; '.join(problems))
    return roles


def _write(path, record, source_root):
    """control.write() of the review record; a file system that refuses it makes the record unusable."""
    try:
        return control.write(path, record, source_root, 'review record')
    except OSError as e:
        raise control.RecordUnusable(f'{path} cannot be written: {e}') from e


def _current(path, source_root):
    """The review record at path as it is now, checked like a referenced one (〈定義：覆核紀錄〉)."""
    record = control.current(path, source_root, 'review record')
    problems = validate(record)
    if problems:
        raise control.RecordUnusable(f'{path} is not a valid review record: ' + '; '.join(problems))
    return record


def _proposers(item):
    """The accounts that have proposed a relaxation (〈定義：第二人核准〉 曾提出): every account that put the propose label
    on it, whether the attempt was accepted or refused."""
    return {e['by']['id'] for kind in ('decisions', 'rejected') for e in item[kind] if e['option'] == 'propose'}


def _decision_problems(record):
    """What the toolkit could never have written into a review record (#114): an option of another review type, or a
    relaxation decided with no accepted proposal before it, or by an account that has proposed it. Such a record
    is refused, not applied, so a run is blocked in preflight instead of failing half way."""
    problems = []
    for i, item in enumerate(record['items']):
        options = set(LABELS_OF[RELAXATION if item['review_type'] == RELAXATION else 'candidate_finding'].values())
        for kind in ('decisions', 'rejected'):
            problems += [f'items/{i}/{kind}/{n}: option {e["option"]!r} is not one of a {item["review_type"]} review'
                         for n, e in enumerate(item[kind]) if e['option'] not in options]
        if item['review_type'] != RELAXATION:
            continue
        def when(e):  # the order the platform reported the events in
            return control.utc_time(e['at']), e['event_id']
        attempts = [e for kind in ('decisions', 'rejected') for e in item[kind] if e['option'] == 'propose']
        proposed = False
        for n, d in enumerate(item['decisions']):
            if d['option'] == 'propose':
                proposed = True
                continue
            # 曾提出 is about what happened before this decision: a later refused attempt does not undo it
            proposers = {e['by']['id'] for e in attempts if when(e) < when(d)}
            if not proposed:
                problems.append(f'items/{i}/decisions/{n}: a relaxation is decided only after it was proposed')
            elif d['by']['id'] in proposers:
                problems.append(f'items/{i}/decisions/{n}: account {d["by"]["id"]} proposed this relaxation and cannot '
                                f'decide it (TK-REQ-014)')
    return problems


def validate(record):
    """Problems of a review record (〈定義：覆核紀錄〉): its schema, then its times, which deadlines and the order of
    decisions are computed from (ISO 8601 UTC), then what the toolkit could not have written (_decision_problems).
    An empty list means it can be used."""
    problems = _schema_problems(SCHEMA, record)
    if problems:
        return problems
    times = [('synced_at', record['synced_at'])] if 'synced_at' in record else []
    for i, item in enumerate(record['items']):
        times.append((f'items/{i}/opened_at', item['opened_at']))
        for kind in ('decisions', 'rejected'):
            times += [(f'items/{i}/{kind}/{n}/at', e['at']) for n, e in enumerate(item[kind])]
        for n, d in enumerate(item['decisions']):
            times += [(f'items/{i}/decisions/{n}/reason_comments/{k}/updated_at', c.get('updated_at'))
                      for k, c in enumerate(d['reason_comments'])]
    problems = [f'{where}: {value!r} is not an ISO 8601 UTC time' for where, value in times
                if control.utc_time(value) is None]
    return problems or _decision_problems(record)  # its order checks read the times, so they come after


class ReportUnusable(Exception):
    """A report publish cannot use: report.validate() finds problems in it."""


class PlatformError(Exception):
    """The platform could not be reached or did not answer as expected."""


class PublishFailed(Exception):
    """A publish stopped part-way; the issues opened before it are in the record."""


class SyncFailed(Exception):
    """A sync stopped part-way; the items written before it stay in the record."""


@dataclass(frozen=True)
class LabelEvent:
    """A label added or removed on the platform (action 'labeled' or 'unlabeled'), by the account the
    platform reports; id is the platform's event id."""
    id: int
    action: str
    actor_id: int
    actor_login: str
    label: str
    at: str


@dataclass(frozen=True)
class Comment:
    id: int
    author_id: int
    author_login: str
    body: str
    created_at: str
    updated_at: str


def _roles_of(roles, account_id):
    """The review roles of an account, matched by its numeric id; the login is only shown (〈定義：覆核紀錄〉 角色)."""
    for a in roles['accounts']:
        if a['id'] == account_id:
            return set(a['roles'])
    return set()


def _platform_time(value):
    """A time the platform reported, as an aware datetime; one that is not ISO 8601 UTC is the platform's error."""
    t = control.utc_time(value)
    if t is None:
        raise PlatformError(f'the platform reported {value!r}, which is not an ISO 8601 UTC time')
    return t


def _sync_item(item, roles, platform):
    """Append to item the decisions and rejected attempts its issue reports since the last sync: an account
    without the review's role, or with no comment that says something since the last decision, is a rejected
    attempt. The
    platform's times are whole seconds, so a comment in the label's second counts, and in the second of the
    last decision belongs to that one
    (〈定義：覆核紀錄〉 選項, 身分, 角色, 理由)."""
    relaxation = item['review_type'] == RELAXATION
    labels = LABELS_OF[item['review_type']]
    comments = [(_platform_time(c.created_at), c) for c in platform.comments(item['issue'])]
    for _, c in comments:  # kept in the record with a decision, so checked before any is written
        _platform_time(c.updated_at)
    events = sorted(platform.label_events(item['issue']), key=lambda e: (_platform_time(e.at), e.id))
    since = control.utc_time(item['decisions'][-1]['at']) if item['decisions'] else None
    seen = {e['event_id'] for e in item['decisions'] + item['rejected']}
    for event in events:
        option = labels.get(event.label)
        if event.action != 'labeled' or option is None:
            continue  # only adding a decision label is a decision; removing one is not
        if event.id in seen:
            continue  # recorded by an earlier sync; the record only grows
        entry = {'event_id': event.id, 'option': option,
                 'by': {'id': event.actor_id, 'login': event.actor_login}, 'at': event.at}
        allowed = RELAXATION_ROLES[option] if relaxation else {ROLE_FOR[item['review_type']]}
        if not allowed & _roles_of(roles, event.actor_id):
            item['rejected'].append({**entry, 'problem': 'no_role'})
            continue
        if relaxation:  # 核准者不得是提出者: checked on the accounts the platform reported, both ways
            # 曾提出: an account that put the propose label on it has proposed it, even if the attempt was refused (#114)
            proposers = _proposers(item)
            deciders = {d['by']['id'] for d in item['decisions'] if d['option'] != 'propose'}
            if option != 'propose' and not any(d['option'] == 'propose' for d in item['decisions']):
                item['rejected'].append({**entry, 'problem': 'no_proposal'})
                continue
            if event.actor_id in (deciders if option == 'propose' else proposers):
                item['rejected'].append({**entry, 'problem': 'self_approval'})
                continue
        at = _platform_time(event.at)
        # A comment of nothing but white space gives no reason (〈定義：覆核紀錄〉 理由).
        reasons = [c for t, c in comments if c.author_id == event.actor_id and (since is None or t > since) and t <= at
                   and isinstance(c.body, str) and c.body.strip()]
        if not reasons:
            item['rejected'].append({**entry, 'problem': 'no_reason'})
            continue
        item['decisions'].append({**entry, 'reason': '\n\n'.join(c.body for c in reasons),
                                  'reason_comments': [{'id': c.id, 'updated_at': c.updated_at} for c in reasons]})
        since = at


def sync(record, roles, platform):
    """The record with the decisions the platform reports on each item's issue, checked against roles
    (〈定義：覆核紀錄〉)."""
    record = copy.deepcopy(record)
    for item in record['items']:
        _sync_item(item, roles, platform)
    return record


def _item_for(record, finding):
    """The record's item for a finding: same fingerprint, fingerprint version and requirement version
    (TK-DAT-013 1); a revised requirement or fingerprint algorithm starts a new review."""
    key = finding['fingerprint'], finding['fingerprint_version'], finding['requirement_version']
    for item in record['items']:
        if item['review_type'] == RELAXATION:
            continue
        if (item['fingerprint'], item['fingerprint_version'],
                item['versions']['requirement_version']) == key:
            return item
    return None


def relaxation(kind, subject, version, content):
    """A relaxation as the report and the review record name it (〈定義：第二人核准〉): what it is about and the
    digest of what it says. A change of the content is another relaxation, which nobody has approved."""
    digest = control.json_digest(content)
    return {'kind': kind, 'subject': subject, 'version': version, 'content_digest': digest}


def _relaxation_item(record, r):
    key = RELAXATION, r['kind'], r['subject'], r['version'], r['content_digest']
    for item in (record or {}).get('items', []):
        if (item['review_type'], item.get('kind'), item.get('subject'), item.get('version'),
                item.get('content_digest')) == key:
            return item
    return None


def approval(record, r, now):
    """The second approval of a relaxation as the report shows it (TK-REQ-014). Without an approve or reject
    by a second person it is a single approval: it still applies, and once it has been open for longer than
    PERIODIC_REVIEW it is overdue for its periodic review. now is an ISO 8601 UTC time."""
    item = _relaxation_item(record, r)
    if item is None:
        return {'state': 'single_approval', 'issue': None, 'opened_at': None, 'review_due': None, 'overdue': False,
                'proposed_by': []}
    due = control.utc_time(item['opened_at']) + PERIODIC_REVIEW
    proposals = [d for d in item['decisions'] if d['option'] == 'propose']
    decided = [d for d in item['decisions'] if d['option'] != 'propose']
    shown = {'state': {'approve': 'approved', 'reject': 'rejected'}[decided[-1]['option']] if decided else 'single_approval',
             'issue': item['issue'], 'opened_at': item['opened_at'], 'review_due': control.utc_text(due),
             'overdue': not decided and control.utc_time(now) > due,
             'proposed_by': [d['by'] for d in proposals]}
    if decided:
        d = decided[-1]
        shown['decision'] = {'option': d['option'], 'by': d['by'], 'at': d['at'], 'reason': d['reason']}
    return shown


def _publish_relaxation(record, r, report_doc, platform, now):
    """Open the issue and add the item of a relaxation the record has no item for (〈定義：第二人核准〉)."""
    if _relaxation_item(record, r):
        return
    title, body = report.render_relaxation_issue(r, report_doc, RELAXATION_OPTION_OF_LABEL)
    number = platform.create_issue(title, body)
    record['items'].append({'review_type': RELAXATION, 'kind': r['kind'], 'subject': r['subject'], 'version': r['version'],
                            'content_digest': r['content_digest'], 'issue': number, 'opened_at': now,
                            'decisions': [], 'rejected': []})


def _checked(report_doc):
    problems = report.validate(report_doc)
    if problems:
        raise ReportUnusable('the report is not valid; no issue was opened: ' + '; '.join(problems))
    return report_doc


def _publish_finding(record, finding, report_doc, platform, now):
    """Open the issue and add the item of a finding the record has no item for (〈定義：覆核紀錄〉 項目, 工單)."""
    if _item_for(record, finding):
        return  # already under review; its item and issue carry on
    title, body = report.render_review_issue(finding, report_doc, OPTION_OF_LABEL)
    number = platform.create_issue(title, body)
    record['items'].append({
        'review_type': 'candidate_finding', 'fingerprint': finding['fingerprint'],
        'fingerprint_version': finding['fingerprint_version'], 'issue': number, 'opened_at': now,
        'versions': {'requirement_id': finding['requirement_id'],
                     'requirement_version': finding['requirement_version'],
                     'commit': report_doc['commit'], 'run_id': report_doc['run_id']},
        'decisions': [], 'rejected': []})


def publish(record, report_doc, platform, now):
    """The record with an item, and an issue on the platform, for each finding of the report that has
    none; now is when the review starts."""
    record = copy.deepcopy(record)
    for finding in _checked(report_doc)['findings']:
        _publish_finding(record, finding, report_doc, platform, now)
    for r in report_doc.get('relaxations', []):
        _publish_relaxation(record, r, report_doc, platform, now)
    return record


def sync_file(path, roles_path, roles_digest, platform, now, source_root):
    """sync() on the review record at path, with the roles record at roles_path; both are control-zone
    records outside source_root. Each item is written whole as soon as it is read; a sync that fails part-way
    keeps what it wrote (〈定義：覆核紀錄〉 同步失敗). Returns the digest of the record written."""
    roles = _roles(roles_path, roles_digest, source_root)
    record = _current(path, source_root)
    for item in record['items']:
        try:
            _sync_item(item, roles, platform)
        except PlatformError as e:
            raise SyncFailed(f'sync stopped at issue {item["issue"]}: {e}; the items before it are written, '
                             f'the last complete sync is {record.get("synced_at") or "none"}') from e
        _write(path, record, source_root)  # each item whole, as soon as it is read
    record['synced_at'] = now
    return _write(path, record, source_root)


def publish_file(path, report_doc, platform, now, source_root, new=None):
    """publish() on the review record at path, a control-zone record outside source_root. new
    ({'platform', 'repo'}) starts a record; without it the record must exist (〈定義：覆核紀錄〉 建立與遺失).
    Each opened issue is written at once, so a publish that fails part-way loses none (同步失敗). Returns
    its digest."""
    if new:
        control.outside_source(path, source_root, 'review record')  # before any issue is opened
        if Path(path).exists():
            raise control.RecordUnusable(f'{path} exists; a new review record never replaces one, which would '
                                         f'drop the decisions in it')
        record = {'schema_version': '1', 'platform': new['platform'], 'repo': new['repo'], 'items': []}
    else:
        record = _current(path, source_root)
    _checked(report_doc)
    digest = _write(path, record, source_root)  # before any issue is opened: the record can be written
    subjects = [(f['id'], _publish_finding, f) for f in report_doc['findings']]
    subjects += [(f'the relaxation of {r["subject"]}', _publish_relaxation, r) for r in report_doc.get('relaxations', [])]
    for name, open_issue, subject in subjects:
        opened = len(record['items'])
        try:
            open_issue(record, subject, report_doc, platform, now)
        except PlatformError as e:
            raise PublishFailed(f'publish stopped at {name}: {e}; the issues opened before it are in '
                                f'the record, run publish again for the rest') from e
        try:
            digest = _write(path, record, source_root)  # an opened issue is never lost
        except control.RecordUnusable as e:
            numbers = [i['issue'] for i in record['items'][opened:]]
            raise PublishFailed(f'issue {numbers} was opened but {e}; add it to the record by hand') from e
    return digest


def _review_of(item, now):
    """A finding's review as the report shows it: its state, and the current decision when there is one.
    Past its deadline an undecided review is overdue; that changes nothing else (TK-HRV-007)."""
    if item is None:
        return {'state': 'pending'}
    shown = {'opened_at': item['opened_at']}
    if not item['decisions']:
        late = control.utc_time(now) > control.utc_time(item['opened_at']) + DEADLINES[item['review_type']]
        return {'state': 'overdue' if late else 'pending', **shown}
    d = item['decisions'][-1]
    return {'state': report.DECISION_STATES[d['option']], **shown,
            'decision': {'option': d['option'], 'by': d['by'], 'at': d['at'], 'reason': d['reason']}}


def apply(report_doc, record, ref, now):
    """The report with each finding's review state and current decision from the review record at ref
    ({path, digest}); without a record every finding waits for review. A decision only ever makes the status
    more cautious: evidence_pending lowers confirmed to evidence_pending (〈定義：覆核紀錄〉 目前的決定).
    Past its deadline an undecided review is overdue (期限與逾期)."""
    doc = copy.deepcopy(report_doc)
    for finding in doc['findings']:
        item = _item_for(record, finding) if record else None
        finding['review'] = _review_of(item, now)
        if finding['review']['state'] == 'evidence_pending' and finding['status'] == 'confirmed':
            finding['status'] = 'evidence_pending'  # a decision only ever makes the status more cautious
    doc['review_record'] = dict(ref) if ref else None  # null: this run used no review record
    states = [f['review']['state'] for f in doc['findings']]
    doc['review_summary'] = {s: states.count(s) for s in report.FINDING_REVIEW_STATES}
    return doc


TOKEN_VARIABLE = 'MAZ_REVIEW_GITHUB_TOKEN'


def _parser():
    parser = argparse.ArgumentParser(prog='python3 -I toolkit/tools/review_record.py',
                                     description='Keep the review record (〈定義：覆核紀錄〉) in step with the platform.')
    actions = parser.add_subparsers(dest='action', required=True)
    for name in ('publish', 'sync'):
        p = actions.add_parser(name)
        p.add_argument('--record', required=True, help='the review record, in the control zone')
        p.add_argument('--repo', required=True, help='OWNER/NAME of the repository the issues are on')
        p.add_argument('--project', required=True, help='the sample source, which the records must stay out of')
    publish = actions.choices['publish']
    publish.add_argument('--report', required=True, help='the JSON report whose findings get an issue')
    publish.add_argument('--new', action='store_true', help='start a new review record; never replaces one')
    sync = actions.choices['sync']
    sync.add_argument('--roles', required=True, help='the review roles record, in the control zone')
    sync.add_argument('--roles-digest', required=True, help='its digest')
    return parser


def _report(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as e:
        raise ReportUnusable(f'the report {path} cannot be read: {e}') from e


def main(argv, environ, platform_factory, out, err=None):
    """The command line. platform_factory(repo, token) gives the platform; the token comes from
    MAZ_REVIEW_GITHUB_TOKEN and is never printed or written, and without it nothing is done. A record kept
    for another platform or repository is not used: its issue numbers mean other issues there
    (〈定義：覆核紀錄〉 身分, 工單). The record's new digest goes to out; why nothing was done, or why it
    failed, goes to err (out when none is given). Returns the exit status."""
    err = out if err is None else err
    args = _parser().parse_args(argv)
    token = environ.get(TOKEN_VARIABLE)
    if not token:
        print(f'{TOKEN_VARIABLE} is not set: nothing was {args.action}ed and nothing was written', file=err)
        return 2
    now = control.utc_text(datetime.now(timezone.utc))
    try:
        if not (args.action == 'publish' and args.new):
            kept = _current(args.record, args.project)
            if (kept['platform'], kept['repo']) != ('github', args.repo):
                raise control.RecordUnusable(
                    f'{args.record} is kept for {kept["platform"]} {kept["repo"]}, not github {args.repo}: its '
                    f'issue numbers mean other issues there')
        platform = platform_factory(args.repo, token)
        if args.action == 'sync':
            digest = sync_file(args.record, args.roles, args.roles_digest, platform, now, args.project)
        else:
            new = {'platform': 'github', 'repo': args.repo} if args.new else None
            digest = publish_file(args.record, _report(args.report), platform, now, args.project, new=new)
    except (SyncFailed, PublishFailed, control.RecordUnusable, ReportUnusable) as e:
        print(f'{args.action} failed: {e}', file=err)
        return 1
    print(f'review record {args.record}: {digest}', file=out)
    return 0
