"""Manage the control-zone confirmation list (〈定義：確認清單〉, TK-REQ-001, TK-REQ-004, TK-REQ-009).

    python3 -I toolkit/tools/confirmation_list.py generate  --control-dir CONTROL_DIR
    python3 -I toolkit/tools/confirmation_list.py update    --control-dir CONTROL_DIR
    python3 -I toolkit/tools/confirmation_list.py reference --control-dir CONTROL_DIR
    python3 -I toolkit/tools/confirmation_list.py status    --control-dir CONTROL_DIR

The tool only creates pending items, updates scope/template/expiry transitions, validates human edits, and
records the list's digest in manifest.json. It never writes accepted, modified, or not_applicable on behalf
of the application owner (TK-REQ-009), and it never signs: the owner signs the list once they have reviewed it,
with the key toolkit/trusted-signers lists for them (〈定義：確認清單〉 簽章, #215),

    ssh-keygen -Y sign -f OWNER_KEY -n MultiAgentZeta-confirmation-list CONTROL_DIR/confirmation-list.json

and a run counts none of its decisions without that signature. A list the tool changes needs it again.
"""
import argparse
from datetime import datetime, timezone
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from toolkit import confirmation, control, policy, transport  # noqa: E402

MANIFEST = 'manifest.json'
CONFIRMATION_LIST = 'confirmation-list.json'


class Refused(Exception):
    """The tool does not act: nothing was written or changed."""


def _manifest_path(control_dir, manifest=None):
    return Path(manifest) if manifest else Path(control_dir) / MANIFEST


def _load_manifest(path):
    try:
        doc = transport.read_json(path)
    except (OSError, ValueError) as e:
        raise Refused(f'{path} cannot be read: {transport.unreadable_reason(e)}') from e
    if not isinstance(doc, dict):
        raise Refused(f'{path} is not a ScanManifest object')
    return doc


def _save_manifest(path, doc):
    partial = path.with_name(path.name + '.partial')
    partial.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    partial.replace(path)


def _target_project(manifest, manifest_path):
    target = manifest.get('target')
    project = target.get('project') if isinstance(target, dict) else None
    if not control.nonempty_str(project):
        raise Refused(f'{manifest_path} has no target.project')
    # The ScanManifest is rewritten with the list's digest: like the list, it is a record of the control zone and
    # may not be inside the source under test, where the code under test could write it (#166, TK-SBX-005).
    control.outside_source(manifest_path, project, 'ScanManifest')
    return Path(project)


def _list_path(manifest, control_dir):
    ref = manifest.get('confirmation_list')
    if isinstance(ref, dict) and control.nonempty_str(ref.get('path')):
        return Path(ref['path'])
    return Path(control_dir) / CONFIRMATION_LIST


def _resources(manifest, manifest_path):
    scope = manifest.get('scope')
    resources = scope.get('resources') if isinstance(scope, dict) else None
    if not isinstance(resources, list) or not resources:
        raise Refused(f'{manifest_path} must declare a non-empty scope.resources list')
    for idx, res in enumerate(resources):
        if not isinstance(res, dict) or not control.nonempty_str(res.get('name')) or not isinstance(res.get('impact'), list):
            raise Refused(f'{manifest_path} scope.resources[{idx}] must be {{"name": str, "impact": list}}')
    return resources


def _s1_entries(manifest, manifest_path):
    reqs = manifest.get('requirements', [])
    if not isinstance(reqs, list):
        raise Refused(f'{manifest_path} requirements must be a list')
    return reqs


def generate(control_dir, *, manifest=None):
    """Generate a new confirmation list (all items pending) and reference its digest in manifest.json.
    Refuses when confirmation-list.json already exists so human reviews are never overwritten."""
    mpath = _manifest_path(control_dir, manifest)
    mdoc = _load_manifest(mpath)
    project = _target_project(mdoc, mpath)
    lpath = control.outside_source(_list_path(mdoc, control_dir), project, 'confirmation list')
    if lpath.exists():
        raise Refused(f'{lpath} already exists; use "update" to refresh it or "reference" to record its digest')
    resources = _resources(mdoc, mpath)
    s1_entries = _s1_entries(mdoc, mpath)
    template = policy.load_template()
    doc = confirmation.generate(template, resources, s1_entries)
    problems = confirmation.validate(doc)
    if problems:
        raise Refused('generated confirmation list is invalid: ' + '; '.join(problems[:3]))
    digest = confirmation.write(lpath, doc, project)
    mdoc['confirmation_list'] = {'path': str(lpath), 'digest': digest}
    _save_manifest(mpath, mdoc)
    return lpath, digest, doc


def update(control_dir, *, manifest=None, now=None):
    """Refresh an existing confirmation list against current scope/S1/S2 and expiry, keeping unchanged reviews,
    and update its digest in manifest.json."""
    mpath = _manifest_path(control_dir, manifest)
    mdoc = _load_manifest(mpath)
    project = _target_project(mdoc, mpath)
    lpath = control.outside_source(_list_path(mdoc, control_dir), project, 'confirmation list')
    existing = control.current(lpath, project, 'confirmation list')
    problems = confirmation.validate(existing) if isinstance(existing, dict) else ['confirmation list is not an object']
    if problems:
        raise Refused(f'{lpath} is not a valid confirmation list: ' + '; '.join(problems[:3]))
    resources = _resources(mdoc, mpath)
    s1_entries = _s1_entries(mdoc, mpath)
    template = policy.load_template()
    updated = confirmation.update(existing, template, resources, s1_entries, now=now or datetime.now(timezone.utc))
    digest = confirmation.write(lpath, updated, project)
    mdoc['confirmation_list'] = {'path': str(lpath), 'digest': digest}
    _save_manifest(mpath, mdoc)
    return lpath, digest, updated


def reference(control_dir, *, manifest=None):
    """Validate confirmation-list.json in one read and put its digest into manifest.json."""
    mpath = _manifest_path(control_dir, manifest)
    mdoc = _load_manifest(mpath)
    project = _target_project(mdoc, mpath)
    lpath = control.outside_source(_list_path(mdoc, control_dir), project, 'confirmation list')
    try:
        doc, raw = transport.read_json_file(lpath)
    except transport.MISSING as e:  # missing, which is not unreadable
        raise Refused(f'{lpath} does not exist; "generate" makes a new one') from e
    except (OSError, ValueError) as e:
        raise Refused(f'{lpath} cannot be read: {transport.unreadable_reason(e)}') from e
    problems = confirmation.validate(doc) if isinstance(doc, dict) else ['confirmation list is not an object']
    if problems:
        raise Refused(f'{lpath} is not a valid confirmation list: ' + '; '.join(problems[:3]))
    digest = control.bytes_digest(raw)
    mdoc['confirmation_list'] = {'path': str(lpath), 'digest': digest}
    _save_manifest(mpath, mdoc)
    return lpath, digest, doc


def status(control_dir, *, manifest=None):
    """Inspect confirmation-list.json and compare its digest with manifest.json."""
    mpath = _manifest_path(control_dir, manifest)
    mdoc = _load_manifest(mpath)
    project = _target_project(mdoc, mpath)
    lpath = control.outside_source(_list_path(mdoc, control_dir), project, 'confirmation list')
    try:
        doc, raw = transport.read_json_file(lpath)
    except transport.MISSING as e:  # missing, which is not unreadable
        raise Refused(f'{lpath} does not exist; "generate" makes a new one') from e
    except (OSError, ValueError) as e:
        raise Refused(f'{lpath} cannot be read: {transport.unreadable_reason(e)}') from e
    problems = confirmation.validate(doc) if isinstance(doc, dict) else ['confirmation list is not an object']
    if problems:
        raise Refused(f'{lpath} is not a valid confirmation list: ' + '; '.join(problems[:3]))
    actual = control.bytes_digest(raw)
    ref = mdoc.get('confirmation_list')
    recorded = ref.get('digest') if isinstance(ref, dict) else None
    return {
        'path': str(lpath),
        'list_version': doc['list_version'],
        'digest': actual,
        'manifest_digest_matches': actual == recorded,
        **confirmation.summary(doc),
    }


def main(argv=None, out=None, err=None):
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    parser = argparse.ArgumentParser(
        prog='confirmation_list.py',
        description='Generate, update, validate, and reference a control-zone confirmation list.',
    )
    parser.add_argument('action', choices=('generate', 'update', 'reference', 'status'),
                        help='action to perform on the control-zone confirmation list')
    parser.add_argument('--control-dir', required=True, help='control-zone directory outside the project under test')
    parser.add_argument('--manifest', help='optional explicit path to manifest.json (defaults to CONTROL_DIR/manifest.json)')
    args = parser.parse_args(argv)
    try:
        if args.action == 'generate':
            lpath, digest, doc = generate(args.control_dir, manifest=args.manifest)
            print(f'generated: {lpath} (list_version={doc["list_version"]}, items={len(doc["items"])}, {digest})', file=out)
        elif args.action == 'update':
            lpath, digest, doc = update(args.control_dir, manifest=args.manifest)
            print(f'updated: {lpath} (list_version={doc["list_version"]}, items={len(doc["items"])}, {digest})', file=out)
        elif args.action == 'reference':
            lpath, digest, doc = reference(args.control_dir, manifest=args.manifest)
            print(f'confirmation_list: {lpath} (list_version={doc["list_version"]}, {digest})', file=out)
        else:
            info = status(args.control_dir, manifest=args.manifest)
            print(json.dumps(info, ensure_ascii=False, indent=2), file=out)
    except (control.RecordUnusable, Refused) as e:
        print(f'refused: {e}', file=err)
        return 2
    return 0


def cli_main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    sys.exit(main())


if __name__ == '__main__':
    cli_main()
