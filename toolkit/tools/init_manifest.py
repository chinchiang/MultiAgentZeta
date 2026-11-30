"""Scaffold control-zone templates for ScanManifest, authorization, and secret_salt.

    python3 -I toolkit/tools/init_manifest.py --project SAMPLE_DIR --control-dir CONTROL_DIR
"""
import argparse
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from toolkit import control, e1  # noqa: E402


def scaffold(project_dir, control_dir, *, manifest_id='scan-manifest-1', commit='HEAD', sample_id='sample/app'):
    """Write authorization.json, secret-salt.json, and manifest.json into `control_dir` outside `project_dir`."""
    project = Path(project_dir)
    out = control.outside_source(control_dir, project, 'control directory')
    out.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    auth_doc = {
        'schema_version': '1',
        'targets': [sample_id],
        'environment': 'E1',
        'data_scope': 'synthetic sample data only',
        'valid_from': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'valid_until': (now + timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'operations': [{'resource': 'documents', 'methods': ['GET', 'POST', 'PATCH', 'DELETE']}],
        'roles': {'app_owner': 'app-owner', 'operator': 'toolkit-operator'},
        'issued_by': 'app-owner',
        'issued_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'extra_approvals': [],
    }
    auth_path = out / 'authorization.json'
    auth_digest = control.write(auth_path, auth_doc, project, what='authorization record')

    salt_path = out / 'secret-salt.json'
    salt_digest = control.write(salt_path, {'salt': secrets.token_hex(32)}, project, what='secret salt')

    manifest_doc = {
        'schema_version': '1',
        'id': manifest_id,
        'commit': commit,
        'target': {'project': str(project.resolve()), 'source_digest': e1.source_digest(project)},
        'requirements': [],
        'confirmation_list': {'path': str(out / 'confirmation-list.json')},
        'authorization': {'path': str(auth_path), 'digest': auth_digest},
        'secret_salt': {'path': str(salt_path), 'digest': salt_digest},
        'scope': {
            'endpoints': ['/rest/v1/documents'],
            'resources': [{'name': 'documents', 'impact': ['confidential']}],
            'allowed_operations': ['GET', 'POST', 'PATCH', 'DELETE'],
            'data_scope': 'synthetic sample data only',
        },
        'limits': {
            'max_cost_usd': 1.0,
            'max_duration_seconds': 1800,
            'max_requests': 500,
            'max_concurrency': 1,
            'model_providers': [],
            'network_allowlist': ['127.0.0.1'],
        },
        'tests': [],
    }
    manifest_path = out / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest_doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return {'manifest': manifest_path, 'authorization': auth_path, 'secret_salt': salt_path}


def main(argv=None):
    parser = argparse.ArgumentParser(prog='init_manifest.py', description='Scaffold control-zone manifest and records.')
    parser.add_argument('--project', required=True, help='path to project under test')
    parser.add_argument('--control-dir', required=True, help='control-zone directory outside project')
    parser.add_argument('--id', default='scan-manifest-1', help='ScanManifest id')
    parser.add_argument('--sample-id', default='sample/app', help='BuildRecipe sample identifier')
    args = parser.parse_args(argv)
    try:
        paths = scaffold(args.project, args.control_dir, manifest_id=args.id, sample_id=args.sample_id)
    except control.RecordUnusable as e:
        print(f'refused: {e}', file=sys.stderr)
        return 2
    for name, path in paths.items():
        print(f'{name}: {path}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
