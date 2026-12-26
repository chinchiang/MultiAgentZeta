"""Start a control zone for one scan: a ScanManifest, the secret salt and an unissued authorization template.

    python3 -I toolkit/tools/init_manifest.py --project SAMPLE_DIR --control-dir CONTROL_DIR
    python3 -I toolkit/tools/init_manifest.py --reference-authorization --control-dir CONTROL_DIR
    python3 -I toolkit/tools/init_manifest.py --current-versions --control-dir CONTROL_DIR
    python3 -I toolkit/tools/init_manifest.py --recipe-template --project SAMPLE_DIR --control-dir CONTROL_DIR

The tool never issues a test authorization (〈定義：測試授權紀錄〉, TK-ENV-002): it writes a template without an
issuer, roles, period or operations, under another name than the record's, and a ScanManifest that references no
authorization digest, so no run starts before the application owner has issued the record. The second form puts
the digest of the record the owner issued into the ScanManifest. The owner also signs the record with their SSH
key, which toolkit/trusted-signers must list (〈定義：測試授權紀錄〉 簽章, #215):

    ssh-keygen -Y sign -f OWNER_KEY -n MultiAgentZeta-authorization CONTROL_DIR/authorization.json

The owner also writes and signs a pointer to the versions in force, current-versions.json, valid for at most 7 days
(〈定義：測試授權紀錄〉 目前版本, #220): {"schema_version": "1", "issued_at", "valid_until", "authorizations": [the
digests of the authorizations in force], "confirmation_lists": [those of the lists]}, signed with
-n MultiAgentZeta-current-versions. --current-versions writes it from what manifest.json references, unsigned,
replacing the one there and removing its signature; the owner signs it. A record it does not list is not current: a run under an authorization it does
not list starts nothing, and a list it does not list counts none of its decisions.

The tool never signs. The third writes a BuildRecipe template for the
project: what its files show is filled in, what a person must state is blank, and a run refuses it as it is.

Nothing that exists is overwritten: a second salt would change the fingerprint of every secret (TK-SEC-003), and
a record a person filled in is not the tool's to replace.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from toolkit import authorization, control, current_versions, e1, signature, transport  # noqa: E402

MANIFEST, SALT, AUTHORIZATION, TEMPLATE = 'manifest.json', 'secret-salt.json', 'authorization.json', 'authorization.template.json'
CURRENT = 'current-versions.json'


class Refused(Exception):
    """The tool does not act: nothing was written or changed."""


def authorization_template(sample_id):
    """A test authorization record nobody issued: who issues it, who is responsible, for how long and for which
    operations are left empty, so it is not a valid record until the application owner fills it in."""
    return {'schema_version': '1', 'targets': [sample_id], 'environment': 'E1', 'data_scope': '',
            'valid_from': '', 'valid_until': '', 'operations': [],
            'roles': {'app_owner': '', 'operator': ''}, 'issued_by': '', 'issued_at': '', 'extra_approvals': []}


def _write_new(path, doc, mode=0o644):
    """Write doc to a file that must not exist yet (exclusive: never over a file that appeared meanwhile), created
    with `mode` (less what the umask takes away): the file is never readable by more than that, not even briefly."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with open(fd, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(doc, ensure_ascii=False, indent=2) + '\n')


def scaffold(project_dir, control_dir, *, manifest_id='scan-manifest-1', commit='HEAD', sample_id='sample/app'):
    """Write manifest.json, secret-salt.json and authorization.template.json into `control_dir`, outside
    `project_dir`. Raises Refused when any of them, or an issued authorization.json, is already there."""
    project = Path(project_dir)
    if not project.is_dir():  # its digest would be the one of no file at all, and no run could use it
        raise Refused(f'the project {project} is not a directory; nothing was written')
    out = control.outside_source(control_dir, project, 'control directory')
    existing = [name for name in (MANIFEST, SALT, TEMPLATE, AUTHORIZATION) if (out / name).exists()]
    if existing:
        raise Refused(f'{out} already holds {", ".join(existing)}; nothing was written. A control zone is started '
                      f'once: choose a new directory, or edit the files that are there')
    out.mkdir(parents=True, exist_ok=True)
    salt_path = out / SALT
    # 〈定義：機密掃描與遮罩〉 鹽值: the key of every secret's fingerprint; only its owner reads it
    _write_new(salt_path, {'salt': secrets.token_hex(32)}, mode=0o600)
    _write_new(out / TEMPLATE, authorization_template(sample_id))
    manifest_doc = {
        'schema_version': '1',
        'id': manifest_id,
        'commit': commit,
        'target': {'project': str(project.resolve()), 'source_digest': e1.source_digest(project)},
        'requirements': [],
        'confirmation_list': {'path': str(out / 'confirmation-list.json')},
        # No digest: the record does not exist until the application owner issues it, and no run starts without one
        'authorization': {'path': str(out / AUTHORIZATION), 'digest': None},
        # 〈定義：測試授權紀錄〉 目前版本 (#220): the owner's signed pointer to the versions in force, by path only
        'current_versions': {'path': str(out / CURRENT)},
        'secret_salt': {'path': str(salt_path), 'digest': control.file_digest(salt_path)},
        'scope': {
            'endpoints': ['/rest/v1/documents'],
            'resources': [{'name': 'documents', 'impact': ['confidential']}],
            'allowed_operations': [],
            'data_scope': '',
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
    manifest_path = out / MANIFEST
    _write_new(manifest_path, manifest_doc)
    return {'manifest': manifest_path, 'authorization_template': out / TEMPLATE, 'secret_salt': salt_path}


RECIPE_TEMPLATE = 'build-recipe.template.json'


def recipe_template(project_dir, sample_id='sample/app'):
    """A BuildRecipe for the project with what its files show filled in and everything a person must state left
    blank (〈定義：建置配方最低內容〉). Read from the files: the source digest, the migrations in order and the
    seed file when it is at the usual place. Left blank: the test data and the statement that it is synthetic
    (TK-SBX-011: a person's statement, never inferred), the identities and how they log in, the health and
    reset checks. The Supabase stack of this version is given as the tool and the services. As written the
    template is refused by a run: the blanks are not defaults."""
    project = Path(project_dir)
    if not project.is_dir():
        raise Refused(f'the project {project} is not a directory; nothing was written')
    migrations = sorted(p.name for p in project.glob('supabase/migrations/*.sql'))
    seed = 'supabase/seed.sql' if (project / 'supabase' / 'seed.sql').is_file() else ''
    return {
        'recipe_version': '1',
        'sample': sample_id,
        'source_build': {'source_digest': e1.source_digest(project), 'lockfiles': [], 'tools': ['supabase-cli'],
                         'build_commands': [], 'resources': {}, 'download_policy': ''},
        'deployment': {'environment_variables': [], 'test_substitutes': []},
        'service_init': {'services': ['db', 'auth', 'rest', 'kong'], 'migrations': migrations, 'extensions': []},
        'test_data': {'seed': seed, 'tenants': [], 'accounts': [], 'roles': [], 'sharing_exceptions': [],
                      'related_resources': [], 'markers': [],
                      'synthetic_statement': {'method': '', 'confirmed_by': '', 'confirmed_at': ''}},
        'auth': {'identities': [{'name': 'anonymous'}], 'token_transport': '', 'token_refresh': '',
                 'expiry_revocation_check': ''},
        'health': {'services_up': ['rest', 'auth'], 'legit_operations': []},
        'snapshot_reset': {'seed_version': '', 'reset_scope': '', 'reset_check': '', 'cleanup': ''},
        'observer': {'select_on': []},
    }


def write_recipe_template(project_dir, control_dir, sample_id='sample/app'):
    """Write build-recipe.template.json into `control_dir`, outside the project: under that name no run reads
    it, and the project's source digest is not touched. Raises Refused when it is already there. Returns its path."""
    doc = recipe_template(project_dir, sample_id)
    out = control.outside_source(control_dir, project_dir, 'control directory')
    out.mkdir(parents=True, exist_ok=True)
    path = out / RECIPE_TEMPLATE
    try:
        _write_new(path, doc)
    except FileExistsError:
        raise Refused(f'{path} is already there; nothing was written') from None
    return path


def reference_authorization(control_dir):
    """Put the digest of authorization.json, as the application owner issued it, into manifest.json. Raises
    Refused, changing nothing, when either file is missing or unreadable or the record is not a valid test
    authorization record. Whether the issuer is who they say is not something a file can show."""
    out = Path(control_dir)
    manifest_path, record_path = out / MANIFEST, out / AUTHORIZATION
    try:
        manifest = transport.read_json(manifest_path)
    except (OSError, ValueError) as e:
        raise Refused(f'{manifest_path} cannot be read: {transport.unreadable_reason(e)}') from e
    if not isinstance(manifest, dict):
        raise Refused(f'{manifest_path} is not a ScanManifest')
    try:
        record, data = transport.read_json_file(record_path)
    except transport.MISSING as e:  # missing, which is not unreadable (〈定義：測試授權紀錄〉 檔案遺失)
        raise Refused(f'{record_path} does not exist. The application owner fills in {TEMPLATE} and saves it '
                      f'as {AUTHORIZATION}') from e
    except (OSError, ValueError) as e:
        raise Refused(f'{record_path} cannot be read: {transport.unreadable_reason(e)}. The application owner fills in {TEMPLATE} and saves it '
                      f'as {AUTHORIZATION}') from e
    problems = authorization.validate(record) if isinstance(record, dict) else ['the record is not an object']
    if problems:
        raise Refused(f'{record_path} is not a valid test authorization record: ' + '; '.join(problems[:3]))
    digest = 'sha256:' + hashlib.sha256(data).hexdigest()  # of the bytes that were checked
    manifest['authorization'] = {'path': str(record_path), 'digest': digest}
    partial = manifest_path.with_name(manifest_path.name + '.partial')
    partial.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    partial.replace(manifest_path)
    return digest


def write_current_versions(control_dir, now=None):
    """Write CURRENT, the pointer to the versions in force (〈定義：測試授權紀錄〉 目前版本, #220), for the owner to
    sign: the authorization and the confirmation list manifest.json references by digest, issued now and valid for
    current_versions.MAX_DAYS. The tool never signs it. A pointer already there is replaced, and its signature,
    which is of other bytes, removed: issuing it again is what the pointer is for. Returns (path, valid_until, notes): notes
    say what the owner should know (no list referenced, a signature removed). Raises Refused, writing nothing,
    when the manifest cannot be read or references no authorization digest yet."""
    out = Path(control_dir)
    manifest_path = out / MANIFEST
    try:
        manifest = transport.read_json(manifest_path)
    except (OSError, ValueError) as e:
        raise Refused(f'{manifest_path} cannot be read: {transport.unreadable_reason(e)}') from e
    refs = [manifest.get(n) if isinstance(manifest, dict) else None for n in ('authorization', 'confirmation_list')]
    granted, listed = (r.get('digest') if isinstance(r, dict) else None for r in refs)
    if not isinstance(granted, str) or not current_versions.DIGEST.fullmatch(granted):
        raise Refused(f'{manifest_path} references no authorization digest yet: --reference-authorization comes first')
    notes = []
    if not isinstance(listed, str) or not current_versions.DIGEST.fullmatch(listed):
        listed = None
        notes.append(f'{manifest_path} references no confirmation list digest: the pointer lists none, so no decision '
                     f'of a list counts until one is referenced and the pointer issued again')
    issued = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    doc = {'schema_version': '1', 'issued_at': control.utc_text(issued),
           'valid_until': control.utc_text(issued + timedelta(days=current_versions.MAX_DAYS)),
           'authorizations': [granted], 'confirmation_lists': [listed] if listed else []}
    path = out / CURRENT
    partial = path.with_name(path.name + '.partial')
    partial.write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    partial.replace(path)
    stale = Path(f'{path}.sig')
    try:
        stale.unlink()
        notes.append(f'removed the signature of the pointer it replaced ({stale}): it was of other bytes')
    except transport.MISSING:  # no pointer was signed here before
        pass
    return path, doc['valid_until'], notes


def main(argv=None):
    parser = argparse.ArgumentParser(prog='init_manifest.py',
                                     description='Start a control zone; the test authorization is issued by a person.')
    parser.add_argument('--project', help='path to project under test')
    parser.add_argument('--control-dir', required=True, help='control-zone directory outside project')
    parser.add_argument('--id', default='scan-manifest-1', help='ScanManifest id')
    parser.add_argument('--sample-id', default='sample/app', help='BuildRecipe sample identifier')
    parser.add_argument('--reference-authorization', action='store_true',
                        help='put the digest of the issued authorization.json into manifest.json')
    parser.add_argument('--current-versions', action='store_true',
                        help=f'write {CURRENT}, the pointer to the versions in force, unsigned, for the owner to sign')
    parser.add_argument('--recipe-template', action='store_true',
                        help=f'write {RECIPE_TEMPLATE} for the project into the control directory and nothing else')
    args = parser.parse_args(argv)
    try:
        if args.recipe_template:
            if not args.project:
                parser.error('--project is required for a BuildRecipe template')
            path = write_recipe_template(args.project, args.control_dir, sample_id=args.sample_id)
            print(f'build_recipe_template: {path}')
            print(f'next: a person fills in the blanks (the test data and the statement that it is synthetic, the '
                  f'identities, the health and reset checks) and saves it as {e1.RECIPE_FILE} in the project; '
                  f'a run refuses the template as it is', file=sys.stderr)
            return 0
        if args.current_versions:
            path, until, notes = write_current_versions(args.control_dir)
            print(f'current_versions: {path}')
            for note in notes:
                print(f'note: {note}', file=sys.stderr)
            print(f'next: the application owner checks what it lists and signs it, ssh-keygen -Y sign -f OWNER_KEY '
                  f'-n {signature.CURRENT_VERSIONS} {path}; it is valid until {until}, then they issue and sign it again',
                  file=sys.stderr)
            return 0
        if args.reference_authorization:
            digest = reference_authorization(args.control_dir)
            print(f'authorization: {Path(args.control_dir) / AUTHORIZATION} ({digest})')
            return 0
        if not args.project:
            parser.error('--project is required to start a control zone')
        paths = scaffold(args.project, args.control_dir, manifest_id=args.id, sample_id=args.sample_id)
    except (control.RecordUnusable, Refused) as e:
        print(f'refused: {e}', file=sys.stderr)
        return 2
    for name, path in paths.items():
        print(f'{name}: {path}')
    print(f'next: the application owner fills in {TEMPLATE}, saves it as {AUTHORIZATION}, signs it with '
          f'ssh-keygen -Y sign -n {signature.AUTHORIZATION} (their key listed in toolkit/trusted-signers), '
          f'--reference-authorization puts its digest into {MANIFEST}, and they sign {CURRENT} listing it '
          f'(-n {signature.CURRENT_VERSIONS}, valid at most 7 days); no run starts before that', file=sys.stderr)
    return 0


def cli_main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    sys.exit(main())


if __name__ == '__main__':
    cli_main()
