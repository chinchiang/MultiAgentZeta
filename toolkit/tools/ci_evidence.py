"""TK-SUP-002. Read-only bridge from CI to a reviewed, clean controller checkout.

Fetch data only. No archive paths, programs or signing credentials cross into
the checkout. Failed audit and release jobs may still supply diagnostic data.
"""
import hashlib
import io
import re
import subprocess
import tempfile
import zipfile

from toolkit import transport
from toolkit.tools import candidate, independent_review, supply_chain

# Controller policy limits: 32 MiB downloaded, 64 MiB unpacked, 128 files per artifact.
LIMIT = 32 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return transport.loads_bounded(path.read_bytes(), object_pairs_hook=independent_review.unique)


def archive(raw, item, dest):
    require(len(raw) == item['size_in_bytes'] <= LIMIT and item['expired'] is False
            and item['digest'] == 'sha256:' + hashlib.sha256(raw).hexdigest(), 'CI archive digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        files = z.infolist()
        require(0 < len(files) <= 128 and sum(i.file_size for i in files) <= 2 * LIMIT,
                'oversized or empty archive')
        for info in files:
            name = info.filename
            require(re.fullmatch(r'(audit/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*', name)
                    and info.orig_filename == name and not info.flag_bits & 1
                    and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                    'unexpected CI archive entry')
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as output:
                output.write(z.read(info))


def download(item, dest):
    require(type(item['size_in_bytes']) is int and 0 < item['size_in_bytes'] <= LIMIT, 'CI archive size')
    path = f"repos/{candidate.REPO}/actions/artifacts/{candidate.positive(item['id'])}/zip"
    with tempfile.TemporaryFile() as output:
        subprocess.run(['gh', 'api', path], stdout=output, timeout=90, check=True)
        output.seek(0)
        raw = output.read(LIMIT + 1)
    archive(raw, item, dest)


def snapshot(number):
    pr = candidate.gh('pr', 'view', str(number), '--repo', candidate.REPO, '--json',
                      'state,headRefOid,baseRefOid,baseRefName,isCrossRepository,reviewDecision,mergeStateStatus,isDraft')
    pull = candidate.api(f'pulls/{number}')
    head, base, merge = pr['headRefOid'], pr['baseRefOid'], pull['merge_commit_sha']
    require(pr['state'] == 'OPEN' and pr['baseRefName'] == 'main' and pr['isCrossRepository'] is False
            and head == pull['head']['sha'] and base == pull['base']['sha']
            and all(re.fullmatch('[a-f0-9]{40}', value) for value in (head, base, merge)), 'stale PR')
    return dict(pr=number, head=head, base=base, revision=merge, reviewed=pr['reviewDecision'] == 'APPROVED',
                mergeable=pr['mergeStateStatus'] == 'CLEAN' and pr['isDraft'] is False)


def latest(pr, workflow):
    path = f"actions/workflows/{workflow}.yml/runs?event=pull_request&head_sha={pr['head']}&per_page=100"
    response = candidate.api(path)
    runs = response['workflow_runs']
    require(response['total_count'] == len(runs), 'incomplete workflow listing')
    matching = [r for r in runs if any(
        p['number'] == pr['pr'] and p['head']['sha'] == pr['head'] and p['base']['sha'] == pr['base']
        and p['base']['ref'] == 'main' and p['head']['repo']['id'] == p['base']['repo']['id'] == candidate.IDENTITY
        for p in r['pull_requests'])]
    require(matching, 'no CI run for this base and head')
    run = max(matching, key=lambda r: candidate.positive(r['id']))
    require(run['path'] == f'.github/workflows/{workflow}.yml' and run['event'] == 'pull_request'
            and run['head_sha'] == pr['head'] and run['status'] == 'completed'
            and run['conclusion'] in ('success', 'failure'), 'CI workflow incomplete')
    return dict(id=run['id'], attempt=candidate.positive(run['run_attempt']), result=run['conclusion'])


def verified_runs(pr):
    runs = {}
    for name, required in candidate.JOBS.items():
        run = latest(pr, name)
        response = candidate.api(f"actions/runs/{run['id']}/attempts/{run['attempt']}/jobs?per_page=100")
        require(response['total_count'] == len(response['jobs']), 'incomplete CI jobs')
        jobs = {}
        for job in required:
            result, = [j['conclusion'] for j in response['jobs'] if j['name'] == job]
            require(result == 'success' or (job in ('release-acceptance', 'audit')
                    and result == run['result'] == 'failure'), 'failed or skipped CI prerequisite')
            jobs[job] = result
        runs[name] = dict(run, jobs=jobs)
    return runs


def collect(number, destination):
    pr = snapshot(number)
    source = supply_chain.source()
    require(not source['dirty'] and source['commit'] in (pr['head'], pr['revision']), 'clean PR checkout required')
    runs = verified_runs(pr)
    receipts = {}
    for workflow, prefixes in [('env-tests', ('requirements', 'release-acceptance')),
                               ('supply-chain', ('supply-chain',))]:
        run = runs[workflow]
        response = candidate.api(f"actions/runs/{run['id']}/artifacts?per_page=100")
        require(response['total_count'] == len(response['artifacts']), 'partial artifact listing')
        for prefix in prefixes:
            name = f"{prefix}-{run['id']}-{run['attempt']}"
            item, = [a for a in response['artifacts'] if a['name'] == name]
            download(item, destination / prefix)
            receipts[name] = dict(id=item['id'], digest=item['digest'])
    require(snapshot(number) == pr and runs == verified_runs(pr)
            and source == supply_chain.source(), 'CI inputs changed during download')
    return dict(**pr, runs=runs, archives=receipts)


def manifest(path):
    rows = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        sha, name = line.split('  ', 1)
        require(name not in rows and re.fullmatch('[0-9a-f]{64}', sha), 'invalid digest manifest')
        rows[name] = sha
    return rows


def bind(directory, revision):
    """The release, E1 and audit jobs must describe the same synthetic merge and source bytes."""
    ci = directory / 'supply-chain'
    record = read(directory / 'release-acceptance/acceptance.json')
    requirements = read(directory / 'requirements/requirements.json')
    require(record['controls_commit'] == requirements['revision'] == revision
            == (ci / 'base-commit').read_text().strip() and record['mode'] == 'release',
            'mismatched CI revisions')
    listed = manifest(ci / 'evidence.sha256')
    # CI intentionally omits raw Gitleaks output. Its original job result stays authoritative.
    files = {p.relative_to(ci).as_posix(): p for p in ci.rglob('*') if p.is_file() and p != ci / 'evidence.sha256'}
    require(listed.keys() == files.keys() | {'secrets.json'}
            and all(supply_chain.sha(p) == listed[name] for name, p in files.items()), 'incomplete audit evidence')
    paths = supply_chain.run('git', 'ls-files', '-z').decode().split(chr(0))
    expected = {'./' + name: supply_chain.sha(supply_chain.ROOT / name) for name in paths if name}
    require(expected == manifest(ci / 'source.sha256'), 'CI source differs from controller checkout')
    provenance = read(ci / 'audit/provenance.json')
    source = provenance['predicate']['buildDefinition']['externalParameters']['source']
    require(source == dict(supply_chain.source(), commit=revision, dirty=False), 'unbound build inputs')
    for name in ['audit.json', 'bom.cdx.json']:
        subject, = [row for row in provenance['subject'] if row['name'] == name]
        require(subject['digest']['sha256'] == listed['audit/' + name], 'unbound audit subject')
    return record, requirements, ci
