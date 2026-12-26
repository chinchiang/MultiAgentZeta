"""Read-only candidate gate. Run only from the protected default branch."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

REPO = 'chinchiang/MultiAgentZeta'
IDENTITY = 1350989622
TYPE = f'https://github.com/{REPO}/attestations/candidate/v1'
JOBS = {'docs-check': {'check (3.12)', 'check (3.13)', 'check (3.14)'},
        'env-tests': {'env-tests', 'release-acceptance'},
        # the signed maz-secrets is the build job's (#211); audit checked it at the digest that job reported
        'supply-chain': {'build-maz-secrets', 'audit'}}
LIMIT = 32 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError('candidate evidence missing, stale or ambiguous')


def gh(*args):
    return json.loads(subprocess.check_output(['gh', *args], timeout=90))


def api(path):
    return gh('api', f'repos/{REPO}/{path}')


def check_pr(number, sha, base):
    pr = gh('pr', 'view', number, '--repo', REPO, '--json',
            'headRefOid,baseRefOid,baseRefName,isCrossRepository,isDraft,state,reviewDecision,mergeStateStatus')
    require(pr['headRefOid'] == sha and pr['baseRefOid'] == base and pr['baseRefName'] == 'main'
            and pr['isCrossRepository'] is False and pr['isDraft'] is False and pr['state'] == 'OPEN'
            and pr['reviewDecision'] == 'APPROVED' and pr['mergeStateStatus'] == 'CLEAN')


def positive(n):
    require(type(n) is int and n > 0)
    return n


def evidence(number, sha, base):
    require(re.fullmatch('[1-9][0-9]{0,9}', number) and re.fullmatch('[a-f0-9]{40}', sha)
            and re.fullmatch('[a-f0-9]{40}', base))
    check_pr(number, sha, base)
    runs = {}
    for workflow, required in JOBS.items():
        path = f'actions/workflows/{workflow}.yml/runs?event=pull_request&head_sha={sha}&per_page=100'
        response = api(path)
        require(response['total_count'] == len(response['workflow_runs']))
        matching = [r for r in response['workflow_runs'] if any(
            p['number'] == int(number) and p['head']['sha'] == sha and p['base']['sha'] == base
            and p['base']['ref'] == 'main' and p['head']['repo']['id'] == p['base']['repo']['id'] == IDENTITY
            for p in r['pull_requests'])]
        require(matching)
        run = max(matching, key=lambda r: positive(r['id']))
        require(run['head_sha'] == sha and run['event'] == 'pull_request' and run['conclusion'] == 'success'
                and run['path'] == f'.github/workflows/{workflow}.yml')
        rid, attempt = positive(run['id']), positive(run['run_attempt'])
        jobs = api(f'actions/runs/{rid}/attempts/{attempt}/jobs?per_page=100')
        require(jobs['total_count'] == len(jobs['jobs']))
        for name in required:
            require([j['conclusion'] for j in jobs['jobs'] if j['name'] == name] == ['success'])
        runs[workflow] = {'id': rid, 'attempt': attempt}
    audit = runs['supply-chain']
    rid = audit['id']
    artifacts = api(f'actions/runs/{rid}/artifacts?per_page=100')
    require(artifacts['total_count'] == len(artifacts['artifacts']))
    name = f"maz-secrets-linux-amd64-{rid}-{audit['attempt']}"
    matches = [a for a in artifacts['artifacts'] if a['name'] == name]
    require(len(matches) == 1)
    item = matches[0]
    require(item['expired'] is False and positive(item['size_in_bytes']) <= LIMIT
            and re.fullmatch('sha256:[0-9a-f]{64}', item['digest']))
    return dict(repository=REPO, pullRequest=int(number), head=sha, base=base, runs=runs,
                artifact=positive(item['id']), archiveDigest=item['digest'], size=item['size_in_bytes'],
                signingRun=positive(int(os.environ['GITHUB_RUN_ID'])),
                signingAttempt=positive(int(os.environ['GITHUB_RUN_ATTEMPT'])))


def binary(data, record):
    require(len(data) == record['size'] and 'sha256:' + hashlib.sha256(data).hexdigest() == record['archiveDigest'])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(archive.namelist() == ['maz-secrets'])
        item = archive.infolist()[0]
        require(0 < item.file_size <= LIMIT and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
        return archive.read(item)  # no path extraction or execution


def main(mode):
    require(mode in ('prepare', 'verify'))
    args = os.environ['PR_NUMBER'], os.environ['EXPECTED_SHA'], os.environ['GITHUB_SHA']
    record = evidence(*args)
    path = f"repos/{REPO}/actions/artifacts/{record['artifact']}/zip"
    with subprocess.Popen(['gh', 'api', path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        raw = process.stdout.read(LIMIT + 1)
        if len(raw) > LIMIT:
            process.kill()
        require(process.wait() == 0)
    subject = binary(raw, record)
    digest = 'sha256:' + hashlib.sha256(subject).hexdigest()
    if mode == 'prepare':
        check_pr(*args)
        with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
            print('digest=' + digest, file=output)
            print('predicate=' + json.dumps(record, separators=(',', ':')), file=output)
        return
    require(digest == os.environ['SIGNED_DIGEST'] and record == json.loads(os.environ['SIGNED_RECORD']))
    target = Path(os.environ['RUNNER_TEMP']) / 'maz-secrets'
    with target.open('xb') as stream:
        stream.write(subject)
    results = gh('attestation', 'verify', str(target), '--repo', REPO, '--predicate-type', TYPE,
                 '--signer-workflow', REPO + '/.github/workflows/candidate.yml',
                 '--source-ref', 'refs/heads/main', '--source-digest', args[2],
                 '--deny-self-hosted-runners', '--format', 'json')
    require(any(r['verificationResult']['statement']['predicate'] == record for r in results))
    check_pr(*args)
    print(digest, json.dumps(record))


if __name__ == '__main__':
    main(sys.argv[1])
