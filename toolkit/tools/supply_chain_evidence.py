"""TK-SUP-002. Reconcile the source SBOM against the Python and Cargo locks and check Trivy results."""
from collections import Counter
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(REPO))

from toolkit import acceptance, e1, transport


def inventory(out):
    components, changes, kinds = acceptance.repository_components()
    if acceptance._supply_chain(components, changes, kinds)['result'] != 'passed':
        raise ValueError('missing component pins or change records')
    cargo = tomllib.loads((REPO / 'rust/Cargo.lock').read_text())['package']
    matrix = e1.load_matrix()
    for section in ('services', 'build_images'):
        for name, pin in matrix[section].items():
            runtime = pin['compatibility']['runtime_id']
            if not re.fullmatch('sha256:[a-f0-9]{64}', runtime):
                raise ValueError('invalid runtime digest')
            component, = [c for c in components if c['component'] == name]
            component['runtime_id'] = runtime
    (out / 'inventory.json').write_text(json.dumps({'components': components, 'cargo': cargo}, indent=2) + '\n')
    for item in components:
        if item['kind'] in ('service_image', 'build_image'):
            name = item['component']
            if not re.fullmatch('[a-z0-9_-]+', name):
                raise ValueError('invalid image name')
            print(name)


def package(name, version):
    return re.sub('[-_.]+', '-', name.lower()), version


def check_secrets(out, source, baseline):
    """Only exact fixture spans for the same rule and source path are expected."""
    known = {tuple(line.split()) for line in baseline.read_text().splitlines() if line and not line.startswith('#')}
    report = transport.read_json(out / 'secrets.json')
    if not isinstance(report, list):
        raise ValueError('invalid Gitleaks report')
    for hit in report:
        path = hit['File'].removeprefix('source/')
        start, end = hit['StartLine'], hit['EndLine']
        if not path or '..' in Path(path).parts or Path(path).is_absolute() or not 1 <= start <= end:
            raise ValueError('invalid Gitleaks location')
        lines = (source / path).read_bytes().splitlines(keepends=True)
        digest = hashlib.sha256(b''.join(lines[start - 1:end])).hexdigest()
        if end > len(lines) or (path, hit['RuleID'], digest) not in known:
            raise ValueError(f'unreviewed Gitleaks finding: {path} line {start}')


def check(out, images):
    items = transport.read_json(out / 'inventory.json')
    required = {package(c['component'], c['version']) for c in items['components'] if c['kind'] == 'python_package'}
    required.update(package(c['name'], c['version']) for c in items['cargo'] if 'source' in c)
    pins = {c['component']: c for c in items['components'] if c['kind'] in ('service_image', 'build_image')}
    names = ['source', *pins] if images else ['source']
    blocked, summary = [], {}
    for name in names:
        try:
            bom = transport.read_json(out / f'{name}.cdx.json')
            if bom['bomFormat'] != 'CycloneDX' or not isinstance(bom['components'], list) or not bom['components']:
                raise ValueError('missing SBOM components')
            if name == 'source':
                found = {package(c['name'], c.get('version')) for c in bom['components']}
                if required - found:
                    raise ValueError(f'incomplete SBOM: {sorted(required - found)}')
            else:
                target = bom['metadata']['component']
                pin = pins[name]
                if (target['type'] != 'container' or target['name'] != pin['source'].rsplit(':', 1)[0]
                        or target['version'] != pin['runtime_id']):
                    raise ValueError('SBOM image does not match inventory')
            report = transport.read_json(out / f'{name}-advisories.json')
            if (report.get('ArtifactType') != 'cyclonedx'
                    or Path(report.get('ArtifactName', '')).name != f'{name}.cdx.json'):
                raise ValueError('advisory report does not identify the expected SBOM')
            results = report.get('Results')
            if not isinstance(results, list) or not results or any(not r.get('Type') for r in results):
                raise ValueError('no advisory results')
            if name == 'source':
                types = {result['Type'] for result in results}
                if 'python-pkg' not in types or (any('source' in c for c in items['cargo']) and 'cargo' not in types):
                    raise ValueError('missing advisory coverage for locked dependencies')
            counts = Counter()
            blockers = []
            for result in results:
                findings = result.get('Vulnerabilities', [])
                if not isinstance(findings, list):
                    raise ValueError('invalid vulnerability list')
                for finding in findings:
                    level = finding.get('Severity')
                    severity = level if level in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') else 'UNKNOWN'
                    counts[severity] += 1
                    if severity in ('CRITICAL', 'HIGH', 'UNKNOWN'):
                        blockers.append({field: finding.get(field) for field in
                                         ('VulnerabilityID', 'PkgName', 'InstalledVersion', 'FixedVersion', 'Severity')})
            summary[name] = {'components': len(bom['components']), 'advisories': dict(counts)}
            if name != 'source':
                os_info = report.get('Metadata', {}).get('OS', {})
                if os_info.get('EOSL'):
                    summary[name]['unsupported_os'] = os_info
                    blocked.append(f'{name}: OS past support lifetime')
            if blockers:
                summary[name]['blockers'] = blockers
                blocked.append(f'{name}: unresolved advisories {dict(counts)}')
        except (KeyError, TypeError, AttributeError, OSError, ValueError) as error:
            summary[name] = {'unassessed': str(error)}
            blocked.append(f'{name}: {error}')
    (out / 'advisory-summary.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    if blocked:
        raise ValueError('; '.join(blocked))


if __name__ == '__main__':
    try:
        if sys.argv[1] == 'inventory':
            inventory(Path(sys.argv[2]))
        elif sys.argv[1] == 'secrets':
            check_secrets(Path(sys.argv[2]), Path(sys.argv[3]), Path(__file__).with_name('synthetic-fixtures.sha256'))
        elif sys.argv[1] == 'check':
            check(Path(sys.argv[2]), '--images' in sys.argv)
        else:
            sys.exit('expected inventory, secrets or check')
    except (KeyError, TypeError, OSError, ValueError, IndexError) as error:
        sys.exit(f'supply-chain check blocked: {error}')
