"""Cross-check a compiler audit against a dated Debian tracker snapshot. No release exceptions."""
import csv
import hashlib
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from toolkit import transport

SOURCES = {
    'linux-libc-dev': 'linux', 'zlib1g': 'zlib', 'zlib1g-dev': 'zlib',
    'libc6': 'glibc', 'libc6-dev': 'glibc', 'libc-bin': 'glibc', 'libc-dev-bin': 'glibc',
    'libseccomp2': 'libseccomp', 'liblzma5': 'xz-utils', 'libacl1': 'acl',
    'libtinfo6': 'ncurses', 'ncurses-base': 'ncurses', 'libsystemd0': 'systemd', 'libudev1': 'systemd',
    'libssl-dev': 'openssl', 'libssl3': 'openssl', 'perl-base': 'perl', 'openssl': 'openssl', 'dpkg': 'dpkg',
}
REVIEW = {
    'linux': 'UAPI headers only, verify host kernel separately',
    'zlib': 'MiniZip symbols absent, verify distribution applicability',
    'glibc': 'C.UTF-8 mitigation only, review static converter reachability',
    'libseccomp': 'check patched package and unscored advisories',
    'xz-utils': 'check upstream 5.8.5 rebuild against distribution patches',
    'acl': 'review 2.4.0 source rebuild against distribution patches',
    'ncurses': 'infocmp absent, confirm affected component',
    'systemd': 'systemd-homed absent, confirm affected component',
    'openssl': 'review certificate validation paths and static archives',
    'perl': 'Archive::Tar absent, confirm affected component',
    'dpkg': 'dpkg-source absent, review unpacking paths',
}


def compare(version, fixed):
    if not fixed or fixed == '0' or not version:
        return 'unverified'
    for field in (version, fixed):
        if not re.fullmatch('[0-9][0-9A-Za-z.+:~-]*', field):
            raise ValueError('invalid Debian version')
    result = subprocess.run(['dpkg', '--compare-versions', version, 'ge', fixed], timeout=5)
    if result.returncode not in (0, 1):
        raise ValueError('Debian version comparison failed')
    return 'at_or_above' if result.returncode == 0 else 'below'


def review(before, after, tracker, versions):
    """sid is a source-version reference, never a verdict for a backport."""
    hits = {(x['package'], x['id']): x['severity'] for x in after['findings']}
    linked = after['native_archives']
    for row in before['findings']:
        if row['severity'] not in {'CRITICAL', 'HIGH', 'UNKNOWN'}:
            continue
        ident, name = row['id'], row['package']
        source = SOURCES.get(name)
        current = versions.get(name)
        entry = tracker.get(source, {}).get(ident, {}).get('releases', {})
        ref = entry.get('sid', {})
        fixed = ref.get('fixed_version') if ref.get('status') == 'resolved' else None
        archives = sorted(k for k, v in linked.items() if (v['package'], v['version']) == (name, current))
        comparison = compare(current, fixed)
        if not current or not source or comparison == 'unverified':
            action = 'obtain_vendor_evidence'
        elif comparison == 'below':
            action = 'check_backport_or_upgrade'
        else:
            action = 'verify_fix_against_source'
        yield [ident, name, row['version'], row['severity'], current or 'missing', hits.get((name, ident), 'not_reported'),
               source or 'unknown', entry.get('bookworm', {}).get('status', 'unknown'), fixed or '-',
               comparison, ','.join(archives) or '-', action, REVIEW.get(source, 'manual review required')]


def main(audit, current, database):
    report, old = transport.read_json_file(audit)
    after, new = transport.read_json_file(current)
    advisories, tracker = transport.read_json_file(database)
    previous, = [c for c in report['checks'] if c['target'].startswith('postgrest-compiler@')]
    lock = transport.read_json(ROOT / 'toolkit/rebuild/builder.json')
    if after['evidence'] != lock['files'] or after['output_sha256'] != lock['rest'] or after['gaps']:
        raise ValueError('unverified compiler inventory')
    writer = csv.writer(sys.stdout, delimiter='\t', lineterminator='\n')
    for key, data in zip(('audit', 'current', 'tracker'), (old, new, tracker)):
        writer.writerow(['# ' + key, hashlib.sha256(data).hexdigest()])
    writer.writerow('id package previous_version previous_severity version rescan source bookworm sid_fixed comparison linked action review'.split())
    writer.writerows(review(previous, after, advisories, dict(lock['packages']['builder.status'])))


def vendor_comparisons(rows, tracker, lock):
    """TK-SUP-002. Compare the actual compiler versions to their own suite, without granting exceptions."""
    versions = dict(lock['packages']['builder.status'])
    for row in rows:
        if not row['target'].startswith('postgrest-compiler@'):
            continue
        package = row['package']
        source = SOURCES.get(package)
        if source not in ('linux', 'glibc', 'openssl', 'zlib'):
            continue
        suite = {'linux': 'sid', 'zlib': 'trixie'}.get(source, 'bookworm')
        if versions.get(package) != row['version']:
            raise ValueError('unexpected compiler package version')
        release = tracker.get(source, {}).get(row['id'], {}).get('releases', {}).get(suite, {})
        status = release.get('status', 'unknown')
        fixed = release.get('fixed_version') if status == 'resolved' else None
        comparison = compare(row['version'], fixed)
        row['vendor'] = dict(source=source, suite=suite, status=status, fixed=fixed, comparison=comparison)
        if source == 'linux':
            row['vendor'].update(headers_sha256=lock['files']['headers.list'], host_kernel='not_evaluated')


def matches_build(builder, lock):
    """TK-SUP-002. Recheck the pinned PostgREST evidence even before any signature exists."""
    core = builder['pre_optimization']
    links = builder['numeric_link_map']
    return (builder['evidence'] == lock['files'] and builder['output_sha256'] == lock['rest']
            and core['modules_sha256'] == lock['files']['core.modules']
            and type(core['dumps']) is int and core['dumps'] > 0
            and type(core['readFloat_matches']) is int and core['readFloat_matches'] == 0
            and {'libc.a', 'libpq.a', 'libssl.a', 'libcrypto.a'} <= builder['native_comparisons'].keys()
            and len(links) == 4 and all(sum(line.startswith(state + ' ') and symbol in line
                                           for line in links) == 1
                                       for state, name in [('discarded', 'readFloat'), ('linked', 'readHex')]
                                       for symbol in ('Numeric_' + name + '_info ', 'Numeric_' + name + '_closure ')))


if __name__ == '__main__':
    main(*sys.argv[1:])
