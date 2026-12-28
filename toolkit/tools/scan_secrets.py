"""TK-SEC-010, TK-SEC-011. Offline, local files only. JSON on stdout, no model or service credentials."""
import argparse
import json
import secrets
import sys
from pathlib import Path

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from toolkit import secrets_scan


def main(argv, out, err):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    args = parser.parse_args(argv)
    if not args.project.is_dir():
        print('project must be a directory', file=err)
        return 2
    scanner = secrets_scan.Scanner(secrets.token_bytes(32))
    try:
        result = secrets_scan.scan_project(scanner, args.project)
        # Filenames themselves are untrusted. Never emit raw paths on a masking failure.
        for entry in result['findings'] + result['not_scanned']:
            entry['file'], _ = secrets_scan.mask_text(scanner, entry['file'])
    except (secrets_scan.ScanFailed, OSError, UnicodeError):
        print('offline scan failed, no result released', file=err)
        return 2
    incomplete = bool(result['not_scanned']) or not any(result['files'].values())
    print(json.dumps(dict(result, complete=not incomplete, fingerprint_scope='run'), indent=2), file=out)
    if incomplete:
        return 2
    return 1 if result['findings'] else 0


def cli_main():
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))


if __name__ == '__main__':
    cli_main()
