"""Evaluate scan reports against the ground truth of the control samples (〈定義：v0.1 驗收〉).

    python3 -I toolkit/tools/acceptance_run.py --ground-truth samples/object-authz/ground-truth.json \\
        --report vulnerable=DIR --report patched=DIR ... \\
        [--manifest vulnerable=SCAN_MANIFEST ...] --out ACCEPTANCE_DIR

Each DIR is the sealed output directory of the scan run (toolkit/tools/scan_run.py) that the ground truth
names. With --manifest, the key the secret salt of the run's ScanManifest gives must authenticate the seal of DIR;
release mode (--mode release) needs it for every run, and the record says which seal regression took on its
digests alone. Nothing is run here: no Docker is needed. Writes ACCEPTANCE_DIR/acceptance.json and acceptance.md.

Exit status: 0 the selected mode passed; 1 the selected mode did not pass (the record says which case); 2 an input
was refused and nothing was written. The work is toolkit.acceptance.main(); this file only puts the repository
on the path (-I leaves the working directory off it).
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

def cli_main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    from toolkit import acceptance
    sys.exit(acceptance.main(sys.argv[1:], sys.stdout, sys.stderr))


if __name__ == '__main__':
    cli_main()
