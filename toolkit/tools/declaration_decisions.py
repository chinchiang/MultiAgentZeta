"""Accept or reject candidate test declarations (〈定義：候選測試宣告的確認紀錄〉, TK-HRV-003).

    python3 -I toolkit/tools/declaration_decisions.py list   --proposals REPORT_DIR/candidate-declarations.json \
        --record PATH --project SAMPLE --manifest SCAN_MANIFEST
    python3 -I toolkit/tools/declaration_decisions.py accept --proposals REPORT_DIR/candidate-declarations.json \
        --record PATH --project SAMPLE --manifest SCAN_MANIFEST --declaration TEST_ID [--declaration TEST_ID ...] \
        --confirmer NAME --reason TEXT [--new]
    python3 -I toolkit/tools/declaration_decisions.py reject (the same options)
    python3 -I toolkit/tools/declaration_decisions.py export --proposals ... --record PATH --project SAMPLE \
        --manifest SCAN_MANIFEST

export prints, as JSON, the two references and the accepted declarations for the ScanManifest of the run that uses
them; it writes nothing. SCAN_MANIFEST is the ScanManifest of the run that wrote REPORT_DIR: the key its secret
salt gives must authenticate the seal of REPORT_DIR, so a run that referenced no salt has no declarations to decide on. accept and reject print the new digest of the record on standard output, for the ScanManifest to reference; why
nothing was written is reported on standard error. The record is in the control zone, never inside the sample
source. The work is toolkit.declaration_decisions.main(); this file only puts the repository on the path (-I
leaves the working directory off it).
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def cli_main():
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    from toolkit import declaration_decisions
    for stream in (sys.stdout, sys.stderr):  # -I ignores PYTHONIOENCODING; the messages carry non-ASCII paths
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    sys.exit(declaration_decisions.main(sys.argv[1:], sys.stdout, sys.stderr))


if __name__ == '__main__':
    cli_main()
