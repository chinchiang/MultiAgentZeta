
# The version of the toolkit itself, named in every report (TK-EVD-001: 工具版本). Not the version of the
# design documents, which have their own.
import hashlib
from pathlib import Path

__version__ = '0.1.0a0'

_ROOT = Path(__file__).resolve().parent


def build_digest():
    """Content digest of the toolkit's runtime code, schemas, policy templates, and review bundle (TK-RUN-003).
    Changes whenever judging logic, rules, or templates change, even when __version__ stays the same."""
    h = hashlib.sha256()
    files = sorted(
        p for p in (
            list(_ROOT.glob('*.py'))
            + list((_ROOT / 'schemas').glob('*.json'))
            + list((_ROOT / 'policy-templates').glob('*.json'))
            + list((_ROOT / 'review-bundle').glob('*'))
        ) if p.is_file()
    )
    for path in files:
        rel = path.relative_to(_ROOT).as_posix()
        h.update(rel.encode('utf-8') + b'\0')
        h.update(path.read_bytes() + b'\0')
    return 'sha256:' + h.hexdigest()
