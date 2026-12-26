#!/usr/bin/env bash
# TK-SUP-002. Bootstrap from a verified wheel before running any pip code.
set -euo pipefail
cd "$(dirname "$0")/../.."
python_bin=${PYTHON:-python3}
"$python_bin" -I -c 'import platform, sys
if sys.implementation.name != "cpython" or sys.version_info[:2] not in ((3,12),(3,13),(3,14)) or (sys.platform, platform.machine()) != ("linux","x86_64"):
    sys.exit("requires Linux x86_64 CPython 3.12–3.14")'
rm -rf .venv
"$python_bin" -I -m venv --without-pip .venv
.venv/bin/python -I - <<'PY'
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

lock = Path('toolkit/requirements.lock')
version, digest = re.search(r'^pip==([0-9.]+)\s+--hash=sha256:([0-9a-f]{64})$',
                            lock.read_text().replace(chr(92) + '\n', ''), re.M).groups()
with tempfile.TemporaryDirectory() as tmp:
    wheel = Path(tmp) / f'pip-{version}-py3-none-any.whl'
    source = 'https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/'
    # Policy limit of 60 seconds per blocking network operation for the bootstrap wheel.
    with urllib.request.urlopen(source + wheel.name, timeout=60) as r:
        data = r.read()
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit('pip wheel digest mismatch')
    wheel.write_bytes(data)
    env = {'PATH': os.environ['PATH'], 'PIP_CONFIG_FILE': os.devnull}
    subprocess.run([sys.executable, '-I', '-c',
                    'import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module("pip", run_name="__main__")',
                    str(wheel), '--disable-pip-version-check', 'install', '--find-links', tmp,
                    '--require-hashes', '--only-binary=:all:', '--force-reinstall', '-r', str(lock)], env=env, check=True)
    subprocess.run([sys.executable, '-I', '-m', 'pip', 'check'], env=env, check=True)
PY
