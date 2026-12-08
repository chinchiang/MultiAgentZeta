"""Python-to-Rust JSON stdio bridge (ADR-0002, ADR-0003).

Keeps subprocess execution outside `secrets_scan.py` (so `secrets_scan.py` stays free of subprocess/network
imports per TK-SEC-006) while providing OS-enforced hard timeouts for the Rust binaries under `rust/`.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from toolkit import secrets_scan, transport

REPO = Path(__file__).resolve().parents[1]


def find_binary(name):
    """Locate a compiled Rust binary (env override, release build, or debug build), or None. An override names
    the binary: when it is not a file there is none, and no build under rust/target is used in its place, so
    which executable runs does not depend on what else happens to be built (〈定義：機密掃描與遮罩〉 送出前)."""
    env_key = f'MAZ_{name.upper().replace("-", "_")}_BIN'
    if os.environ.get(env_key):
        p = Path(os.environ[env_key])
        return p if p.is_file() else None
    for profile in ('release', 'debug'):
        cand = REPO / 'rust' / 'target' / profile / name
        if cand.is_file():
            return cand
    return None


# maz-secrets exits with this status for a JWT payload nested deeper than secrets_scan.MAX_DEPTH, where the
# built-in scanner fails the scan too (〈定義：機密掃描與遮罩〉 規則與版本).
TOO_DEEP = 3


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class RustScanner:
    """Secret scanner backed by `rust/maz-secrets` (zero unsafe, hard OS timeout).

    Its rules are those of secrets_scan.Scanner, rule by rule (v2; v1 missed what the Python one masks, #109), and
    a differential test holds the two to the same hits (test_rust_components). It is the scanner of a run
    (〈定義：機密掃描與遮罩〉 送出前): scan.run() builds it at preflight and is blocked without its executable. It
    reports its own rule version and the digest of its executable, so a report says which scanner masked it."""
    rule_version = 'maz-secrets-rules-v2'
    scanner_name = 'maz-secrets'

    def __init__(self, salt, *, binary=None, timeout=None):
        self._salt = salt if isinstance(salt, bytes) else str(salt).encode('utf-8')
        self.binary = Path(binary) if binary is not None else find_binary('maz-secrets')
        if self.binary is None or not self.binary.is_file():
            raise FileNotFoundError('maz-secrets binary not built; run `cargo build --locked --manifest-path rust/Cargo.toml`')
        self.timeout = timeout
        # 〈定義：機密掃描與遮罩〉 報告: the digest of the executable that masks, as the report records it. It is
        # checked again before each run, so what was run is what the report names.
        self.binary_sha256 = file_sha256(self.binary)

    def _call_payload(self, payload_obj):
        try:
            now = file_sha256(self.binary)
        except OSError:
            now = None
        if now != self.binary_sha256:  # replaced since: its masking is not the one the report would name
            raise secrets_scan.ScanFailed(f'the maz-secrets binary is no longer the one with digest '
                                          f'sha256:{self.binary_sha256}')
        limit = self.timeout if self.timeout is not None else secrets_scan.TIME_LIMIT
        if limit <= 0:
            raise secrets_scan.ScanFailed(f'the secret scan took longer than {limit:g} seconds')
        # the integer limit of this Python, which json.loads in the built-in scanner follows: the two read the same
        # JWT payloads whatever it is set to (CODING_STANDARDS rule 16)
        payload = json.dumps({**payload_obj, 'int_max_str_digits': sys.get_int_max_str_digits()}, ensure_ascii=False)
        try:
            proc = subprocess.run(
                [str(self.binary)],
                input=payload,
                capture_output=True,
                text=True,
                timeout=limit,
                env=transport.child_env(),  # no credential of this process reaches the child (#112)
            )
        except subprocess.TimeoutExpired:
            raise secrets_scan.ScanFailed(f'the secret scan took longer than {limit:g} seconds') from None
        except OSError as e:
            raise secrets_scan.ScanFailed(f'the secret scan did not complete: {type(e).__name__}') from None
        if proc.returncode == TOO_DEEP:
            raise secrets_scan.ScanFailed(secrets_scan.TOO_DEEP)
        if proc.returncode != 0:
            raise secrets_scan.ScanFailed(f'maz-secrets exited with {proc.returncode}')
        try:
            return json.loads(proc.stdout)
        except ValueError as e:
            raise secrets_scan.ScanFailed(f'maz-secrets returned invalid JSON: {e}') from None

    def scan(self, text):
        return self._call_payload({'op': 'scan', 'salt_hex': self._salt.hex(), 'text': text})['hits']

    def mask(self, text):
        res = self._call_payload({'op': 'mask', 'salt_hex': self._salt.hex(), 'text': text})
        return res['masked'], res['hits']

    def mask_batch(self, texts):
        """Mask a list of strings in a single Rust subprocess invocation."""
        if not texts:
            return []
        res = self._call_payload({'op': 'mask_batch', 'salt_hex': self._salt.hex(), 'texts': list(texts)})
        return [(item['masked'], item['hits']) for item in res['results']]


def run_extract(project_dir, *, binary=None, timeout=30.0):
    """Run `rust/maz-extract` on `project_dir` and return parsed JSON {'rule', 'facts', 'unresolved'}."""
    bin_path = Path(binary) if binary is not None else find_binary('maz-extract')
    if bin_path is None or not bin_path.is_file():
        raise FileNotFoundError('maz-extract binary not built; run `cargo build --locked --manifest-path rust/Cargo.toml`')
    proc = subprocess.run([str(bin_path), str(project_dir)], capture_output=True, text=True, timeout=timeout, check=True,
                          env=transport.child_env())
    return json.loads(proc.stdout)


class RelayProcess:
    """Managed subprocess for `rust/maz-relay` loopback TCP relay (TK-ENV-008, ADR-0003)."""

    def __init__(self, listen_addr, upstream_addr, *, binary=None):
        bin_path = Path(binary) if binary is not None else find_binary('maz-relay')
        if bin_path is None or not bin_path.is_file():
            raise FileNotFoundError('maz-relay binary not built; run `cargo build --locked --manifest-path rust/Cargo.toml`')
        self.proc = subprocess.Popen(
            [str(bin_path), '--listen', listen_addr, '--upstream', upstream_addr],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=transport.child_env(),
        )

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc.stderr is not None:
            self.proc.stderr.close()
