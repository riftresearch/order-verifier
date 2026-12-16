#!/usr/bin/env python3
"""4-way cross-language differential fuzzer (Rust vs TypeScript vs Go vs Python).

Feeds every conformance vector PLUS N structure-aware adversarial cases
simultaneously into all 4 verifier oracles and checks 100% agreement on:
  1. valid (accept vs reject)
  2. independent expect_valid verdict (when provided)
  3. every verified payload / certificate / root-cert summary field when valid=True
"""

from __future__ import annotations

import collections
import json
import os
import pathlib
import select
import subprocess
import sys
import threading
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
ORACLE_TIMEOUT_SECS = 15.0
STDERR_MAX_LINES = 200


class OracleProcess:
    def __init__(self, name: str, proc: subprocess.Popen[str]) -> None:
        self.name = name
        self.proc = proc
        self.stderr_chunks: collections.deque[str] = collections.deque(maxlen=STDERR_MAX_LINES)
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, name=f"stderr-{name}", daemon=True
        )
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        if self.proc.stderr is None:
            return
        for chunk in self.proc.stderr:
            self.stderr_chunks.append(chunk)

    def stderr_text(self) -> str:
        return "".join(self.stderr_chunks)

    def close(self) -> None:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)


def _require_path(path: pathlib.Path, hint: str) -> None:
    if not path.exists():
        raise RuntimeError(f"missing {path} — {hint}")


def start_oracles() -> dict[str, OracleProcess]:
    rust_bin = REPO_ROOT / "rust" / "target" / "release" / "diff-oracle"
    go_bin = REPO_ROOT / "go" / "diff-oracle-bin"
    ts_oracle = REPO_ROOT / "ts" / "bin" / "diff-oracle.ts"
    py_oracle = REPO_ROOT / "python" / "diff_oracle.py"
    py_venv = REPO_ROOT / "python" / ".venv" / "bin" / "python"

    _require_path(rust_bin, "run cargo build --release --features test-helpers --bin diff-oracle")
    _require_path(go_bin, "run go build -o diff-oracle-bin ./cmd/diff-oracle")
    _require_path(REPO_ROOT / "ts" / "dist" / "index.js", "run npm run build in ts/")

    py_env = dict(os.environ)
    py_env["PYTHONPATH"] = str(REPO_ROOT / "python" / "src")
    py_cmd = (
        [str(py_venv), str(py_oracle)]
        if py_venv.exists()
        else ["uv", "run", "--with", "cryptography>=50,<52", "python", str(py_oracle)]
    )

    cmds: dict[str, tuple[list[str], dict[str, str] | None]] = {
        "rust": ([str(rust_bin)], None),
        "ts": (["node", str(ts_oracle)], None),
        "go": ([str(go_bin)], None),
        "python": (py_cmd, py_env),
    }
    oracles: dict[str, OracleProcess] = {}
    for name, (cmd, env) in cmds.items():
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        oracles[name] = OracleProcess(name, proc)
    return oracles


def _readline_with_timeout(oracle: OracleProcess, timeout_secs: float) -> str:
    stdout = oracle.proc.stdout
    if stdout is None:
        raise RuntimeError(f"oracle {oracle.name} stdout is None")
    fd = stdout.fileno()
    ready, _, _ = select.select([fd], [], [], timeout_secs)
    if not ready:
        raise TimeoutError(
            f"oracle {oracle.name} timed out after {timeout_secs}s\nstderr:\n{oracle.stderr_text()}"
        )
    line = stdout.readline()
    if not line:
        raise RuntimeError(
            f"oracle {oracle.name} exited early (rc={oracle.proc.poll()})\n"
            f"stderr:\n{oracle.stderr_text()}"
        )
    return line


def query_all(oracles: dict[str, OracleProcess], raw_line: str) -> dict[str, dict[str, Any]]:
    for oracle in oracles.values():
        if oracle.proc.stdin is None:
            raise RuntimeError(f"oracle {oracle.name} stdin is None")
        oracle.proc.stdin.write(raw_line + "\n")
        oracle.proc.stdin.flush()

    results: dict[str, dict[str, Any]] = {}
    for name, oracle in oracles.items():
        resp_line = _readline_with_timeout(oracle, ORACLE_TIMEOUT_SECS)
        results[name] = json.loads(resp_line)
    return results


def check_4way_agreement(
    label: str,
    results: dict[str, dict[str, Any]],
    expect_valid: bool | None = None,
) -> bool:
    valids = {name: bool(r["valid"]) for name, r in results.items()}
    if len(set(valids.values())) != 1:
        print(f"\n[DIVERGENCE] case={label}")
        for name, r in results.items():
            print(f"  {name:6s}: valid={r['valid']} error={r.get('error')}")
        raise SystemExit(1)

    is_valid = next(iter(valids.values()))
    if expect_valid is not None and is_valid != expect_valid:
        print(f"\n[EXPECTATION MISMATCH] case={label} expected={expect_valid} got={is_valid}")
        for name, r in results.items():
            print(f"  {name:6s}: valid={r['valid']} error={r.get('error')}")
        raise SystemExit(1)

    if is_valid:
        for field in ("verified", "verified_root"):
            ref = results["rust"].get(field)
            for name, r in results.items():
                got = r.get(field)
                if got != ref:
                    print(f"\n[{field.upper()} DIVERGENCE] case={label} ({name} != rust)")
                    print(f"  rust  : {json.dumps(ref, sort_keys=True)}")
                    print(f"  {name:6s}: {json.dumps(got, sort_keys=True)}")
                    raise SystemExit(1)
    return is_valid


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x51F7C0DE2026

    t0 = time.monotonic()
    oracles = start_oracles()
    try:
        # Phase 1: All conformance vectors
        suite = json.loads((REPO_ROOT / "vectors" / "conformance.json").read_text(encoding="utf-8"))
        vectors = suite["vectors"]
        conf_valid = 0
        for v in vectors:
            req: dict[str, Any] = {
                "mode": v["mode"],
                "root_cert_pem": v["root_cert_pem"],
            }
            for opt_key in (
                "commitment",
                "order_response",
                "order_response_json",
                "expected_terms",
                "now",
            ):
                if v.get(opt_key) is not None:
                    req[opt_key] = v[opt_key]
            res = query_all(oracles, json.dumps(req))
            is_valid = check_4way_agreement(
                f"conformance:{v['id']}", res, expect_valid=v["expect_valid"]
            )
            if is_valid:
                conf_valid += 1
                if v.get("expected") is not None and res["rust"].get("verified") != v["expected"]:
                    raise RuntimeError(
                        f"conformance:{v['id']} verified summary differs from golden expected!"
                    )
                if (
                    v.get("expected_root") is not None
                    and res["rust"].get("verified_root") != v["expected_root"]
                ):
                    raise RuntimeError(
                        f"conformance:{v['id']} verified_root differs from golden expected_root!"
                    )
        print(
            f"Phase 1 (conformance): {len(vectors)} vectors "
            f"({conf_valid} valid / {len(vectors) - conf_valid} invalid) — 100% 4-way agreement"
        )

        # Phase 2: Structure-aware adversarial fuzz corpus from rust fuzz-gen
        fuzz_gen = REPO_ROOT / "rust" / "target" / "release" / "fuzz-gen"
        _require_path(
            fuzz_gen, "run cargo build --release --features test-helpers --bin fuzz-gen"
        )
        gen_proc = subprocess.Popen(
            [str(fuzz_gen), str(count), str(seed)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if gen_proc.stdout is None:
            raise RuntimeError("fuzz-gen stdout is None")
        gen_stderr: collections.deque[str] = collections.deque(maxlen=STDERR_MAX_LINES)

        def _drain_gen_stderr() -> None:
            if gen_proc.stderr is None:
                return
            for chunk in gen_proc.stderr:
                gen_stderr.append(chunk)

        gen_stderr_thread = threading.Thread(
            target=_drain_gen_stderr, name="stderr-fuzz-gen", daemon=True
        )
        gen_stderr_thread.start()

        fuzz_total = 0
        fuzz_rand = 0
        fuzz_valid = 0
        fuzz_checked_expect = 0
        for raw_line in gen_proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            meta = json.loads(line)
            label = meta["label"]
            expect_valid = meta.get("expect_valid")
            if expect_valid is not None:
                fuzz_checked_expect += 1
            if label.startswith("rand_"):
                fuzz_rand += 1
            # Pass raw line verbatim so raw order_response_json / escapes are never altered.
            res = query_all(oracles, line)
            if check_4way_agreement(f"fuzz:{label}", res, expect_valid=expect_valid):
                fuzz_valid += 1
            fuzz_total += 1
        gen_rc = gen_proc.wait(timeout=15)
        gen_stderr_thread.join(timeout=2)
        if gen_rc != 0:
            raise RuntimeError(f"fuzz-gen failed with rc={gen_rc}:\n{''.join(gen_stderr)}")
        if fuzz_rand < count or fuzz_checked_expect == 0:
            raise RuntimeError(
                f"incomplete fuzz run: got {fuzz_rand} randomized cases (expected >= {count}) "
                f"and {fuzz_checked_expect} independently asserted cases"
            )

        elapsed = time.monotonic() - t0
        print(
            f"Phase 2 (diff-fuzz)  : {fuzz_total} cases "
            f"({fuzz_valid} valid / {fuzz_total - fuzz_valid} invalid, "
            f"{fuzz_checked_expect} independently asserted) — 100% 4-way agreement in {elapsed:.2f}s"
        )
        print(
            f"TOTAL: {len(vectors) + fuzz_total} cases verified across "
            f"Rust, TypeScript, Go 1.27, and Python — ZERO divergences!"
        )
    finally:
        for oracle in oracles.values():
            oracle.close()


if __name__ == "__main__":
    main()
