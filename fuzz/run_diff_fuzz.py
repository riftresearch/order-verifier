"""4-way cross-language differential fuzzer (Rust vs TypeScript vs Go vs Python)."""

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


class Oracle:
    def __init__(self, name: str, proc: subprocess.Popen[str]) -> None:
        self.name = name
        self.proc = proc
        self.stderr: collections.deque[str] = collections.deque(maxlen=200)
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self) -> None:
        if self.proc.stderr:
            for chunk in self.proc.stderr:
                self.stderr.append(chunk)

    def close(self) -> None:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2)


def start_oracles() -> dict[str, Oracle]:
    py_env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "python" / "src")}
    cmds = {
        "rust": ([str(REPO_ROOT / "rust/target/release/diff-oracle")], None),
        "ts": (["node", str(REPO_ROOT / "ts/bin/diff-oracle.ts")], None),
        "go": ([str(REPO_ROOT / "go/diff-oracle-bin")], None),
        "python": (
            [
                "uv",
                "run",
                "--no-project",
                "--with",
                "cryptography>=50,<52",
                "python",
                str(REPO_ROOT / "python/diff_oracle.py"),
            ],
            py_env,
        ),
    }
    return {
        k: Oracle(
            k,
            subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=env,
            ),
        )
        for k, (cmd, env) in cmds.items()
    }


def query(oracles: dict[str, Oracle], line: str) -> dict[str, dict[str, Any]]:
    for o in oracles.values():
        assert o.proc.stdin
        o.proc.stdin.write(line + "\n")
        o.proc.stdin.flush()
    out: dict[str, dict[str, Any]] = {}
    for k, o in oracles.items():
        assert o.proc.stdout
        if not select.select([o.proc.stdout.fileno()], [], [], 15.0)[0]:
            raise TimeoutError(f"oracle {k} timed out\n{''.join(o.stderr)}")
        resp = o.proc.stdout.readline()
        if not resp:
            raise RuntimeError(f"oracle {k} exited early\n{''.join(o.stderr)}")
        out[k] = json.loads(resp)
    return out


def check(label: str, res: dict[str, dict[str, Any]], expect: bool | None = None) -> bool:
    valids = {k: bool(r["valid"]) for k, r in res.items()}
    if len(set(valids.values())) != 1 or (
        expect is not None and next(iter(valids.values())) != expect
    ):
        print(f"\n[DIVERGENCE] {label} expect={expect}")
        for k, r in res.items():
            print(f"  {k:6s}: valid={r['valid']} error={r.get('error')}")
        raise SystemExit(1)
    ok = next(iter(valids.values()))
    if ok:
        ref = res["rust"].get("verified")
        for k, r in res.items():
            if r.get("verified") != ref:
                print(f"\n[SUMMARY DIVERGENCE] {label} ({k} != rust)")
                print(f"  rust  : {ref}\n  {k:6s}: {r.get('verified')}")
                raise SystemExit(1)
    return ok


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = sys.argv[2] if len(sys.argv) > 2 else "0x51F7C0DE2026"
    t0 = time.monotonic()
    oracles = start_oracles()
    try:
        suite = json.loads((REPO_ROOT / "vectors/conformance.json").read_text("utf-8"))["vectors"]
        cv = 0
        for v in suite:
            req = {
                k: v[k]
                for k in ("mode", "root_cert_pem", "commitment", "expected_terms", "now")
                if k in v
            }
            res = query(oracles, json.dumps(req))
            if check(f"conf:{v['id']}", res, v["expect_valid"]):
                cv += 1
                if v.get("expected") is not None and res["rust"].get("verified") != v["expected"]:
                    raise RuntimeError(f"conf:{v['id']} verified mismatch vs golden")
        print(
            f"Phase 1 (conformance): {len(suite)} vectors ({cv} valid / {len(suite) - cv} invalid) — 100% 4-way agreement"
        )

        gen = subprocess.Popen(
            [str(REPO_ROOT / "rust/target/release/fuzz-gen"), str(count), seed],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert gen.stdout
        total = rand = fv = det = 0
        for line in gen.stdout:
            line = line.strip()
            if not line:
                continue
            meta = json.loads(line)
            if meta.get("expect_valid") is not None:
                det += 1
            if meta["label"].startswith("rand_"):
                rand += 1
            if check(f"fuzz:{meta['label']}", query(oracles, line), meta.get("expect_valid")):
                fv += 1
            total += 1
        if gen.wait(timeout=15) != 0:
            raise RuntimeError(f"fuzz-gen failed: {gen.stderr.read() if gen.stderr else ''}")
        if rand < count or det == 0:
            raise RuntimeError(f"incomplete fuzz run: rand={rand}/{count}, det={det}")
        print(
            f"Phase 2 (diff-fuzz)  : {total} cases ({fv} valid / {total - fv} invalid, {det} asserted) — 100% 4-way agreement in {time.monotonic() - t0:.2f}s"
        )
        print(
            f"TOTAL: {len(suite) + total} cases verified across Rust, TypeScript, Go 1.27, and Python — ZERO divergences!"
        )
    finally:
        for o in oracles.values():
            o.close()


if __name__ == "__main__":
    main()
