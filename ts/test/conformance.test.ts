import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  type ExpectedOrderTerms,
  type OrderCommitment,
  PROD_ROOT_CERT_PEM,
  RootCert,
  prodRootCert,
  verify,
} from "../dist/index.js";

function fmtNs(ns: bigint): string {
  const rem = ((ns % 1_000_000_000n) + 1_000_000_000n) % 1_000_000_000n;
  const dt = new Date(Number((ns - rem) / 1_000_000_000n) * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const base = `${p(dt.getUTCFullYear(), 4)}-${p(dt.getUTCMonth() + 1)}-${p(dt.getUTCDate())}T${p(dt.getUTCHours())}:${p(dt.getUTCMinutes())}:${p(dt.getUTCSeconds())}`;
  if (rem === 0n) return `${base}Z`;
  const frac = rem.toString().padStart(9, "0");
  const n = frac.replace(/0+$/, "").length;
  return `${base}.${frac.slice(0, n <= 3 ? 3 : n <= 6 ? 6 : 9)}Z`;
}

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

interface Vector {
  id: string;
  mode: string;
  root_cert_pem: string;
  commitment?: OrderCommitment;
  expected_terms?: ExpectedOrderTerms;
  now?: string;
  expect_valid: boolean;
  expect_error?: string;
  expected?: Record<string, unknown>;
}

test("prod root cert matches canonical and constructor is protected", () => {
  const canonical = readFileSync(resolve(repoRoot, "certs/prod-commitment-root.pem"), "utf8");
  assert.equal(PROD_ROOT_CERT_PEM, canonical);
  const root = prodRootCert();
  assert.equal(Object.isFrozen(root), true);
  const Ctor = RootCert as unknown as new (...a: unknown[]) => unknown;
  assert.throws(() => new Ctor(Symbol("fake"), {}));
});

test("conformance suite", () => {
  const suite = JSON.parse(readFileSync(resolve(repoRoot, "vectors/conformance.json"), "utf8")) as {
    spec_version: number;
    vectors: Vector[];
  };
  assert.equal(suite.spec_version, 1);
  for (const v of suite.vectors) {
    if (v.mode === "root_cert") {
      if (v.expect_valid) RootCert.fromPem(v.root_cert_pem);
      else assert.throws(() => RootCert.fromPem(v.root_cert_pem), v.id);
      continue;
    }
    const root = RootCert.fromPem(v.root_cert_pem);
    assert.equal(v.mode, "verify", v.id);
    const run = () => verify(v.commitment!, v.expected_terms!, { root, now: v.now! });
    if (!v.expect_valid) {
      assert.throws(
        run,
        (err: unknown) =>
          !v.expect_error || (err instanceof Error && err.message === v.expect_error),
        v.id,
      );
      continue;
    }
    const p = run();
    if (v.id === "valid_live_prod_order") {
      assert.throws(() =>
        verify(v.commitment!, v.expected_terms!, {
          root,
          now: 1_797_388_980_000_000_000n as unknown as string,
        }),
      );
    }
    if (v.expected) {
      assert.deepEqual(
        {
          version: p.version,
          order_id: p.order_id,
          quote_id: p.quote_id,
          format: p.format,
          deposit_address: p.deposit_address,
          from: p.from,
          to: p.to,
          quoted_amount_in: p.quoted_amount_in,
          to_address: p.to_address,
          refund_address: p.refund_address,
          integrator_fee_bps: p.integrator_fee_bps,
          integrator_fee_recipient: p.integrator_fee_recipient,
          deposit_deadline: fmtNs(p.deposit_deadline_ns),
          deposit_deadline_ns: p.deposit_deadline_ns.toString(),
          signed_at: fmtNs(p.signed_at_ns),
          signed_at_ns: p.signed_at_ns.toString(),
        },
        v.expected,
        v.id,
      );
    }
  }
});
