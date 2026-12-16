import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CommitmentRootCert,
  type ExpectedOrderTerms,
  type OrderCommitment,
  type OrderResponse,
  PROD_COMMITMENT_ROOT_CERT_PEM,
  formatNanosAsRfc3339,
  prodRootCert,
  verifyOrderCommitmentForDeposit,
  verifyOrderCommitmentHistorical,
  verifyOrderResponseForDeposit,
  verifyOrderResponseHistorical,
  verifyOrderResponseJsonForDeposit,
  verifyOrderResponseJsonHistorical,
} from "../dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..", "..");

interface ConformanceSuite {
  spec_version: number;
  vectors: Array<{
    id: string;
    description: string;
    mode: string;
    root_cert_pem: string;
    commitment?: OrderCommitment;
    order_response?: OrderResponse;
    order_response_json?: string;
    expected_terms?: ExpectedOrderTerms;
    now?: string;
    expect_valid: boolean;
    expected?: {
      version: number;
      root_key_id: string;
      signer_key_id: string;
      signer_public_key_sha256: string;
      san_dns: string;
      not_before: string;
      not_after: string;
      order_id: string;
      quote_id: string;
      format: string;
      deposit_address: string;
      from: string;
      to: string;
      amount_in: string;
      to_address: string;
      refund_address: string | null;
      integrator_fee_bps: number | null;
      integrator_fee_recipient: string | null;
      deposit_deadline: string;
      deposit_deadline_ns: string;
      signed_at: string;
      signed_at_ns: string;
    };
    expected_root?: {
      root_key_id: string;
      der_sha256: string;
      ski: string;
      not_before: string;
      not_after: string;
    };
  }>;
}

test("embedded prod root cert matches certs/prod-commitment-root.pem and all published fingerprints", () => {
  const canonical = readFileSync(resolve(repoRoot, "certs/prod-commitment-root.pem"), "utf8");
  assert.equal(PROD_COMMITMENT_ROOT_CERT_PEM, canonical);
  const root = prodRootCert();
  assert.equal(root.keyId, "81f09783d35cbf87");
  assert.equal(root.skiHex, "6d59f3cdb5e1f17e7bf4956f99a5d54756364ab8");
  assert.equal(root.derSha256, "cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0");
  assert.equal(
    createHash("sha256").update(PROD_COMMITMENT_ROOT_CERT_PEM, "utf8").digest("hex"),
    "0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c",
  );
  // Confirm cached prodRootCert publicKey getter returns a defensive copy (cannot tamper in-process).
  const pkCopy = root.publicKey;
  pkCopy[0] ^= 0xff;
  assert.notEqual(root.publicKey[0], pkCopy[0]);
  // Confirm runtime constructor cannot be invoked directly from JS.
  const RootCtor = CommitmentRootCert as unknown as new (...args: unknown[]) => unknown;
  assert.throws(() => new RootCtor(Symbol("fake"), {}), /fromPem|fromDer/);
  assert.equal(Object.isFrozen(root), true);
});

test("conformance suite", () => {
  const suite: ConformanceSuite = JSON.parse(
    readFileSync(resolve(repoRoot, "vectors/conformance.json"), "utf8"),
  );
  assert.equal(suite.spec_version, 1);
  assert.ok(suite.vectors.length >= 100);

  for (const v of suite.vectors) {
    if (v.mode === "root_cert") {
      if (!v.expect_valid) {
        assert.throws(() => CommitmentRootCert.fromPem(v.root_cert_pem), `vector ${v.id} should fail`);
      } else {
        const root = CommitmentRootCert.fromPem(v.root_cert_pem);
        if (v.expected_root) {
          assert.equal(root.keyId, v.expected_root.root_key_id, v.id);
          assert.equal(root.derSha256, v.expected_root.der_sha256, v.id);
          assert.equal(root.skiHex, v.expected_root.ski, v.id);
          assert.equal(formatNanosAsRfc3339(root.notBeforeSec * 1_000_000_000n), v.expected_root.not_before, v.id);
          assert.equal(formatNanosAsRfc3339(root.notAfterSec * 1_000_000_000n), v.expected_root.not_after, v.id);
        }
      }
      continue;
    }

    const root = CommitmentRootCert.fromPem(v.root_cert_pem);
    const run = () => {
      switch (v.mode) {
        case "commitment_historical":
          return verifyOrderCommitmentHistorical(root, v.commitment!);
        case "commitment_for_deposit":
          return verifyOrderCommitmentForDeposit(root, v.commitment!, v.expected_terms!, v.now!);
        case "order_response_historical":
          return verifyOrderResponseHistorical(v.order_response!, root);
        case "order_response_for_deposit":
          return verifyOrderResponseForDeposit(v.order_response!, v.expected_terms!, root, v.now!);
        case "order_response_json_historical":
          return verifyOrderResponseJsonHistorical(v.order_response_json!, root);
        case "order_response_json_for_deposit":
          return verifyOrderResponseJsonForDeposit(v.order_response_json!, v.expected_terms!, root, v.now!);
        default:
          throw new Error(`unknown mode ${v.mode}`);
      }
    };

    if (!v.expect_valid) {
      assert.throws(run, `vector ${v.id} (${v.description}) MUST fail`);
    } else {
      const verified = run();
      if (v.expected) {
        assert.equal(verified.payload.version, v.expected.version, v.id);
        assert.equal(root.keyId, v.expected.root_key_id, v.id);
        assert.equal(verified.cert.signerKeyId, v.expected.signer_key_id, v.id);
        assert.equal(verified.cert.signerPublicKeySha256, v.expected.signer_public_key_sha256, v.id);
        assert.equal(verified.cert.sanDns, v.expected.san_dns, v.id);
        assert.equal(formatNanosAsRfc3339(verified.cert.notBeforeSec * 1_000_000_000n), v.expected.not_before, v.id);
        assert.equal(formatNanosAsRfc3339(verified.cert.notAfterSec * 1_000_000_000n), v.expected.not_after, v.id);
        assert.equal(verified.payload.order_id, v.expected.order_id, v.id);
        assert.equal(verified.payload.quote_id, v.expected.quote_id, v.id);
        assert.equal(verified.payload.format, v.expected.format, v.id);
        assert.equal(verified.payload.deposit_address, v.expected.deposit_address, v.id);
        assert.equal(verified.payload.from, v.expected.from, v.id);
        assert.equal(verified.payload.to, v.expected.to, v.id);
        assert.equal(verified.payload.amount_in, v.expected.amount_in, v.id);
        assert.equal(verified.payload.to_address, v.expected.to_address, v.id);
        assert.equal(verified.payload.refund_address, v.expected.refund_address, v.id);
        assert.equal(verified.payload.integrator_fee_bps, v.expected.integrator_fee_bps, v.id);
        assert.equal(verified.payload.integrator_fee_recipient, v.expected.integrator_fee_recipient, v.id);
        assert.equal(verified.payload.deposit_deadline, v.expected.deposit_deadline, v.id);
        assert.equal(verified.payload.deposit_deadline_ns.toString(), v.expected.deposit_deadline_ns, v.id);
        assert.equal(verified.payload.signed_at, v.expected.signed_at, v.id);
        assert.equal(verified.payload.signed_at_ns.toString(), v.expected.signed_at_ns, v.id);
      }
    }
  }
});
