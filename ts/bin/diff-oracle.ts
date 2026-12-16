import { createInterface } from "node:readline";

import {
  CommitmentRootCert,
  type ExpectedOrderTerms,
  type OrderCommitment,
  type OrderResponse,
  formatNanosAsRfc3339,
  verifyOrderCommitmentForDeposit,
  verifyOrderCommitmentHistorical,
  verifyOrderResponseForDeposit,
  verifyOrderResponseHistorical,
  verifyOrderResponseJsonForDeposit,
  verifyOrderResponseJsonHistorical,
} from "../dist/index.js";

interface OracleRequest {
  mode: string;
  root_cert_pem: string;
  commitment?: OrderCommitment;
  order_response?: OrderResponse;
  order_response_json?: string;
  expected_terms?: ExpectedOrderTerms;
  now?: string;
}

function evalOne(req: OracleRequest): unknown {
  try {
    const root = CommitmentRootCert.fromPem(req.root_cert_pem);
    if (req.mode === "root_cert") {
      return {
        valid: true,
        verified_root: {
          root_key_id: root.keyId,
          der_sha256: root.derSha256,
          ski: root.skiHex,
          not_before: formatNanosAsRfc3339(root.notBeforeSec * 1_000_000_000n),
          not_after: formatNanosAsRfc3339(root.notAfterSec * 1_000_000_000n),
        },
      };
    }
    let verified;
    switch (req.mode) {
      case "commitment_historical":
        if (!req.commitment) throw new Error("missing commitment");
        verified = verifyOrderCommitmentHistorical(root, req.commitment);
        break;
      case "commitment_for_deposit":
        if (!req.commitment || !req.expected_terms || typeof req.now !== "string") {
          throw new Error("missing commitment, expected_terms, or now");
        }
        verified = verifyOrderCommitmentForDeposit(root, req.commitment, req.expected_terms, req.now);
        break;
      case "order_response_historical":
        if (!req.order_response) throw new Error("missing order_response");
        verified = verifyOrderResponseHistorical(req.order_response, root);
        break;
      case "order_response_for_deposit":
        if (!req.order_response || !req.expected_terms || typeof req.now !== "string") {
          throw new Error("missing order_response, expected_terms, or now");
        }
        verified = verifyOrderResponseForDeposit(req.order_response, req.expected_terms, root, req.now);
        break;
      case "order_response_json_historical":
        if (typeof req.order_response_json !== "string") throw new Error("missing order_response_json");
        verified = verifyOrderResponseJsonHistorical(req.order_response_json, root);
        break;
      case "order_response_json_for_deposit":
        if (typeof req.order_response_json !== "string" || !req.expected_terms || typeof req.now !== "string") {
          throw new Error("missing order_response_json, expected_terms, or now");
        }
        verified = verifyOrderResponseJsonForDeposit(req.order_response_json, req.expected_terms, root, req.now);
        break;
      default:
        throw new Error(`unknown mode ${req.mode}`);
    }
    return {
      valid: true,
      verified: {
        version: verified.payload.version,
        root_key_id: root.keyId,
        signer_key_id: verified.cert.signerKeyId,
        signer_public_key_sha256: verified.cert.signerPublicKeySha256,
        san_dns: verified.cert.sanDns,
        not_before: formatNanosAsRfc3339(verified.cert.notBeforeSec * 1_000_000_000n),
        not_after: formatNanosAsRfc3339(verified.cert.notAfterSec * 1_000_000_000n),
        order_id: verified.payload.order_id,
        quote_id: verified.payload.quote_id,
        format: verified.payload.format,
        deposit_address: verified.payload.deposit_address,
        from: verified.payload.from,
        to: verified.payload.to,
        amount_in: verified.payload.amount_in,
        to_address: verified.payload.to_address,
        refund_address: verified.payload.refund_address,
        integrator_fee_bps: verified.payload.integrator_fee_bps,
        integrator_fee_recipient: verified.payload.integrator_fee_recipient,
        deposit_deadline: verified.payload.deposit_deadline,
        deposit_deadline_ns: verified.payload.deposit_deadline_ns.toString(),
        signed_at: verified.payload.signed_at,
        signed_at_ns: verified.payload.signed_at_ns.toString(),
      },
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (line.trim().length === 0) return;
  let resp: unknown;
  try {
    const req = JSON.parse(line) as OracleRequest;
    resp = evalOne(req);
  } catch (err) {
    resp = { valid: false, error: `invalid oracle json: ${err instanceof Error ? err.message : String(err)}` };
  }
  process.stdout.write(`${JSON.stringify(resp)}\n`);
});
