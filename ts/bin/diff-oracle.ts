import { createInterface } from "node:readline";
import { type ExpectedOrderTerms, type OrderCommitment, RootCert, verify } from "../dist/index.js";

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

interface Req {
  mode: string;
  root_cert_pem: string;
  commitment?: OrderCommitment;
  expected_terms?: ExpectedOrderTerms;
  now?: string;
}

function evalOne(req: Req): unknown {
  try {
    const root = RootCert.fromPem(req.root_cert_pem);
    if (req.mode === "root_cert") return { valid: true };
    if (req.mode !== "verify") throw new Error("unknown mode");
    const p = verify(req.commitment!, req.expected_terms!, { root, now: req.now! });
    return {
      valid: true,
      verified: {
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
    };
  } catch (e) {
    return { valid: false, error: e instanceof Error ? e.message : String(e) };
  }
}

createInterface({ input: process.stdin, crlfDelay: Infinity }).on("line", (line) => {
  if (!line.trim()) return;
  try {
    process.stdout.write(`${JSON.stringify(evalOne(JSON.parse(line) as Req))}\n`);
  } catch (e) {
    process.stdout.write(`${JSON.stringify({ valid: false, error: String(e) })}\n`);
  }
});
