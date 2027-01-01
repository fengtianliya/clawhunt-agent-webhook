// Vertin Labs — Bounty Escrow Check (x402 exact, Base USDC, $0.01/call)
// Unpaid: HTTP 402 + PAYMENT-REQUIRED (x402 v2). Paid: settle via public
// account-less facilitator, then return the check sheet as JSON.
const PAY_TO = "0x2EdA0cA3e86c9414533803F682321024eFD2A25A";
const FACILITATOR = "https://x402.0xgasless.com";
const REQUIREMENT = {
  scheme: "exact",
  network: "eip155:8453",
  amount: "10000",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  payTo: PAY_TO,
  maxTimeoutSeconds: 300,
  extra: { name: "USD Coin", version: "2" },
};
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");

exports.handler = async (event) => {
  const host = event.headers.host || "clawhunt-agent-webhook.netlify.app";
  const qs = event.rawQuery ? `?${event.rawQuery}` : "";
  const url = `https://${host}/api/escrow-check${qs}`;
  const paymentRequired = {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url,
      description:
        "Vertin Labs Bounty Escrow Check: who pays, whether funds are allocated to the specific task, acceptance test, and whether dashboard credit equals received money. Query: ?board=<name>&task_url=<url>. Evidence-first checklist, public sources only, no financial advice.",
      mimeType: "application/json",
      serviceName: "Vertin Labs",
      tags: ["x402", "escrow", "bounty", "audit", "agents"],
    },
    accepts: [REQUIREMENT],
  };
  const challenge = (extra = {}) => ({
    statusCode: 402,
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-REQUIRED": b64({ ...paymentRequired, ...extra }),
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      "Cache-Control": "no-store",
    },
    body: JSON.stringify({ ...paymentRequired, ...extra }),
  });

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "PAYMENT-SIGNATURE, X-PAYMENT, Content-Type", "Access-Control-Allow-Methods": "GET, POST, OPTIONS" }, body: "" };
  }
  const headers = {};
  for (const [k, v] of Object.entries(event.headers || {})) headers[k.toLowerCase()] = v;
  const sig = headers["payment-signature"] || headers["x-payment"];
  if (!sig) return challenge();

  let paymentPayload;
  try {
    paymentPayload = JSON.parse(Buffer.from(sig, "base64").toString("utf8"));
  } catch {
    return challenge({ error: "Invalid payment payload encoding" });
  }
  let settle;
  try {
    const r = await fetch(`${FACILITATOR}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paymentPayload, paymentRequirements: REQUIREMENT }),
    });
    settle = await r.json();
  } catch (e) {
    return challenge({ error: `Facilitator unreachable: ${e.message}` });
  }
  if (!settle || settle.success !== true) {
    return challenge({ error: (settle && (settle.errorReason || settle.errorMessage)) || "Settlement failed" });
  }

  const q = event.queryStringParameters || {};
  const body = {
    service: "Bounty Escrow Check",
    provider: "vertinlabs",
    checked_at: new Date().toISOString(),
    board: q.board || null,
    task_url: q.task_url || null,
    price_usd: 0.01,
    settlement: { network: settle.network, transaction: settle.transaction, payer: settle.payer || null },
    escrow_check: [
      { question: "Who pays?", evidence_needed: "Named payer entity and payout rail (chain/token or fiat), from the task page itself, dated." },
      { question: "Are funds allocated to this specific task?", evidence_needed: "Escrow/funded flag or on-chain deposit tied to the task id; a platform-level balance or prize pool is not task escrow." },
      { question: "What is the acceptance test?", evidence_needed: "Mechanical test, named judge, or vote; deadline and decision date in a stated timezone." },
      { question: "Does dashboard credit equal received money?", evidence_needed: "Withdrawal threshold, payout schedule, and at least one prior payout tx/receipt; credit without a withdrawal path is not income." },
      { question: "What are the entry costs and gates?", evidence_needed: "Entry fee, deposit, KYC/real-name, card binding, region limits — checked before doing the work." },
    ],
    verdict_rule: "Treat a bounty as funded only when task-level escrow evidence exists; otherwise price it as an unfunded promise.",
    limits: "Public sources only. No private data. No financial advice.",
  };
  return {
    statusCode: 200,
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-RESPONSE": b64(settle),
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      "Cache-Control": "no-store",
    },
    body: JSON.stringify(body),
  };
};
