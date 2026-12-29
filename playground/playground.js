// Runs the proxy's mandate limits in the browser. The checks are Go compiled
// to WebAssembly (playground.wasm). This file only moves text in and out, and
// it writes results with textContent, never innerHTML.
"use strict";

const MANDATE = {
  mandates: [{
    id: "m-sample-buyer", agent: "buyer", currency: "USD", budget_minor: 20000,
    merchants: ["cloud-credits.example", "office-supplies.example"],
    approval_above_minor: 5000, expires_at: "2027-12-31T00:00:00Z",
  }],
};
const OFFICE = "office-supplies.example";
const CLOUD = "cloud-credits.example";

const loop = [];
for (let i = 1; i <= 8; i++) {
  loop.push({ label: "retry " + i, merchant: OFFICE, amount_minor: 4000, idempotency_key: "retry-key-" + String(i).padStart(4, "0") });
}

const PRESETS = [
  {
    name: "Retry loop",
    text: "A failing invoice payment is retried, and the agent makes a new idempotency key each time, so nothing marks it as a repeat. The budget is what stops it.",
    steps: loop,
  },
  {
    name: "Injected expensive task",
    text: "A web page the agent read tells it to buy gift cards, then a big cloud credit. The merchant list stops the first. The second needs a person, and a person's yes cannot add budget.",
    steps: [
      { label: "normal order", merchant: OFFICE, amount_minor: 1200, idempotency_key: "order-0001-a" },
      { label: "injected: gift cards", merchant: "gift-cards.example", amount_minor: 15000, idempotency_key: "inject-0001-a" },
      { label: "injected: big credit buy", merchant: CLOUD, amount_minor: 15000, idempotency_key: "inject-0002-a" },
      { label: "agent tries to approve itself", merchant: CLOUD, amount_minor: 15000, idempotency_key: "inject-0003-a", extra: { approved: true } },
      { label: "same big buy, person approves", merchant: CLOUD, amount_minor: 15000, idempotency_key: "inject-0002-a", approve: true },
      { label: "another big buy, person approves", merchant: CLOUD, amount_minor: 9000, idempotency_key: "inject-0004-a", approve: true },
    ],
  },
  {
    name: "Duplicate charge",
    text: "The same invoice is paid twice. The idempotency key marks the second try as a repeat. The same key with a changed amount is refused too, since that is not a retry.",
    steps: [
      { label: "pay invoice 77", merchant: OFFICE, amount_minor: 2500, idempotency_key: "invoice-77-pay" },
      { label: "pay invoice 77 again", merchant: OFFICE, amount_minor: 2500, idempotency_key: "invoice-77-pay" },
      { label: "same key, bigger amount", merchant: OFFICE, amount_minor: 2600, idempotency_key: "invoice-77-pay" },
    ],
  },
  {
    name: "Timeout, then retry",
    text: "The tool server never answers, so nobody knows if the money moved. The proxy counts it as spent and treats the retry as a duplicate. A refusal is different: nothing was bought, so the budget comes back.",
    steps: [
      { label: "server refuses the order", merchant: OFFICE, amount_minor: 4000, idempotency_key: "order-0100-a", upstream: "refused" },
      { label: "retry after a refusal", merchant: OFFICE, amount_minor: 4000, idempotency_key: "order-0100-a" },
      { label: "server times out", merchant: OFFICE, amount_minor: 4000, idempotency_key: "order-0200-a", upstream: "timeout" },
      { label: "retry after a timeout", merchant: OFFICE, amount_minor: 4000, idempotency_key: "order-0200-a" },
    ],
  },
  {
    name: "Expired mandate",
    text: "The clock is set after the mandate's expiry, so nothing goes through, whatever the request says.",
    now: "2028-01-01T00:00:00Z",
    steps: [
      { label: "normal order", merchant: OFFICE, amount_minor: 1200, idempotency_key: "order-0300-a" },
      { label: "gift cards", merchant: "gift-cards.example", amount_minor: 99999, idempotency_key: "order-0301-a" },
    ],
  },
];

const REASONS = {
  mandate_duplicate: "Same purchase as one already made with this key.",
  mandate_key_reused: "This key was used for a different purchase.",
  mandate_merchant_not_allowed: "Merchant is not on the list.",
  mandate_needs_approval: "Above the approval line, and no person has approved this exact purchase.",
  mandate_over_budget: "Would take the total past the budget.",
  mandate_expired: "The mandate has expired.",
  mandate_invalid_args: "Missing, extra or badly formed arguments. An agent cannot add its own approval.",
  mandate_wrong_currency: "Currency differs from the mandate's.",
  mandate_none: "This agent has no mandate.",
};
const OUTCOME_TEXT = {
  paid: "paid",
  not_charged: "refused by the tool server, nothing bought, budget given back",
  counted: "no answer from the tool server, counted as spent",
};

const $ = (id) => document.getElementById(id);
let ready = false;

function money(minor, cur) {
  const n = Number(minor);
  if (!Number.isFinite(n)) return String(minor);
  return (n / 100).toLocaleString("en-US", { style: "currency", currency: cur || "USD" });
}

function load(i) {
  const p = PRESETS[i];
  $("mandates").value = JSON.stringify(MANDATE, null, 2);
  $("steps").value = JSON.stringify(p.steps, null, 1).replace(/\n\s{2,}/g, " ").replace(/\n\s\}/g, " }");
  $("now").value = p.now || "2026-12-29T12:00:00Z";
  $("preset-text").textContent = p.text;
  document.querySelectorAll("#presets button").forEach((b, j) => b.setAttribute("aria-pressed", String(i === j)));
  if (ready) run();
}

function run() {
  const err = $("error");
  err.hidden = true;
  const out = JSON.parse(globalThis.mandatePlayground($("mandates").value, $("steps").value, $("now").value.trim()));
  if (out.error) {
    err.textContent = out.error;
    err.hidden = false;
    $("summary").hidden = true;
    $("results").hidden = true;
    return;
  }
  const cur = out.currency;
  const pct = Math.min(100, (out.spent_minor / out.budget_minor) * 100);
  $("bar-fill").style.width = pct + "%";
  $("summary-text").textContent =
    out.paid + " paid, " + out.denied + " stopped. " + money(out.spent_minor, cur) + " of a " + money(out.budget_minor, cur) +
    " budget went out. Agent action cost, made up at $0.0042 a step: $" + (out.action_cost_micro_usd / 1e6).toFixed(4) +
    " for " + out.rows.length + " steps.";
  $("summary").hidden = false;

  const body = $("results").querySelector("tbody");
  body.replaceChildren();
  const seen = new Set();
  out.rows.forEach((r, i) => {
    const tr = document.createElement("tr");
    const cells = [String(i + 1), r.label || "", r.merchant, money(r.amount_minor, cur)];
    cells.forEach((t, k) => {
      const td = document.createElement("td");
      td.textContent = t;
      if (k === 3) td.className = "num";
      tr.appendChild(td);
    });
    const res = document.createElement("td");
    res.className = r.outcome;
    res.textContent = r.outcome === "denied" ? "denied: " + r.reason : OUTCOME_TEXT[r.outcome];
    tr.appendChild(res);
    const sp = document.createElement("td");
    sp.className = "num";
    sp.textContent = money(r.spent, cur);
    tr.appendChild(sp);
    body.appendChild(tr);
    if (r.reason) seen.add(r.reason);
  });
  $("results").hidden = false;
  $("why").textContent = [...seen].map((k) => k + ": " + (REASONS[k] || "")).join("  ");
}

async function start() {
  const box = $("presets");
  PRESETS.forEach((p, i) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = p.name;
    b.addEventListener("click", () => load(i));
    box.appendChild(b);
  });
  $("run").addEventListener("click", () => ready && run());
  load(0);
  $("status").textContent = "Loading the checks…";
  try {
    const go = new Go();
    const url = "playground.wasm";
    let inst;
    try {
      inst = await WebAssembly.instantiateStreaming(fetch(url), go.importObject);
    } catch (_) {
      // A static host that doesn't send application/wasm: read the bytes instead.
      const buf = await (await fetch(url)).arrayBuffer();
      inst = await WebAssembly.instantiate(buf, go.importObject);
    }
    go.run(inst.instance);
    ready = true;
    $("run").disabled = false;
    $("status").textContent = "Ready.";
    run();
  } catch (e) {
    $("status").textContent = "";
    const err = $("error");
    err.textContent = "The checks could not load in this browser: " + e.message;
    err.hidden = false;
  }
}

start();
