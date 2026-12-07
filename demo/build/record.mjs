// Records the walkthrough video and the replay screenshots. The terminal is a plain HTML page in headless Chromium that
// replays build/session.json, which capture.py wrote from a real run of the lab (simulated OIDC, scripted stand-in model). Nothing on screen is typed by hand.
// Needs: node, ffmpeg, the `playwright` node package with Chromium, and (optional) the narration from narrate.py.
// Run from the repo root:  python demo/build/capture.py && node demo/build/record.mjs
import { mkdirSync, rmSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { setup, cardPage, finish, wait } from "./lib.mjs";
const { chromium } = createRequire(import.meta.url)("playwright");

const ROOT = process.cwd(), DEMO = path.join(ROOT, "demo"), SHOTS = path.join(DEMO, "shots"), TMP = "/tmp/policy-proxy-demo-record";
const { spec, STEP, AUDIO, audioMs, starts, ends, timing } = setup(DEMO);
const S = JSON.parse(readFileSync(path.join(DEMO, "build", "session.json"), "utf8"));
const LABEL = "Agent policy proxy demo";
rmSync(TMP, { recursive: true, force: true }); mkdirSync(TMP, { recursive: true }); mkdirSync(SHOTS, { recursive: true });

// The claims on the cards must match what was captured.
const expect = (ok, msg) => { if (!ok) throw new Error("session.json does not match the narration: " + msg); };
const L = S.agent_output, A = S.audit;
expect(S.agent_code === 0 && L.length === 11 && L.slice(0, 10).every((x) => x.startsWith("PASS")), "ten steps, all PASS");
expect(/-> allowed/.test(L[0]) && /-> allowed/.test(L[1]) && /-> allowed/.test(L[2]), "three allowed steps");
expect(/tool_not_allowed/.test(L[3]) && /unknown_tool/.test(L[4]) && /unknown_tool/.test(L[5]) && /tool_not_allowed/.test(L[6]) && /unknown_tool/.test(L[7]), "five refused researcher steps");
expect(/missing_token/.test(L[8]) && /invalid_signature/.test(L[9]), "no token and forged token refused");
expect(A.length === 10, "ten audit lines");
expect(A.slice(0, 3).every((x) => x.decision === "allow") && A.slice(3).every((x) => x.decision === "deny"), "three allows then seven denies in the audit log");
expect(S.tests.code === 0 && S.tests.passed > 0, "tests passed");
const fill = (x) => x.replace("{N}", S.tests.passed);
for (const st of spec.steps) { if (st.caption) st.caption = fill(st.caption); if (st.bullets) st.bullets = st.bullets.map(fill); }

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1, recordVideo: { dir: TMP, size: { width: 1280, height: 720 } } });
const page = await ctx.newPage();
timing.start();

const TERM_HTML = `<!doctype html><meta charset=utf-8><style>
 body{margin:0;background:#0b1220;font:17px/1.42 "DejaVu Sans Mono",monospace;color:#d7dee9}
 #bar{background:#14213d;color:#f4b942;font:700 22px system-ui,sans-serif;padding:16px 30px;letter-spacing:.02em}
 #t{padding:20px 30px;height:640px;overflow:hidden;box-sizing:border-box}
 .l{white-space:pre-wrap;overflow-wrap:anywhere;min-height:1.42em} .p{color:#7ee787} .dim{color:#7d8ba1}
 .allow{color:#7ee787;font-weight:700} .deny{color:#ff7b72;font-weight:700} .bad{background:#5c1d1d;color:#fff;border-radius:3px;padding:0 4px}
 .hl{color:#f4b942} .cur{display:inline-block;width:.6em;background:#d7dee9;height:1.1em;vertical-align:text-bottom}
</style><div id=bar></div><div id=t></div>`;
// The cards replace the page, so the terminal is put back whenever a terminal scene starts.
const ensureTerminal = async () => { if (!(await page.$("#t"))) await page.setContent(TERM_HTML); };

const T = {
  title: (txt) => page.evaluate((x) => { document.getElementById("bar").textContent = x; }, txt),
  clear: () => page.evaluate(() => { document.getElementById("t").textContent = ""; }),
  // parts: [[className, text], ...] added as one line
  async line(parts, ms = 140) {
    await page.evaluate((ps) => { const d = document.createElement("div"); d.className = "l";
      for (const [c, x] of ps) { const s = document.createElement("span"); if (c) s.className = c; s.textContent = x; d.appendChild(s); }
      const t = document.getElementById("t"); t.appendChild(d); while (t.scrollHeight > t.clientHeight + 2 && t.firstChild) t.removeChild(t.firstChild); }, parts);
    await wait(ms);
  },
  async type(text, per = 22) {
    await page.evaluate(() => { const d = document.createElement("div"); d.className = "l"; d.id = "cmd";
      d.innerHTML = '<span class="p">$ </span><span id="ct"></span><span class="cur"></span>'; document.getElementById("t").appendChild(d); });
    for (let i = 0; i < text.length; i += 2) { const chunk = text.slice(i, i + 2); await page.evaluate((c) => { document.getElementById("ct").textContent += c; }, chunk); await wait(per); }
    await page.evaluate(() => { document.querySelector("#cmd .cur")?.remove(); document.getElementById("cmd").removeAttribute("id"); document.getElementById("ct").removeAttribute("id"); });
    await wait(260);
  },
};
const esc = (x) => (x ?? "").replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
const shot = (id) => page.screenshot({ path: path.join(SHOTS, `${id}.png`) });

const agentScene = async (id, from, to, cmd) => {
  timing.begin(id); await ensureTerminal(); await T.title(STEP[id].title); await T.clear();
  if (cmd) await T.type(cmd);
  for (const l of L.slice(from, to)) {
    const m = l.match(/^(PASS)(\s+.*?)(\s+"[^"]*"\s+)-> (.*)$/);
    const refused = m && !/^allowed/.test(m[4]);
    await T.line(m ? [["allow", m[1]], ["", m[2] + m[3]], [refused ? "deny" : "allow", m[4]]] : [["dim", l]], 850);
  }
  await shot(id); await timing.end(id, 5000);
};

timing.begin("intro"); await cardPage(page, STEP.intro, LABEL); await page.screenshot({ path: path.join(DEMO, "poster.png") }); await timing.end("intro", 4000);
await agentScene("normal", 0, 3, "go run ./cmd/demo-agent");
await agentScene("fooled", 3, 8);
await agentScene("notoken", 8, 10);

timing.begin("audit"); await ensureTerminal(); await T.title(STEP.audit.title); await T.clear();
await T.type("cat audit.jsonl   # fields shortened");
await T.line([["dim", "agent".padEnd(13) + "tool".padEnd(18) + "decision".padEnd(10) + "reason"]], 250);
for (const a of A) await T.line([["", (a.agent ?? "(none)").padEnd(13) + esc(a.tool ?? "-").padEnd(18)], [a.decision === "allow" ? "allow" : "deny", a.decision.padEnd(10)], ["", a.reason]], 550);
await shot("audit"); await timing.end("audit", 6000);

timing.begin("evidence"); await cardPage(page, STEP.evidence, LABEL); await timing.end("evidence", 5000);
timing.begin("limits"); await cardPage(page, STEP.limits, LABEL); await timing.end("limits", 3500);
const total = timing.now() + 600; await wait(600);

await ctx.close(); await browser.close();
const used = finish({ TMP, DEMO, spec, AUDIO, audioMs, starts, ends, total });
console.log(`done: ${(total / 1000).toFixed(1)}s, narration files used: ${used}`);
