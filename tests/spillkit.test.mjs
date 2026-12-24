// Spillkit's tests: the detector, the kit, the Git recipes, and the published network
// running on the real runtime with a scripted model. No LLM provider is called.
// Run from the site folder: node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ActionRegistry } from "../runtime/actions.js";
import { AgentNetwork, validateNetwork } from "../runtime/kernel.js";
import { runAgent } from "../runtime/runner.js";
import { TraceBus } from "../runtime/trace.js";
import { ScriptedModel } from "./scripted_model.mjs";
import { detect, redact } from "../js/detectors.js";
import { KitStore } from "../js/kit.js";
import { purgeRecipe } from "../js/purge.js";
import { PLAYBOOKS } from "../js/playbooks.js";
import { RULES } from "../js/detectors.js";
import { registerActions } from "../site-actions.js";
import { registerActions as registerBridge } from "../bridge/bridge-actions.js";
import { App } from "../js/app.js";

const BASE = "http://127.0.0.1:8090";
// Fake values in real formats, put together here so scanners don't flag this file.
const j = (...p) => p.join("");
const OPENAI = j("sk-", "proj-", "TESTtestTESTtestTESTtestTESTtest", "0".repeat(12), "Q7xA");
const AWS_ID = j("AK", "IA", "ZTESTTESTTEST0X1");
const GH = j("gh", "p_", "a".repeat(32), "Zz99");
const LEAK = [
  `OPENAI_API_KEY=${OPENAI}`,
  `AWS_ACCESS_KEY_ID=${AWS_ID}`,
  "DATABASE_URL=postgres://admin:Sup3rSecretPw@db.example.internal:5432/app",
  `const pk = "${j("pk_", "live_", "PublishableTest0000000000")}";`,
  'password = "changeme"',
].join("\n");

class MemoryStorage {
  constructor() { this.map = new Map(); }
  getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
  setItem(k, v) { this.map.set(k, String(v)); }
  removeItem(k) { this.map.delete(k); }
}

test("finds each credential once, by provider, without returning raw values", () => {
  const { findings } = detect(LEAK);
  const ids = findings.map((f) => f.id);
  assert.deepEqual(ids, ["openai-key", "aws-access-key", "database-url", "stripe-publishable"]);
  const json = JSON.stringify(findings);
  for (const secret of [OPENAI, AWS_ID, "Sup3rSecretPw"]) {
    assert.ok(!json.includes(secret), "a raw value leaked into the findings");
  }
  assert.equal(findings[0].masked, "sk-proj-…Q7xA");
  assert.equal(findings[3].severity, "public");
});

test("every rule points at a playbook", () => {
  for (const rule of RULES) {
    assert.ok(PLAYBOOKS[rule.provider], `${rule.id} has no playbook`);
  }
});

test("redact masks secrets and leaves public keys and placeholders", () => {
  const { text, replaced } = redact(LEAK);
  assert.equal(replaced, 3);
  assert.ok(!text.includes(OPENAI) && !text.includes("Sup3rSecretPw"));
  assert.ok(text.includes("pk_live_"));
  assert.ok(text.includes('"changeme"'));
});

test("a Supabase service_role JWT is critical and an expired token is low", () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const service = `eyJhbGciOiJIUzI1NiJ9.${b64({ role: "service_role", iss: "https://x.supabase.co/auth/v1", exp: 4102444800 })}.abcdefghijklmn`;
  const old = `eyJhbGciOiJIUzI1NiJ9.${b64({ sub: "1", exp: 1000000000 })}.abcdefghijklmn`;
  const [a] = detect(service).findings;
  const [b] = detect(old).findings;
  assert.equal(a.severity, "critical");
  assert.equal(a.token.issuer, "x.supabase.co");
  assert.equal(b.severity, "low");
});

test("the checklist puts every stop step first and never saves the pasted text", async () => {
  const storage = new MemoryStorage();
  const kit = new KitStore(storage, () => Date.parse("2026-12-24T12:00:00Z"));
  await kit.scan(LEAK);
  assert.equal(kit.setExposure("public_repo", "2026-12-24T10:00").ok, true);
  const phases = kit.checklist().map((i) => i.phase);
  assert.equal(phases.lastIndexOf("stop") < phases.indexOf("check"), true);
  assert.ok(phases.includes("clean"));
  assert.equal(kit.setExposure("public_repo", "2027-01-05").ok, false);
  const saved = storage.getItem("spillkit.v1");
  assert.ok(!saved.includes(OPENAI) && !saved.includes("Sup3rSecretPw"));
  assert.ok(kit.replacementsFile().includes(OPENAI));
  const restored = new KitStore(storage);
  assert.equal(restored.findings.length, 4);
  assert.equal(restored.raw, "");
});

test("Git recipes refuse unsafe input and keep revoke first", () => {
  assert.equal(purgeRecipe({ mode: "remove_files", paths: ["a; rm -rf /"] }).ok, false);
  assert.equal(purgeRecipe({ mode: "remove_files", paths: [] }).ok, false);
  const r = purgeRecipe({ mode: "remove_files", paths: [".env"], public: true });
  assert.equal(r.steps[0].title, "Revoke the key first");
  assert.ok(r.steps.some((s) => s.commands.includes("git filter-repo --invert-paths --path '.env'")));
  const bfg = purgeRecipe({ mode: "replace_text", tool: "bfg" });
  assert.ok(bfg.steps.some((s) => s.commands.includes("bfg --replace-text ../replacements.txt")));
});

async function load() {
  const config = JSON.parse(await readFile(new URL("../spillkit.network.json", import.meta.url), "utf8"));
  const manifest = JSON.parse(await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8"));
  return { config, manifest, network: new AgentNetwork(config, "spillkit") };
}

async function registry(register = registerActions) {
  const reg = new ActionRegistry();
  await register({ register: reg.register.bind(reg, { base: BASE, network: "spillkit" }) });
  return reg;
}

function context(loaded, reg, model, confirm) {
  return {
    network: loaded.network, manifest: loaded.manifest, actions: reg, baseOrigin: BASE,
    displayOrigin: new URL(BASE).host, trace: new TraceBus(), isTop: true,
    frontMan: loaded.network.findFrontMan(), history: [], llm: model, confirmWebsiteActions: confirm,
  };
}

test("the published network is valid and names every action the manifest lists", async () => {
  const loaded = await load();
  assert.deepEqual(validateNetwork(loaded.network).errors, []);
  assert.equal(loaded.network.findFrontMan(), "spillkit_desk");
  const names = [];
  await registerActions({ register: (d) => names.push(d.name) });
  assert.deepEqual(names.sort(), [...loaded.manifest.actions.agentTools].sort());
});

test("the front agent reads masked state, ticks a step, and the wipe needs confirmation", async () => {
  App.page.store.clear();
  await App.page.store.scan(LEAK);
  const loaded = await load();
  const reg = await registry();
  const model = new ScriptedModel([
    { tool: "website_get_kit_state", arguments: {} },
    { tool: "website_mark_step", arguments: { key: "aws/deactivate", done: true } },
    { tool: "website_clear_kit", arguments: {} },
    { text: "Done." },
  ]);
  let asked = 0;
  const ctx = context(loaded, reg, model, async () => { asked += 1; return false; });
  await runAgent(ctx, ctx.frontMan, "I deactivated the AWS key, then wipe everything", null, []);
  const state = model.toolResults(1)[0];
  assert.equal(state.status, "succeeded");
  const text = JSON.stringify(model.calls.map((c) => c.messages));
  assert.ok(!text.includes(OPENAI) && !text.includes(AWS_ID), "a raw key reached the model");
  assert.equal(App.page.store.done.has("aws/deactivate"), true);
  assert.equal(asked, 1, "the irreversible wipe was not confirmed");
  assert.equal(App.page.store.findings.length, 4, "a declined wipe changed the kit");
});

test("the bridge shares only the three page-free reads, with every site", async () => {
  const defs = [];
  await registerBridge({ register: (d) => defs.push(d) });
  assert.deepEqual(defs.map((d) => d.name).sort(), ["check_text_for_secrets", "get_playbook", "get_purge_recipe"]);
  for (const d of defs) {
    assert.equal(d.effect, "read");
    assert.equal(d.availability, "bridge");
    assert.deepEqual(d.callerOrigins, ["*"]);
  }
  const loaded = await load();
  for (const d of defs) {
    assert.ok(loaded.manifest.actions.agentTools.includes(d.name));
  }
  const check = defs.find((d) => d.name === "check_text_for_secrets");
  const result = await check.execute({ text: `push with ${GH} now` });
  assert.equal(result.safeToForward, false);
  assert.equal(result.findings[0].provider, "github");
  assert.equal(JSON.stringify(result).includes(GH), false);
});
