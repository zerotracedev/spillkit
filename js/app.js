// Spillkit's page. KitPage owns one KitStore and draws it. The page's own buttons and
// the assistant's actions (site-actions.js) call the same KitPage methods.
import { KitStore, playbookFor, providerList } from "./kit.js";
import { redact, RULES } from "./detectors.js";
import { EXPOSURES, PLAYBOOKS } from "./playbooks.js";
import { purgeRecipe } from "./purge.js";

// Made-up values that match the real formats. None of them work anywhere. They are
// put together at run time so that secret scanners don't flag this file.
const FAKE = (...parts) => parts.join("");
const EXAMPLE = [
  "# deploy/.env.production  (committed by mistake in a3f9c21)",
  "NODE_ENV=production",
  `OPENAI_API_KEY=${FAKE("sk-", "proj-", "SPILLKITdemoONLYnotAREALkey", "0".repeat(22), "Q7xA")}`,
  `AWS_ACCESS_KEY_ID=${FAKE("AK", "IAZ", "SPILLKITDEMO0X1")}`,
  `aws_secret_access_key=${FAKE("SpiLLkitDemo", "ValueNotRealAtAll", "0".repeat(10), "Z")}`,
  "DATABASE_URL=postgres://shop_admin:Tr0ub4dor-demo@db.shop.internal:5432/orders",
  `STRIPE_PUBLISHABLE_KEY=${FAKE("pk_", "live_", "SPILLKITdemoPublishableKey00")}`,
  `SLACK_WEBHOOK=${FAKE("https://hooks.", "slack.com/services/", "T0SPILLKIT/B0DEMO0000/", "notARealWebhookPath000000")}`,
].join("\n");

const PHASE_LABELS = { stop: "Stop it", clean: "Clean up", check: "Check for misuse", replace: "Replace it" };

class KitPage {
  constructor(doc, storage) {
    this.doc = doc;
    this.store = new KitStore(storage);
    this.store.onChange(() => this.render());
  }

  // ---- operations shared by the page and the assistant -------------------------

  getState() {
    return this.store.getState();
  }

  /** Scan whatever is in the box now. */
  async scanBox() {
    const box = this.$("#leak-box");
    const result = await this.store.scan(box ? box.value : "");
    this.say("#scan-status", result.ok
      ? (result.found ? `Found ${result.found} ${result.found === 1 ? "credential" : "credentials"}.` : "No credentials found. If you know one is there, tell the assistant what kind it is.")
      : result.reason);
    return result.ok ? { ...result, state: this.getState() } : result;
  }

  setExposure(exposure, leakedAt) {
    return this.store.setExposure(exposure, leakedAt);
  }

  markStep(key, done) {
    return this.store.markStep(key, done);
  }

  clearKit() {
    const box = this.$("#leak-box");
    if (box) box.value = "";
    return this.store.clear();
  }

  /** What clearKit would wipe, for the confirmation dialog. */
  checkClear() {
    const state = this.getState();
    if (!state.findings.length && !state.boxHasText && !state.progress.done) {
      return { ok: false, reason: "There is nothing to clear: the kit is already empty." };
    }
    return { ok: true, findings: state.findings.length, done: state.progress.done, total: state.progress.total, boxHasText: state.boxHasText };
  }

  purgeRecipe(input) {
    const exposure = this.store.exposure;
    const recipe = purgeRecipe({ ...input, public: input.public ?? exposure === "public_repo" });
    if (recipe.ok) {
      this.showRecipe(recipe);
    }
    return recipe;
  }

  playbook(provider, exposure) {
    return playbookFor(provider, exposure);
  }

  providers() {
    return providerList();
  }

  /**
   * Mask any credential in a chat message before it is sent, and move the original
   * into the box, so it can be scanned without going to the model.
   *
   * :return: {text, replaced}
   */
  guardChat(text) {
    const result = redact(text);
    if (result.replaced) {
      const box = this.$("#leak-box");
      if (box) {
        box.value = box.value.trim() ? `${box.value}\n${text}` : text;
        this.scanBox();
      }
    }
    return result;
  }

  // ---- drawing -----------------------------------------------------------------

  $(selector) {
    return this.doc ? this.doc.querySelector(selector) : null;
  }

  say(selector, text) {
    const el = this.$(selector);
    if (el) el.textContent = text;
  }

  el(tag, props = {}, ...children) {
    const node = this.doc.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v);
    }
    for (const child of children) {
      if (child !== null && child !== undefined) node.append(child);
    }
    return node;
  }

  render() {
    if (!this.doc || !this.$("#findings-body")) return;
    const state = this.getState();
    // Findings
    const body = this.$("#findings-body");
    body.replaceChildren(...state.findings.map((f) => this.el("tr", { class: `sev-${f.severity}` },
      this.el("td", {}, this.el("span", { class: "sev", text: f.severity === "public" ? "public by design" : f.severity })),
      this.el("td", {}, this.el("strong", { text: f.label }), this.el("br"), this.el("span", { class: "muted", text: PLAYBOOKS[f.provider]?.name || "" }),
        f.token ? this.el("span", { class: "muted tokeninfo", text: ` · ${[f.token.issuer && `issuer ${f.token.issuer}`, f.token.role && `role ${f.token.role}`, f.token.expires && `${f.token.expired ? "expired" : "expires"} ${f.token.expires.slice(0, 10)}`].filter(Boolean).join(", ")}` }) : null),
      this.el("td", { text: `line ${f.line}` }),
      this.el("td", {}, this.el("code", { text: f.masked })),
      this.el("td", {}, this.el("code", { class: "muted", text: f.fingerprint || "" })),
    )));
    this.$("#findings").hidden = !state.findings.length;
    this.$("#notes").replaceChildren(...state.notes.map((n) => this.el("li", { text: n.note })));
    // Exposure
    for (const input of this.doc.querySelectorAll("#exposure-choices input")) {
      input.checked = state.exposure?.id === input.value;
    }
    this.say("#exposure-why", state.exposure ? state.exposure.why : "");
    const when = this.$("#leaked-at");
    if (when && state.leakedAt && when.value !== state.leakedAt) when.value = state.leakedAt.length === 10 ? `${state.leakedAt}T00:00` : state.leakedAt;
    // Checklist
    const list = this.$("#kit-list");
    const groups = [];
    for (const item of state.checklist) {
      let group = groups.find((g) => g.phase === item.phase);
      if (!group) {
        group = { phase: item.phase, items: [] };
        groups.push(group);
      }
      group.items.push(item);
    }
    list.replaceChildren(...groups.map((g) => this.el("li", { class: `phase phase-${g.phase}` },
      this.el("h3", { text: PHASE_LABELS[g.phase] }),
      this.el("ol", {}, ...g.items.map((item) => this.stepItem(item))))));
    this.$("#kit-empty").hidden = state.checklist.length > 0;
    const { done, total } = state.progress;
    this.say("#progress-text", total ? `${done} of ${total} done` : "Nothing to do yet");
    this.$("#progress-bar").style.width = total ? `${Math.round((done / total) * 100)}%` : "0";
  }

  stepItem(item) {
    const id = `step-${item.key.replace(/[^a-z0-9]/gi, "-")}`;
    const box = this.el("input", { type: "checkbox", id });
    box.checked = item.done;
    box.addEventListener("change", () => this.markStep(item.key, box.checked));
    const label = this.el("label", { for: id }, this.el("span", { class: "owner", text: item.ownerName }), this.el("span", { class: "title", text: item.title }));
    const parts = [box, label, this.el("p", { class: "detail", text: item.detail })];
    if (item.link) {
      parts.push(this.el("a", { href: item.link, target: "_blank", rel: "noopener noreferrer", class: "go", text: `${new URL(item.link).host} ↗` }));
    }
    return this.el("li", { class: item.done ? "step done" : "step" }, ...parts);
  }

  showRecipe(recipe) {
    if (!this.doc || !this.$("#purge-steps")) return;
    this.$("#purge-steps").replaceChildren(...recipe.steps.map((s) => this.el("li", {},
      this.el("strong", { text: s.title }),
      this.el("p", { text: s.why }),
      s.commands.length ? this.el("pre", {}, this.el("code", { text: s.commands.join("\n") })) : null,
      s.link ? this.el("a", { href: s.link, target: "_blank", rel: "noopener noreferrer", text: `${new URL(s.link).host} ↗` }) : null)));
    this.say("#purge-status", "");
  }

  mount() {
    const doc = this.doc;
    this.$("#exposure-choices").replaceChildren(...Object.entries(EXPOSURES).map(([id, e]) => {
      const input = this.el("input", { type: "radio", name: "exposure", value: id, id: `exp-${id}` });
      input.addEventListener("change", () => {
        const result = this.setExposure(id, this.$("#leaked-at").value || undefined);
        if (!result.ok) this.say("#exposure-why", result.reason);
      });
      return this.el("label", { class: "chip", for: `exp-${id}` }, input, this.el("span", { text: e.label }));
    }));
    this.$("#leaked-at").addEventListener("change", (event) => {
      if (this.store.exposure) {
        const result = this.setExposure(this.store.exposure, event.target.value || undefined);
        if (!result.ok) this.say("#exposure-why", result.reason);
      }
    });
    this.$("#scan-button").addEventListener("click", () => this.scanBox());
    this.$("#example-button").addEventListener("click", () => {
      this.$("#leak-box").value = EXAMPLE;
      this.scanBox();
    });
    this.$("#clear-button").addEventListener("click", () => {
      if (doc.defaultView.confirm("Clear the box, the findings and your ticked steps?")) this.clearKit();
    });
    this.$("#purge-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const recipe = this.purgeRecipe({
        mode: this.$("#purge-mode").value,
        paths: this.$("#purge-paths").value.split("\n"),
        branch: this.$("#purge-branch").value,
        tool: this.$("#purge-tool").value,
      });
      if (!recipe.ok) this.say("#purge-status", recipe.reason);
    });
    this.$("#replacements-button").addEventListener("click", () => {
      if (!this.store.rawValues.size) {
        this.say("#purge-status", "Scan the leaked text first: replacements.txt is made from it, in this tab.");
        return;
      }
      const blob = new Blob([this.store.replacementsFile()], { type: "text/plain" });
      const a = this.el("a", { href: URL.createObjectURL(blob), download: "replacements.txt" });
      a.click();
      URL.revokeObjectURL(a.href);
      this.say("#purge-status", "Saved replacements.txt. It holds the real values: delete it when you're done.");
    });
    const kinds = this.$("#rule-count");
    if (kinds) kinds.textContent = `${RULES.length} kinds of credentials, ${Object.keys(PLAYBOOKS).length} playbooks`;
    this.render();
  }
}

export class App {
  static page = new KitPage(
    typeof document !== "undefined" ? document : null,
    typeof localStorage !== "undefined" ? localStorage : null,
  );
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  App.page.mount();
}
