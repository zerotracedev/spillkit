// The state of one clean-up, with no DOM: what was found, where it leaked, and which
// steps are done. The page renders it; the agents read and change it through
// site-actions.js. Both go through these methods, so they follow the same rules.
//
// The raw text the visitor pasted stays in this object's memory only. It is never
// saved, never returned by getState(), and never sent anywhere.
import { detect, fingerprint, SEVERITY_ORDER } from "./detectors.js";
import { PLAYBOOKS, EXPOSURES, PHASES } from "./playbooks.js";

export const STORAGE_KEY = "spillkit.v1";
export const MAX_TEXT = 200000;

export class KitStore {
  /**
   * :param storage: An object with getItem/setItem/removeItem (localStorage), or null.
   * :param clock: A function that returns the current time in ms, for tests.
   */
  constructor(storage = null, clock = () => Date.now()) {
    this.storage = storage;
    this.clock = clock;
    this.raw = "";
    this.rawValues = new Map();
    this.findings = [];
    this.exposure = null;
    this.leakedAt = null;
    this.done = new Set();
    this.startedAt = null;
    this.version = 0;
    this.listeners = new Set();
    this.load();
  }

  onChange(listener) {
    this.listeners.add(listener);
  }

  changed() {
    this.version += 1;
    this.save();
    for (const listener of this.listeners) {
      listener(this);
    }
  }

  /**
   * Scan text for credentials and make it the current clean-up.
   *
   * :param text: The pasted text.
   * :return: A promise of {ok, found, providers, worst} or {ok: false, reason}.
   */
  async scan(text) {
    if (typeof text !== "string" || !text.trim()) {
      return { ok: false, reason: "The box is empty. Paste the file, log or message that leaked into it first." };
    }
    if (text.length > MAX_TEXT) {
      return { ok: false, reason: `That is ${text.length} characters; Spillkit reads up to ${MAX_TEXT}. Paste the part around the key.` };
    }
    const { findings } = detect(text, { now: this.clock() });
    const lines = text.split(/\r?\n/);
    this.rawValues = new Map();
    for (const f of findings) {
      const value = lines[f.line - 1].slice(f.column - 1, f.column - 1 + f.length);
      f.fingerprint = await fingerprint(value);
      this.rawValues.set(f.fingerprint, value);
    }
    // The same key pasted twice is one finding.
    const seen = new Set();
    this.findings = findings.filter((f) => !seen.has(f.fingerprint) && seen.add(f.fingerprint));
    this.raw = text;
    this.startedAt = this.startedAt || new Date(this.clock()).toISOString();
    // Steps of providers that are no longer in the list are dropped.
    const keys = new Set(this.checklist().map((item) => item.key));
    this.done = new Set([...this.done].filter((k) => keys.has(k)));
    this.changed();
    return { ok: true, ...this.summary() };
  }

  summary() {
    const providers = {};
    for (const f of this.findings) {
      providers[f.provider] = (providers[f.provider] || 0) + 1;
    }
    const worst = this.findings.length
      ? SEVERITY_ORDER.find((s) => this.findings.some((f) => f.severity === s))
      : null;
    return { found: this.findings.length, providers, worst };
  }

  /**
   * Say where the values leaked, and optionally when.
   *
   * :param exposure: An id from EXPOSURES.
   * :param leakedAt: Optional date or date and time, such as 2026-12-20 or 2026-12-20T14:00.
   */
  setExposure(exposure, leakedAt) {
    if (!Object.hasOwn(EXPOSURES, exposure)) {
      return { ok: false, reason: `Unknown place. Use one of: ${Object.keys(EXPOSURES).join(", ")}.` };
    }
    let when = null;
    if (leakedAt !== undefined && leakedAt !== null && leakedAt !== "") {
      const parsed = Date.parse(leakedAt);
      if (Number.isNaN(parsed) || !/^\d{4}-\d{2}-\d{2}/.test(String(leakedAt))) {
        return { ok: false, reason: "Give the time it leaked as a date, such as 2026-12-20, or a date and time, such as 2026-12-20T14:00." };
      }
      if (parsed > this.clock() + 60000) {
        return { ok: false, reason: "That time is in the future." };
      }
      when = String(leakedAt).slice(0, 16);
    }
    this.exposure = exposure;
    this.leakedAt = when;
    const keys = new Set(this.checklist().map((item) => item.key));
    this.done = new Set([...this.done].filter((k) => keys.has(k)));
    this.changed();
    return { ok: true, exposure, label: EXPOSURES[exposure].label, urgency: EXPOSURES[exposure].urgency, leakedAt: when };
  }

  /**
   * The ordered plan. Every "stop" step of every provider comes first, worst severity
   * first, so all leaked values are dead before anyone starts investigating. Then the
   * clean-up for the place it leaked, then the checks, then the replacements.
   */
  checklist() {
    const providers = [];
    for (const severity of SEVERITY_ORDER) {
      if (severity === "public") {
        continue;
      }
      for (const f of this.findings) {
        if (f.severity === severity && !providers.includes(f.provider)) {
          providers.push(f.provider);
        }
      }
    }
    const items = [];
    const add = (phase, owner, step) => {
      // The "keep it out of the code" step is the same for every provider: list it once.
      if (step.id === "store") {
        owner = "all";
      }
      const key = `${owner}/${step.id}`;
      if (!items.some((i) => i.key === key)) {
        items.push({ key, phase, owner, ownerName: owner === "all" ? "Every new value" : (PLAYBOOKS[owner]?.name || EXPOSURES[owner]?.label), title: step.title, detail: step.detail, link: step.link || null, done: this.done.has(key) });
      }
    };
    for (const p of providers) {
      for (const step of PLAYBOOKS[p].stop) add("stop", p, step);
    }
    if (this.exposure && providers.length) {
      for (const step of EXPOSURES[this.exposure].extra) add("clean", this.exposure, step);
    }
    for (const phase of ["check", "replace"]) {
      for (const p of providers) {
        for (const step of PLAYBOOKS[p][phase]) {
          if (step.id !== "store") add(phase, p, step);
        }
      }
    }
    const store = providers.map((p) => PLAYBOOKS[p].replace.find((s) => s.id === "store")).find(Boolean);
    if (store) add("replace", "all", store);
    return items;
  }

  markStep(key, done = true) {
    const item = this.checklist().find((i) => i.key === key);
    if (!item) {
      return { ok: false, reason: `There is no step "${String(key).slice(0, 80)}" in this kit. Read the kit's checklist for the step keys.` };
    }
    if (done) this.done.add(key); else this.done.delete(key);
    this.changed();
    const list = this.checklist();
    return { ok: true, key, done, title: item.title, progress: { done: list.filter((i) => i.done).length, total: list.length } };
  }

  /**
   * Everything the agents may know: masked findings, the plan, progress. No raw values.
   */
  getState() {
    const list = this.checklist();
    const notes = [...new Set(this.findings.map((f) => f.provider))]
      .filter((p) => PLAYBOOKS[p]?.note)
      .map((p) => ({ provider: p, note: PLAYBOOKS[p].note }));
    return {
      version: this.version,
      now: new Date(this.clock()).toISOString(),
      startedAt: this.startedAt,
      boxHasText: Boolean(this.raw.trim()),
      findings: this.findings.map((f) => ({ ...f })),
      summary: this.summary(),
      exposure: this.exposure ? { id: this.exposure, label: EXPOSURES[this.exposure].label, urgency: EXPOSURES[this.exposure].urgency, why: EXPOSURES[this.exposure].why } : null,
      leakedAt: this.leakedAt,
      exposureChoices: Object.fromEntries(Object.entries(EXPOSURES).map(([id, e]) => [id, e.label])),
      checklist: list,
      progress: { done: list.filter((i) => i.done).length, total: list.length },
      notes,
    };
  }

  /**
   * The lines of a replacements.txt for git filter-repo or BFG. For the page's download
   * button only: no action returns it.
   */
  replacementsFile() {
    return [...this.rawValues.values()]
      .filter((v) => !v.includes("\n"))
      .map((v) => `${v}==>***REMOVED***`)
      .join("\n") + "\n";
  }

  clear() {
    this.raw = "";
    this.rawValues = new Map();
    this.findings = [];
    this.exposure = null;
    this.leakedAt = null;
    this.done = new Set();
    this.startedAt = null;
    if (this.storage) {
      try { this.storage.removeItem(STORAGE_KEY); } catch { /* private mode */ }
    }
    this.changed();
    return { ok: true, cleared: true };
  }

  save() {
    if (!this.storage) return;
    // Masked findings and progress only. The pasted text and raw values are not saved.
    const data = { findings: this.findings, exposure: this.exposure, leakedAt: this.leakedAt, done: [...this.done], startedAt: this.startedAt };
    try { this.storage.setItem(STORAGE_KEY, JSON.stringify(data)); } catch { /* full or private mode */ }
  }

  load() {
    if (!this.storage) return;
    try {
      const data = JSON.parse(this.storage.getItem(STORAGE_KEY) || "null");
      if (!data || !Array.isArray(data.findings)) return;
      this.findings = data.findings.filter((f) => f && Object.hasOwn(PLAYBOOKS, f.provider));
      this.exposure = Object.hasOwn(EXPOSURES, data.exposure) ? data.exposure : null;
      this.leakedAt = typeof data.leakedAt === "string" ? data.leakedAt.slice(0, 16) : null;
      this.done = new Set(Array.isArray(data.done) ? data.done.map(String) : []);
      this.startedAt = typeof data.startedAt === "string" ? data.startedAt : null;
    } catch { /* ignore a broken save */ }
  }
}

/**
 * A playbook for one provider, with the extra steps for where it leaked.
 */
export function playbookFor(provider, exposure) {
  if (!Object.hasOwn(PLAYBOOKS, provider)) {
    return { ok: false, reason: `No playbook for "${String(provider).slice(0, 40)}". Known: ${Object.keys(PLAYBOOKS).join(", ")}.` };
  }
  const book = PLAYBOOKS[provider];
  const out = { ok: true, provider, name: book.name, note: book.note || null };
  for (const phase of PHASES) {
    out[phase] = book[phase].map((s) => ({ ...s }));
  }
  if (exposure !== undefined && exposure !== null && exposure !== "") {
    if (!Object.hasOwn(EXPOSURES, exposure)) {
      return { ok: false, reason: `Unknown place. Use one of: ${Object.keys(EXPOSURES).join(", ")}.` };
    }
    const e = EXPOSURES[exposure];
    out.exposure = { id: exposure, label: e.label, urgency: e.urgency, why: e.why, extra: e.extra.map((s) => ({ ...s })) };
  }
  return out;
}

export function providerList() {
  return Object.entries(PLAYBOOKS).map(([id, b]) => ({ id, name: b.name }));
}
