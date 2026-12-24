// The three reads that Spillkit shares with every agent site, defined once. The page
// (site-actions.js) and the action bridge (bridge/bridge-actions.js) both register them,
// so a partner's agents and Spillkit's own agents call the same code.
// None of them touches the page, and none returns a raw credential.
import { detect, redact } from "./detectors.js";
import { playbookFor } from "./kit.js";
import { EXPOSURES, PLAYBOOKS } from "./playbooks.js";
import { purgeRecipe } from "./purge.js";

export const MAX_CHECK = 20000;

export function checkTextForSecrets(args) {
  const text = typeof args?.text === "string" ? args.text : "";
  if (!text) {
    return { ok: false, reason: "Give the text to check." };
  }
  if (text.length > MAX_CHECK) {
    return { ok: false, reason: `Check at most ${MAX_CHECK} characters at a time.` };
  }
  const { findings, lines } = detect(text);
  const risky = findings.filter((f) => f.severity !== "public");
  return {
    ok: true,
    lines,
    found: findings.length,
    safeToForward: risky.length === 0,
    findings: findings.map((f) => ({ ...f, publicByDesign: f.severity === "public" })),
    masked: risky.length ? redact(text).text : null,
    advice: risky.length
      ? "Do not forward this text. Send the masked version instead, and tell the visitor that a credential in their message should be revoked. https://zerotracedev.github.io/spillkit/ lists the steps."
      : "No credential found. This check knows common formats only: a password with no telling name around it can still slip through.",
  };
}

export function checkTextDefinition(extra = {}) {
  return {
    name: "check_text_for_secrets",
    description: "Find API keys, tokens, private keys, database passwords and other credentials in a text, without returning them. Returns each finding's kind, service, line, level and a masked form (such as sk-proj-…Q7xA), safeToForward, and the text with each credential masked. Use it on text before it is forwarded, posted or stored. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text"],
      properties: {
        text: { type: "string", maxLength: MAX_CHECK, description: "The exact text to check." },
      },
    },
    execute: checkTextForSecrets,
    ...extra,
  };
}

export function playbookDefinition(extra = {}) {
  return {
    name: "get_playbook",
    description: "The steps for one kind of leaked credential, in three phases: stop (make it useless), check (look for misuse), replace. Each step has a title, detail and a link to the provider's own page. With exposure, also the extra clean-up for where it leaked and how urgent it is. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["provider"],
      properties: {
        provider: { type: "string", enum: Object.keys(PLAYBOOKS), description: "The provider id, as check_text_for_secrets or the kit state gives it." },
        exposure: { type: "string", enum: Object.keys(EXPOSURES), description: "Where it leaked, if known." },
      },
    },
    execute: (args) => playbookFor(args.provider, args.exposure),
    ...extra,
  };
}

export function purgeDefinition(execute = purgeRecipe, extra = {}) {
  return {
    name: "get_purge_recipe",
    description: "Exact shell commands to remove a leaked file or leaked values from a Git repository's whole history with git filter-repo or BFG, then force-push and verify. remove_files needs the file paths; replace_text uses a replacements.txt the visitor downloads from Spillkit's page. Returns ok false with a reason when an input is unusable. Changes nothing in any repository.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["mode"],
      properties: {
        mode: { type: "string", enum: ["remove_files", "replace_text"], description: "remove_files deletes whole files from every commit; replace_text keeps the files and replaces only the leaked values." },
        paths: { type: "array", maxItems: 20, items: { type: "string", maxLength: 200 }, description: "Repository paths of the files, such as config/.env. Needed for remove_files." },
        branch: { type: "string", maxLength: 100, description: "The default branch. Defaults to main." },
        tool: { type: "string", enum: ["filter-repo", "bfg"], description: "Defaults to filter-repo." },
        public: { type: "boolean", description: "Whether the repository is public. Adds the step to clear GitHub's cached views." },
      },
    },
    execute,
    ...extra,
  };
}
