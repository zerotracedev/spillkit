// Registers Spillkit's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Each action wraps a method of App.page, the object the page's own buttons use, so the
// assistant and the page follow the same rules. This imports js/app.js by the same URL
// index.html loads it from, so both share one page state.
import { App } from "./js/app.js";
import { EXPOSURES } from "./js/playbooks.js";
import { checkTextDefinition, playbookDefinition, purgeDefinition } from "./js/shared-actions.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.kitStateAction());
    actions.register(SiteActions.scanBoxAction());
    actions.register(checkTextDefinition());
    actions.register(playbookDefinition());
    actions.register(SiteActions.setExposureAction());
    actions.register(SiteActions.markStepAction());
    actions.register(purgeDefinition((args) => App.page.purgeRecipe(args)));
    actions.register(SiteActions.clearKitAction());
  }

  static kitStateAction() {
    return {
      name: "get_kit_state",
      description: "Read the current clean-up on this page: the masked credentials found (kind, service, line, level, masked value, fingerprint, token claims), where they leaked and when, the ordered checklist with each step's key, phase, title, detail, link and done flag, progress, provider notes, and now. Raw values are never included. Call it before answering about this clean-up, in each turn: the visitor also uses the page.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static scanBoxAction() {
    return {
      name: "scan_box",
      description: "Scan the text the visitor pasted into the page's box and make it the current clean-up. The text itself stays on the page; this returns only the count per service and the new kit state. Call it when the visitor says they pasted something, or asks to scan again.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.scanBox(),
    };
  }

  static setExposureAction() {
    return {
      name: "set_exposure",
      description: "Record where the credentials leaked, and when if the visitor said, after they told you. This adds the clean-up steps for that place to the checklist. Returns ok false with a reason for a time that can't be read or is in the future.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["exposure"],
        properties: {
          exposure: { type: "string", enum: Object.keys(EXPOSURES), description: "Where it leaked." },
          leakedAt: { type: "string", maxLength: 16, description: "When it leaked, as YYYY-MM-DD or YYYY-MM-DDTHH:MM in the visitor's time, only if they said." },
        },
      },
      execute: (args) => App.page.setExposure(args.exposure, args.leakedAt),
    };
  }

  static markStepAction() {
    return {
      name: "mark_step",
      description: "Tick or untick one checklist step, only after the visitor says they did it (or asks to untick it). Use the step's key from website_get_kit_state, such as aws/deactivate. Returns the new progress.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["key", "done"],
        properties: {
          key: { type: "string", maxLength: 80, description: "The step key from the kit state." },
          done: { type: "boolean", description: "true to tick, false to untick." },
        },
      },
      execute: (args) => App.page.markStep(args.key, args.done),
    };
  }

  static clearKitAction() {
    return {
      name: "clear_kit",
      description: "Wipe this clean-up from the page and this browser: the pasted text, the findings, where it leaked and every ticked step. It cannot be undone. Call it only when the visitor asks to start over or to remove everything. The browser asks them to confirm.",
      effect: "irreversible",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.clearKit(),
    };
  }
}

export const registerActions = SiteActions.registerActions;
