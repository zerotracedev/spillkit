// The reads Spillkit shares with other agent sites, through its action bridge.
// When another site's assistant calls Spillkit's network, the bridge loads this file in
// a hidden frame on Spillkit's origin. It has no page, so it shares only the three reads
// that need none. They take the caller's text, run in the visitor's own browser, and
// return masked findings and steps: nothing is uploaded and no raw value comes back.
// That is why every site may call them ("*").
import { checkTextDefinition, playbookDefinition, purgeDefinition } from "../js/shared-actions.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    const shared = { availability: "bridge", callerOrigins: BridgeActions.EVERY_SITE };
    actions.register(checkTextDefinition(shared));
    actions.register(playbookDefinition(shared));
    actions.register(purgeDefinition(undefined, shared));
  }
}

export const registerActions = BridgeActions.registerActions;
