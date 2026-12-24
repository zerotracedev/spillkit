# Spillkit

**First aid for a leaked API key.** Paste the file, log or message that leaked. Spillkit finds every credential in it, says which service each one belongs to, and gives you the steps in the right order: kill every key first, then clean up where it leaked, then check for misuse, then replace it without leaking it again.

Live: https://zerotracedev.github.io/spillkit/

Spillkit is an [open agentic website](https://github.com/cognizant-ai-labs/agentic-web). Its agent network is public, runs in the visitor's browser on the visitor's own AI key, and other agent sites can call it.

## Why

When a key leaks, people panic and do things in the wrong order. They delete the commit (the key is still in the history), or they spend an hour reading logs while the key still works. The fix is always the same few moves, but every provider hides them on a different page. Spillkit puts those moves in one checklist and links each step to the provider's own console.

## What it does

- **Finds credentials** in pasted text: 37 kinds, including OpenAI, Anthropic, AWS, Google Cloud service accounts, GitHub, GitLab, npm, PyPI, Stripe, Slack, Twilio, database URLs, private keys and JWTs. It reads JWT claims to tell a Supabase `service_role` key (critical) from an `anon` key (public by design).
- **Knows what is meant to be public.** Stripe publishable keys, Supabase anon keys and Firebase web config keys get a note on what to check instead of a pointless rotation.
- **Orders the work.** Every "stop" step for every key comes before any "check" step, and the clean-up depends on where it leaked: a public repo, a private repo, a chat, a screenshot, logs or a shipped app.
- **Cleans Git history.** Exact `git filter-repo` or BFG commands for your files and branch. For replacing values, it builds `replacements.txt` in your browser.
- **Keeps the raw key away from the model.** The assistant only reads masked values like `sk-proj-…Q7xA`. If you type a key into the chat, Spillkit masks it before the message is sent and moves the original into the scan box.

Nothing you paste is uploaded or saved. Only masked findings and your ticked steps are kept in this browser's storage, and "Start over" deletes them.

## The agent network

`spillkit.hocon` → `spillkit.network.json`, two agents:

| Agent | Job | Tools |
| --- | --- | --- |
| `spillkit_desk` (front) | Talks to the visitor, reads the scan, records where it leaked, gives the next steps, ticks them off | `website_get_kit_state`, `website_scan_box`, `website_check_text_for_secrets`, `website_get_playbook`, `website_set_exposure`, `website_mark_step`, `website_clear_kit`, `git_history_cleaner`, Upstream |
| `git_history_cleaner` | Writes the history-rewrite commands for one repository | `website_get_purge_recipe`, `website_get_kit_state` |

Site actions (`site-actions.js`), all wrapping the same methods the page's buttons use:

| Action | Effect | What it does |
| --- | --- | --- |
| `get_kit_state` | read | Masked findings, where it leaked, the ordered checklist, progress |
| `scan_box` | read | Scans the text in the page's box |
| `check_text_for_secrets` | read | Masked findings for any text, and the text with each credential masked |
| `get_playbook` | read | Steps for one provider, with the clean-up for where it leaked |
| `get_purge_recipe` | read | Git commands to remove files or values from history |
| `set_exposure` | write | Records where and when it leaked |
| `mark_step` | write | Ticks or unticks a step |
| `clear_kit` | irreversible | Wipes the clean-up; the visitor confirms in a dialog first |

**Partner:** when a new key fails, the desk can ask [Upstream](https://brandosabatini.github.io/upstream-agent/) whether the provider is down. The visitor sees a consent card first, and the request carries only the provider and the error, never a key.

**For other agent sites:** add `https://zerotracedev.github.io/spillkit/spillkit` to an agent's `tools` and `https://zerotracedev.github.io` to `allowed_peers`. The bridge (`bridge/bridge-actions.js`) shares `check_text_for_secrets`, `get_playbook` and `get_purge_recipe` with every origin. They run in a hidden frame in the visitor's browser and never return a raw value, so a site can check a visitor's message for keys before forwarding it to a partner.

## Run it

Needs Node.js 22 or newer.

```shell
node tools/serve_site.mjs . --port 8080   # sends CORS on the public files
node --test "tests/*.test.mjs"    # detector, kit, Git recipes, and the network on the real runtime
```

Open http://127.0.0.1:8080/, then **⚙ AI model settings** and add a key for any supported provider (Google AI Studio and Groq have free tiers). Your messages and the masked findings go to that provider. When you're done, use **Delete setup** and close the tab.

## Files

| Path | What |
| --- | --- |
| `index.html`, `styles.css`, `favicon.svg` | The page |
| `js/detectors.js` | Credential rules, masking, JWT claims, redaction |
| `js/playbooks.js` | Per-provider steps and per-place clean-up, with links |
| `js/kit.js` | The clean-up state and ordered checklist |
| `js/purge.js` | Git history recipes |
| `js/shared-actions.js` | The three reads shared with the page and the bridge |
| `js/app.js` | Draws the page and wires its buttons |
| `site-actions.js`, `site.js` | Actions for the assistant; mounts the runtime, the confirmation dialog and the chat guard |
| `spillkit.hocon`, `spillkit.network.json` | The agent network (source and built) |
| `agent-manifest.json`, `links.json`, `agent-mcp.json`, `.well-known/` | Public files for callers |
| `bridge/` | The action bridge other sites load |
| `runtime/` | The browser runtime from the [agentify-website skill](https://github.com/cognizant-ai-labs/agentic-web/tree/main/skills/agentify-website) (Apache-2.0, unchanged) |
| `tests/` | Node tests with a scripted model |
| `tools/serve_site.mjs` | Local server from the agentify-website skill (Apache-2.0) |

## Limits

- It knows common formats. A password with no telling name around it can slip through, and it cannot tell whether a key is still live: it never sends a key anywhere to test it.
- It cannot revoke anything for you. Only you can, on the provider's page.
- Provider consoles move. Each step links to the provider's own page; check there.

## Credits

- The browser runtime, network format and build script come from Cognizant AI Lab's [agentic-web](https://github.com/cognizant-ai-labs/agentic-web) (Apache-2.0). `site.js` and `chat-follow.js` start from that skill's templates.
- The detection rules grew out of my earlier secret scanners, SecGuard and Incident Copilot.

MIT licensed, except `runtime/` (Apache-2.0, see `runtime/LICENSE.txt`).
