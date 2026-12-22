# Keyflap

Local broker that signs AI agents into websites (passkeys, passwords + TOTP) without the agent ever
holding a secret. AI usage policy: `AI_POLICY.md` (Anthropic models may use Keyflap and read the
repo for user setup only; no development or contributions). Design contract: `docs/ARCHITECTURE.md`.
Deviations and decisions:
`docs/IMPLEMENTATION_NOTES.md` — read relevant sections before changing security-relevant code and
record new deviations there; search its `##` headings (`rg '^## ' docs/IMPLEMENTATION_NOTES.md`)
instead of reading the ~357 KB file whole.
Private product decisions: `../keyflap-site/notes/DECISIONS.md` (undecided:
`../keyflap-site/notes/INBOX.md`; cited as `DECISIONS.md`). Read before changing policy, approvals,
the high-risk list, or the CLI; never add either file to this public repo. Outside contributors:
open an issue before changing any of those.

## Non-negotiables

- **Section 5 (security invariants) of `docs/ARCHITECTURE.md` is fixed.** Never weaken one to make
  a feature work; if an invariant blocks progress, stop and ask.
- Every invariant needs an automated test (`inv9-channel.test.ts`, `describe('invariant 2: …')`);
  a milestone is done only when its invariant tests pass.
- **Fail closed.** Any error, timeout, or ambiguity is a denial. `Broker.handleWebAuthn` never
  throws.
- Credential origins come only from the shim's frame URL (Playwright, trusted side) — never from
  page options or the agent — and must equal the document's Chromium security origin
  (`trustedFrame` / `verifiedOriginOfPage`) so sandboxed (opaque-origin) documents are denied.
- Approval prompts show only `ApprovalRequest.display` (user's verbatim words, verified origin,
  agent identity, credential type, plus broker-authored fields like allow-for window). Never page-
  or agent-written text.
- Policy (M5) can only skip a prompt via an allow-for grant the **signer** recorded from the user's
  own signed approval — never on high-risk / ask-strong, never without a live intent, and no MCP
  tool input may reach policy or approvals.
- No approval-forging key on the broker machine in phone mode: the signer verifies the phone's
  WebAuthn assertion itself. Never verify in core and re-sign.
- The signer is its own process behind an authenticated socket with **zero npm dependencies** (only
  workspace `@aab/sources`, built-ins only; ask before adding any). Only the signer runs
  password-manager CLIs.
- Never log or audit secrets, challenges, or signatures (audit identifiers and origins only).
- Automated tests use only the local test RP (`packages/test-rp`) and fake `pass-cli` / `op`
  (`@aab/sources/testing`) — never third-party sites or real password vaults.
- Don't build later milestones early (see `docs/ARCHITECTURE.md` sections 15/17). Empty packages are
  fine.
- **Keyflap brand** applies to anything a person sees (ink, one blue, paper; Barlow Condensed /
  Barlow / Martian Mono; split-flap, steel bezel; no red). Source lives in private
  `../keyflap-site`: read `../keyflap-site/brand/README.md` before changing user-facing surfaces
  and extend it there first. Never add brand/website/design source here; keep only served copies
  (`packages/approver/src/page/brand/`, synced via `../keyflap-site/scripts/sync-app-assets.sh`).

## Discovery & Gate

- **Layout:** run `pnpm repo:map` for workspace packages, exports, and source layout.
- **Commands:** see `package.json` for scripts, `pnpm keyflap --help` for CLI subcommands, and
  `docs/integrations/service-mode.md` for service-mode install/admin commands (never run
  service-mode installers on the dev machine; installing needs root and is the owner's call).
- **Pre-push gate:** run `pnpm check` (`pnpm check:static` — typecheck, lint, `check:escapes`,
  `check:comments`, `check:bidi`, `check:pins`, `check:boundaries` — plus `pnpm test`) and
  `pnpm test:isolation` before pushing (opt-in hook: `pnpm hooks:install`). Never silence a failing
  check (`biome-ignore`, `@ts-ignore`, `.skip`, or edited expectations); if a rule or invariant
  test is wrong, stop and ask.

## Conventions

- Product and command are `keyflap`. Leftover `aab` names are deliberate (`aab-…-v1`
  domain-separation tags, `aab_agent_` tokens, `__Host-aab_device` cookie, APNs payload keys,
  `@aab/*` packages) — never rename them (`docs/IMPLEMENTATION_NOTES.md`, "Naming: Keyflap").
- `keyflap hook claude-code --agent <id>` is the Claude Code `UserPromptSubmit` hook
  (`docs/integrations/claude-code.md`). It must never write to stdout (Claude Code feeds hook
  stdout to the model) and always exits 0; never invoke it through `pnpm`, which prints a banner to
  stdout.
