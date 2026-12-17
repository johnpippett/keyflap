<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/keyflap-hero-dark.svg">
    <img src=".github/assets/keyflap-hero-light.svg" alt="Keyflap — Your AI agent signs in. It never sees your password." width="750">
  </picture>
</p>

<p align="center">
  <a href="docs/GETTING_STARTED.md">Get started</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security-model">Security</a> ·
  <a href="#try-a-demo">Demos</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="docs/ARCHITECTURE.md">Design</a> ·
  <a href="SECURITY.md">Vulnerability reporting</a>
</p>

---

Keyflap signs AI agents into websites for you using your passkeys, passwords, and one-time codes.
The agent never receives a secret — it gets only **signed in** or **denied**.

Every sign-in starts with a request you typed. Before Keyflap signs in, your phone shows your exact
words and the real website. You approve with Face ID, Touch ID, your fingerprint, or a device PIN.

> [!WARNING]
> **Keyflap is early alpha software.** It uses real credentials on real accounts. Nobody outside
> the project has audited it, and it has no warranty. Use test accounts first. Do not connect an
> account that you cannot lose. Read [SECURITY.md](SECURITY.md) before you use it.

## The problem

An AI agent that uses a browser must sign in to do useful work. Usually you have two bad options:

- **Give the agent your password.** The agent can leak it, log it, or enter it on a phishing site.
- **Sign in yourself each time.** This stops the agent until you come back.

Keyflap gives a third option. The agent asks, you approve on your phone, and an isolated signer
performs the sign-in. Secrets never enter the agent's process or context.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/keyflap-architecture-dark.svg">
    <img src=".github/assets/keyflap-architecture-light.svg" alt="Keyflap trust boundaries and 6-step sign-in flow across your OS user, Keyflap broker user, your phone, and keyflap-signer" width="750">
  </picture>
</p>

1. **You make a request.** You tell your agent: "Sign me in to GitHub." A host hook sends your
   verbatim words to Keyflap. The AI model cannot alter them.
2. **The agent uses Keyflap's managed browser.** Keyflap verifies the real `https:` origin directly
   from the browser frame, blocks SSRF egress to local and metadata addresses, and refuses
   cleartext HTTP form downgrades.
3. **Your phone asks you.** The approval card (web app or native iOS app) shows only your exact
   words, the verified origin, the agent name, and the credential type — never text from the agent
   or the page.
4. **You approve with biometrics.** Face ID, Touch ID, fingerprint, or device PIN signs the exact
   approval statement (WebAuthn in the web approver, or a Secure Enclave P-256 key on iOS).
5. **The isolated signer verifies and releases.** `keyflap-signer` runs in a separate OS user with
   zero third-party npm dependencies and talks only to the broker over an authenticated Unix socket.
   The broker relays your phone's signed statement to `keyflap-signer`, which verifies the signature
   itself, checks origin and policy rules, and returns the signed passkey assertion or releases the
   password and 6-digit TOTP only to the broker's fill routine.
6. **The managed browser signs in; the agent gets status only.** Keyflap's managed browser submits
   the passkey assertion or fills the password and TOTP into the verified HTTPS website. The agent
   receives **signed in** or **denied**, never the secret. If you enable the opt-in ONNX intent
   guard, Keyflap continues watching page snapshots and agent actions after sign-in.

Keyflap fails closed: any error, timeout, or missing user request is a denial.

## What you get

| Capability | How it works |
|---|---|
| **Passkeys** | Keyflap registers a passkey on an account and signs in with it without changing your other sign-in methods. |
| **Passwords and one-time codes** | Stored in the isolated signer and typed directly into verified HTTPS forms, including 6-digit TOTP codes. |
| **Password managers** | Reads logins from [Proton Pass](docs/integrations/proton-pass.md) or [1Password](docs/integrations/1password.md) only inside the signer and only after you approve. |
| **Phone approval (web & native iOS)** | Swipe to approve or deny in your phone browser ([phone-approver.md](docs/integrations/phone-approver.md)), or sideload the [native iOS app](docs/integrations/ios-app.md) with a free Apple ID for Secure Enclave P-256 signing, keep-signed-in, address-hold alerts, and LIVE handoff parity. |
| **Dual-head ONNX intent guard** | Opt-in post-sign-in defense bundled in release tarballs (`keyflap guard enable --audit` or `--enforce`). Head A scans full page snapshots and tags prompt-injection banners; Head B checks agent actions against your original prompt intent. |
| **Per-website rules** | Deny a site, always ask, require Face ID each time, or allow-for up to 24 hours after one signed approval. High-risk sites (banks, payments, shopping, email, sign-in providers, code hosting, password managers, government) always require fresh biometric approval. |
| **Saved sessions** | Keeps encrypted per-agent browser sessions across restarts. High-risk sites save sessions only when you opt in on the approval card. |
| **Human checks (LIVE handoff)** | Keyflap does not solve CAPTCHAs. When a site shows one, you solve it in a live browser view on your phone. |
| **Tamper-evident audit log** | Every request and decision goes into a hash-chained log; `keyflap audit verify` detects changes. |

<table>
  <tr>
    <td align="center" valign="middle" width="38%">
      <img src=".github/assets/keyflap-web-approver.png" alt="Keyflap web phone approver showing a pending GitHub passkey sign-in card with verbatim prompt, agent name, and approve/deny controls" width="290">
      <br><sub><b>Phone web approver</b> — verbatim prompt, verified origin, swipe or tap</sub>
    </td>
    <td align="center" valign="middle" width="62%">
      <img src=".github/assets/keyflap-console.png" alt="sudo keyflap service-mode terminal management console overview showing paired phone, approval address status, agents, passwords, and menu" width="520">
      <br><sub><b><code>sudo keyflap</code> console</b> — manage phones, agents, vaults, rules, and health</sub>
    </td>
  </tr>
</table>

## Security model

Keyflap's design contract is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#5-security-invariants).
Every security invariant is fixed and backed by automated tests:

- **OS-user isolation and zero-dep signer.** In [service mode](docs/integrations/service-mode.md),
  the broker and `keyflap-signer` run as separate system users. An agent running as you cannot read
  Keyflap's keys, browser profile, or memory. The signer talks over an authenticated Unix socket and
  has zero third-party npm dependencies.
- **Browser and origin hardening.** A shared SSRF egress policy blocks loopback, link-local
  (including cloud metadata `169.254.169.254`), Keyflap daemon/approver ports, and optional private
  ranges across navigation, Playwright HTTP/WebSocket routes, and CDP redirects. Signer, web
  approver, and iOS core enforce strict `https:` origins; HTTPS pages refuse cleartext HTTP form
  downgrades; MCP locators and web clock checks are hardened.
- **No forging key on the broker.** In phone mode, the signer verifies the phone's WebAuthn or iOS
  Secure Enclave P-256 signature directly. Local terminal and test approvers sign with post-quantum
  **ML-DSA-65** (NIST FIPS 204). Handoff grants are single-use, allow-for grants are time- and
  origin-bound (and never permitted on high-risk sites), and the iOS app enforces `.pair` checks
  and refuses HTTP 3xx redirects.
- **Verified, attested releases.** Releases build and publish automatically on merge with
  `SHA256SUMS`, pinned hashes in `install-keyflap.sh`, and GitHub **Sigstore build attestations**
  (`gh attestation verify`). Service installers stage Chrome and guard models under root-owned
  paths and scrub wrapper environments.

## Supported agents

- [Claude Code](docs/integrations/claude-code.md)
- [Codex CLI](docs/integrations/codex.md)
- [Hermes Agent](docs/integrations/hermes.md) (gateway direct messages)

Other agents need a host hook that forwards your verbatim prompt words to Keyflap.

## Get started

**Install with your agent.** Paste this into your agent on the computer where Keyflap should run:

> Install Keyflap for me. Follow https://github.com/johnpippett/keyflap/blob/main/docs/INSTALL_FOR_AGENTS.md, then give me the one command to run myself.

The agent checks your machine, explains each step, and hands you one command to run yourself. The
agent cannot install its own guardrails.

**Or run the installer yourself.** Works on Linux (x86_64 and aarch64) and Apple silicon Macs.
First install [Tailscale](https://tailscale.com/download) on this computer and your phone in the
same tailnet with MagicDNS and HTTPS certificates enabled (on macOS, use the standalone app from
tailscale.com/download, not the App Store app). Then run from your own user account:

```sh
curl -fsSL https://github.com/johnpippett/keyflap/releases/latest/download/install-keyflap.sh | sudo bash
```

The script verifies the release archive against pinned SHA-256 hashes, installs Keyflap as separate
system users, and launches guided setup to pair your phone, configure agents, and connect a password
manager. Later, run `sudo keyflap` to open the management console, `sudo keyflap guard enable --audit`
(or `--enforce`) to turn on the bundled ONNX intent guard, or re-run the same command to upgrade.
For manual step-by-step installation and attestation verification, see
[Getting started](docs/GETTING_STARTED.md).

**No admin password on your Mac?** Use the
[simple Mac install](docs/integrations/simple-mac-install.md) to run Keyflap as your own user
without `sudo`. It offers less isolation: an agent running as you can read Keyflap's files.

### Try a demo

**Intent guard demo (no containers).** From a clone of this repository, install the verified ONNX
model once (or pass `--model-dir DIR`), then run the local Demo Bank prompt-injection demo to see
Head A tag an injected page notice and Head B block an off-intent wire transfer while allowing a
balance check (see [demo/README.md](demo/README.md#intent-guard-demo-no-container-no-approvals)):

```sh
pnpm keyflap guard install
pnpm demo:guard
```

**Full sign-in demo (container).** Runs Keyflap, a local test website, and a browser inside podman
or docker with terminal approvals (see [demo/README.md](demo/README.md)):

```sh
demo/run.sh
```

### Work on Keyflap

Contributors run from source in dev mode. You need pnpm 10 and Node.js 26.13.1 or newer (see
[requirements](docs/GETTING_STARTED.md#requirements)):

```sh
git clone https://github.com/johnpippett/keyflap && cd keyflap
pnpm install
pnpm --filter @aab/shim exec playwright install chromium
pnpm keyflap setup --unprotected
```

Dev mode does not isolate Keyflap's files from the agent. Do not use it with real accounts.

## Platforms

| Platform | Status |
|---|---|
| **Linux** | Supported on x86_64 and aarch64. Service mode requires systemd 250 or newer. |
| **macOS** | Supported on Apple silicon with macOS 14 or later (tested on macOS 26). Intel Macs are not supported yet. The browser runs headless on macOS; solve human checks in the live view on your phone. |
| **Phone (Web)** | Any phone browser with passkeys: iOS 16+ Safari or Android Chrome. iPhone notifications require iOS 16.4+ and adding the page to the Home Screen. |
| **Phone (Native iOS)** | Branded SwiftUI app in `ios/` with Secure Enclave P-256 signing and LIVE handoff parity. Sideloads with a free Apple ID via Xcode or Linux `xtool` (no paid developer account required; polls every 2 s without push). See [ios-app.md](docs/integrations/ios-app.md). |
| **Network** | Tailscale on computer and phone with MagicDNS and HTTPS certificates (standalone Tailscale app on macOS), or your own HTTPS origin with a valid certificate reachable from your phone. |

Keyflap runs locally on your own computer for one person. It is not a hosted service.

## What Keyflap does not do

- It does not solve CAPTCHAs or hide from bot detection.
- Its opt-in ONNX intent guard tags prompt injections and warns or blocks off-intent actions, but
  no classifier catches every possible prompt injection. Keep high-risk accounts gated by approval.
- It does not send your keys or passwords to a Keyflap server. There is no Keyflap server.

## Roadmap

Keyflap is early alpha. Plans can change, but no step will weaken a
[security invariant](docs/ARCHITECTURE.md#5-security-invariants).

**Built**

- **Dual-head ONNX intent guard.** Bundled SHA-256-verified model in release tarballs with
  `keyflap guard enable --audit|--enforce`, plus the local `pnpm demo:guard` prompt-injection demo.
- **Native iOS approver and free sideloading.** SwiftUI app with Secure Enclave P-256 signing,
  keep-signed-in, address-hold alerts, LIVE handoff parity, and free Apple ID sideloading via Xcode
  or Linux `xtool`.
- **Browser, origin, and cryptographic hardening.** Shared SSRF egress blocking, strict `https:`
  origin enforcement, cleartext HTTP form-downgrade blocking, ML-DSA-65 local approver signatures,
  single-use handoff grants with time- and origin-bound allow-for grants, and Sigstore-attested
  automatic releases.
- **Mac and Linux service mode, simple Mac install, and agent-assisted setup.** Separate system
  users with real isolation tests, plus a no-`sudo` Mac trial installer and `INSTALL_FOR_AGENTS.md`.

**Next**

- **Keyflap-controlled approval address.** Replace the shared Tailscale Serve address with an
  origin only Keyflap can answer (today Keyflap watches the address, cancels pending approvals, and
  pauses if anything changes it).
- **Configurable allow-for limit.** Customize the current 24-hour maximum allow-for window.
- **Editable high-risk list.** Add, remove, or reset high-risk sites locally from your machine.
- **Shared saved logins.** Optionally share one saved login across agents per website.

**Later**

- **Zero-chore private networking** beyond Tailscale (e.g., WireGuard without manual certs).
- **App Store / TestFlight iOS distribution with APNs push notifications.**
- **More agents, password managers, and platforms.**
- **In-app rule management** alongside the CLI console.
- **Everyday browser extension** outside Keyflap's managed browser.
- **Phone-held passkey storage** and **FIDO credential exchange / agent sign-in standards.**

Want something else? [Open an issue](https://github.com/johnpippett/keyflap/issues).

## Learn more

- [Getting started](docs/GETTING_STARTED.md): step-by-step install, attestation checks, and commands
- [Install for agents](docs/INSTALL_FOR_AGENTS.md): safe agent-assisted installation instructions
- [Service mode](docs/integrations/service-mode.md): Linux and macOS OS-user isolation and admin CLI
- [Phone approver](docs/integrations/phone-approver.md): pair and use the web approver
- [Native iOS app](docs/integrations/ios-app.md): build and sideload the Secure Enclave iOS app
- [ARCHITECTURE.md](docs/ARCHITECTURE.md): design contract, security invariants, and threat model
- [IMPLEMENTATION_NOTES.md](docs/IMPLEMENTATION_NOTES.md): implementation decisions and deviations
- [SECURITY.md](SECURITY.md): how to report a vulnerability

## Contributing

Issues and pull requests are welcome. Before changing security code, read [AGENTS.md](AGENTS.md)
and the [security invariants](docs/ARCHITECTURE.md#5-security-invariants). A change must never
weaken an invariant, and each invariant requires an automated test. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Keyflap uses the [Apache License 2.0](LICENSE). You can use, change, and share it, including for
commercial work. It comes "as is", without warranty. The authors are not responsible for damage that
comes from its use (sections 7 and 8 of the license). You are responsible for how you use it and for
the accounts you connect to it.
