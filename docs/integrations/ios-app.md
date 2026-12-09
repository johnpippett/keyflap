# Native iOS approver

Keyflap for iPhone is an approver app you install on your own iPhone from source. It
**sideloads with a free Apple ID**: no paid Apple Developer Program, no TestFlight and no
push notifications for now. The supported web approver ([phone-approver.md](phone-approver.md))
is unchanged and works beside it on the same broker. TestFlight and APNs push need the
paid program and are a later step ([Later: TestFlight and push](#later-testflight-and-push)).

When the app is open it polls the broker every 2 seconds and shows each sign-in request.
The request sheet shows the site's verified origin, agent, your words, credential type,
and time left. Select **Approve** to start biometric verification or **Deny** to refuse
the request. Dismiss the sheet to return without deciding. After a decision, the app
shows the result and returns to the request list.

What sets it apart (ARCHITECTURE 6.4, 12): the approval key is a P-256 key generated
in the iPhone's **Secure Enclave**, and approving *is* signing. The app fetches the
approval statement, checks it against what it shows you, and signs those exact bytes
with that key, which only signs after Face ID. The broker's signer verifies the
signature itself. The app's code doesn't come from the broker (unlike the phone web
page), so a compromised broker core can't make it show one thing and sign another.

Source: `ios/` (Swift; not a pnpm package). Trust model and invariant 6:
IMPLEMENTATION_NOTES.md, "Native iOS approver (Phase C)" and "Native iOS sideload setup".

## What works with which Apple account

| | No Apple account | Free Apple ID | Apple Developer Program ($99/yr) |
|---|---|---|---|
| Run on your iPhone | no | yes, by USB from Xcode (or xtool); re-install every 7 days | yes |
| Approvals (Face ID, Secure Enclave) | – | yes, while the app is open (it polls every 2 s) | yes |
| Push notifications | – | **no** (free provisioning can't carry `aps-environment`) | yes |
| TestFlight / CI uploads | – | no | yes |

This repo is set up for the middle column: `ios/xcode/project.yml` and `ios/xtool.yml`
use the push-free `ios/KeyflapApprover-free.entitlements`. A free Apple ID also limits
you to a few apps installed at once, and an app's signature lapses after 7 days, so you
re-run the install to renew it.

## Setup: Xcode over USB (free Apple ID)

You need a Mac with Xcode, an iPhone with Face ID, and a USB cable.

1. **Choose the bundle ID.** The repo ships `io.github.johnpippett.keyflap`. A free
   account can only register an ID nobody else has, so change it to one you own
   (for example `io.github.<your-github-name>.keyflap`) in **both**
   `ios/xcode/project.yml` (`PRODUCT_BUNDLE_IDENTIFIER`, and the test target's
   `.tests` ID) and `ios/xtool.yml` (`bundleID`).

2. **Prepare the iPhone**: plug it in, tap **Trust** and enter the passcode. Settings →
   Privacy & Security → **Developer Mode** → on (the phone restarts; confirm).

3. **Add your Apple ID to Xcode**: Xcode → Settings → Accounts → + → Apple ID. Your
   "Personal Team" appears. Note its Team ID (10 characters; Xcode shows it under the
   team in Accounts, or in the signing settings).

4. **Generate and build**:

   ```sh
   brew install xcodegen
   cd ios/xcode
   xcodegen generate
   xcodebuild build \
     -project KeyflapApprover.xcodeproj -scheme KeyflapApproverApp \
     -destination 'generic/platform=iOS' -allowProvisioningUpdates \
     DEVELOPMENT_TEAM=<your Team ID>
   ```

   Pass the team on the command line: `xcodegen generate` rebuilds the project and drops a
   team picked in Xcode's UI. To run from Xcode instead, open
   `ios/xcode/KeyflapApprover.xcodeproj`, pick your iPhone as the destination, set the team
   under Signing & Capabilities, and press Run (this installs and launches the app).

5. **Trust the developer on the iPhone**: Settings → General → VPN & Device Management →
   your Apple ID → Trust. Then open Keyflap.

6. **Run the broker without push** (phone mode, as in `phone-approver.md`):

   ```sh
   keyflap daemon --unprotected --approver phone \
     --approver-origin https://broker.example.ts.net:8766
   ```

   Leave out every `--apns-*` option. In service mode, give `install.sh` the same
   `--approver phone --approver-origin` options; `sudo keyflap approver pair` shows the
   pairing QR.

7. **Pair**: with no phone paired (or with `--pair`), the daemon prints the one-time
   link and, on a terminal, a QR code (`keyflap approver qr` shows it again; in service mode
   `sudo keyflap approver pair`). In the app:
   **Pair with a broker** → scan (or paste the link) → Face ID. If a phone is already
   paired, that phone gets an "Add another phone?" request with a check code; approve it
   only if the new iPhone shows the same code.

The iPhone must reach the approver origin: the same tailnet as the broker
(`tailscale serve`, as for the web approver) or your own certificate. The app only talks
https (a valid certificate; no self-signed ones).

Without push, nothing alerts you when a request arrives: keep the app open (the screen
awake) while an agent works, or use the web approver's notifications for alerts.

### Linux alternative: xtool

xtool builds and installs the same app from Linux with a free Apple ID. It signs through
Apple's private APIs with your Apple ID password, which Apple may change without notice.

```sh
# usbmuxd talks to the iPhone over USB
sudo pacman -S usbmuxd libimobiledevice     # or: yay -S usbmuxd-git
sudo systemctl enable --now usbmuxd

# Swift toolchain (xtool builds with SwiftPM): swiftly, or the AUR package
curl -O https://download.swift.org/swiftly/linux/swiftly-$(uname -m).tar.gz
tar zxf swiftly-$(uname -m).tar.gz && ./swiftly init     # then: swiftly install latest

# xtool itself (AppImage)
curl -fL "https://github.com/xtool-org/xtool/releases/latest/download/xtool-$(uname -m).AppImage" -o ~/.local/bin/xtool
chmod +x ~/.local/bin/xtool
```

Download Xcode's `.xip` from https://developer.apple.com/download/all/?q=Xcode (needs your
Apple ID in the browser), run `xtool setup` (choose the password login and give it the
`.xip`), prepare the iPhone as in step 2 above, then:

```sh
cd ios
xtool dev            # builds, signs with your free team, installs and launches
```

## Later: TestFlight and push

Not active. Push (APNs) and TestFlight need the paid Apple Developer Program. When you
enroll, the pieces are already in the repo:

1. Register your bundle ID with the **Push Notifications** capability, and create an
   App Store Connect API key (role **App Manager**) and an APNs auth key (`.p8`).
2. In `ios/xcode/project.yml` and `ios/xtool.yml`, switch the entitlements to
   `KeyflapApprover.entitlements` (`aps-environment`).
3. Start the broker with `--apns-key`, `--apns-key-id`, `--apns-team-id`,
   `--apns-bundle-id <your bundle ID>`, and `--apns-sandbox` for development builds
   (omit it for TestFlight builds). `--apns-generic` keeps the site's name out of the
   notification text (see Privacy). In service mode, give the same options to `install.sh`.
4. For TestFlight, copy `ios/ci/testflight.yml` to `.github/workflows/ios-testflight.yml`
   (pushing workflow files needs a token with the `workflow` scope), create the app
   record in App Store Connect, and add the secrets it names (`ASC_KEY_ID`,
   `ASC_ISSUER_ID`, `ASC_KEY_P8`, `APPLE_TEAM_ID`; optional variable `IOS_BUNDLE_ID`).
   Read its header first: it expects the push entitlements from step 2.

Shipping to people other than you would also need an App Store build and a push relay
(APNs only accepts the signing team's key).

## CI

`.github/workflows/ios.yml` is the pull-request check: on changes under `ios/` only, one
macOS job (at most 15 minutes) runs the core tests on the host and builds the app for the
iOS Simulator **without signing** (XcodeGen project in `ios/xcode/`). It needs no Apple
account or secrets.

## Building and testing without a Mac

- The platform-independent core (`ios/KeyflapApproverCore`: statement encoding, checks,
  pairing links, API client, formatting; Foundation only) builds and tests on Linux:

  ```sh
  podman run --rm -v "$PWD/ios:/src:Z" -w /src/KeyflapApproverCore docker.io/library/swift:6.2 swift test
  ```

- Cross-language fixtures (`ios/KeyflapApproverCore/Fixtures/`): `ts-vectors.json` is
  written by `packages/signer/test/native-vectors.test.ts` (`UPDATE_VECTORS=1`); the Swift
  tests check their encoder against it byte for byte and verify its signatures.
  `swift-vectors.json` is written by the Swift tests (`-e WRITE_VECTORS=1` on the command
  above); the TypeScript test checks that the signer accepts its key, pairing proof and
  approval signature.
- The app target (SwiftUI, CryptoKit Secure Enclave, LocalAuthentication, AVFoundation,
  UserNotifications) only compiles against the iOS SDK: xtool locally (needs the .xip),
  or the macOS workflow.
- Brand assets: `uv run ios/scripts/sync-brand.py <brand-directory>` converts the source
  WOFF2 faces and renders the official icon and mark. This needs Cairo. The app bundles
  the converted assets and font licenses; it does not fetch fonts at runtime.

## Privacy and what goes where

- **APNs payload** (only when push is set up; a free-Apple-ID sideload sends none): the
  request id and, unless `--apns-generic`, the verified site's host
  ("Approve sign-in to github.com?"). Never your words, the agent's name, or anything
  secret. Apple relays it in the clear (TLS to Apple), so Apple learns which sites you sign
  in to and when; `--apns-generic` sends "Open Keyflap to review the request." instead.
  The app fetches details from the broker over its paired connection.
- **On the iPhone**: the Secure Enclave key (never exportable), the broker's bearer token
  for this phone (Keychain, this device only, readable after first unlock so a lock-screen
  Deny works), the list of paired brokers and a local activity history (app container,
  file protection). Nothing is synced.
- **On the broker**: the app key's public half in the signer's key store; the bearer
  token's hash and the APNs device token in `approver/devices.json` (0600).

## Lock-screen actions

These apply once push is set up; a sideloaded app has no notifications.

- **Approve** is available only in the app. Review the request sheet, then select Approve
  to start Face ID or Touch ID. The app uses the phone's clock to check freshness before signing.
- **Deny** can work without unlocking if the notification identifies the paired broker and
  a pending request from it. Denial needs no approval key.
- Current brokers send notifications without a broker identifier. Tap the notification
  to refresh the queue, then select the request in the app. The notification's Deny action
  does not send a denial for these notifications.

## Unpairing and lost phones

In the app: Settings → swipe the broker → Unpair (its key is deleted from the iPhone; the
broker drops it too unless it was the last phone). A lost phone: on the broker,
`keyflap approver list` (the app's keys show as `ios-app`) and `keyflap approver remove <id>`
with the daemon stopped, as for passkey phones.
