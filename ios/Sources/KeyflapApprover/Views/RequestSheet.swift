import KeyflapApproverCore
import SwiftUI

/// The incoming-request sheet. Shows only the broker's display fields (invariant 5): the
/// site's verified origin, the agent's name, the user's own words, the credential type,
/// and broker-authored lines (time, allow-for window). Approve checks the statement
/// against exactly this, then signs it with the Secure Enclave key (Face ID).
struct RequestSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let item: PendingItem

    @State private var phase: ApprovalPhase = .idle
    @State private var decision: Decision?
    @State private var keepSignedIn = false

    private enum Decision { case approve, deny }

    private var deciding: Bool { decision != nil }
    private var request: PendingRequest { item.request }
    private var ended: Bool { !model.isPending(item) || request.expiresAt <= model.brokerNow(item.broker) }
    private var result: Bool { phase == .approved || phase == .denied }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            ZStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        header
                        addressHoldBanner
                        switch request.kind {
                        case .credential(let display): credential(display)
                        case .pair(let pairRequest): pair(pairRequest)
                        case .unknown: unknown
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 24)
                }
                .safeAreaInset(edge: .bottom, spacing: 0) { actions }
                .accessibilityHidden(result)
                if result {
                    ResultOverlay(approved: phase == .approved)
                        .transition(reduceMotion ? .identity : .opacity)
                }
            }
        }
        .background(Theme.background.ignoresSafeArea())
        .interactiveDismissDisabled(deciding)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: result)
        .sensoryFeedback(.success, trigger: phase) { _, new in new == .approved }
        .sensoryFeedback(.warning, trigger: phase) { _, new in new == .denied }
        .sensoryFeedback(.error, trigger: phase) { _, new in new.isFailure }
    }

    // MARK: Header

    private var header: some View {
        HStack(alignment: .center) {
            switch request.kind {
            case .credential(let d):
                Tag(text: d.action == "register" ? "New passkey" : "Sign-in request")
            case .pair:
                Tag(text: "Add a phone", color: Theme.notice)
            case .unknown:
                Tag(text: "Unknown request", color: Theme.soft)
            }
            Spacer()
            if !ended && !result {
                CountdownRing(
                    expiresAt: request.expiresAt,
                    total: request.expiresAt - request.createdAt,
                    now: { model.brokerNow(item.broker) }
                )
            }
        }
    }

    // MARK: Credential request

    @ViewBuilder
    private func credential(_ d: Display) -> some View {
        let host = Formatting.siteHost(d.verifiedOrigin)
        VStack(alignment: .leading, spacing: 14) {
            SiteMonogram(host: host)
            Text(d.action == "register" ? "Add a passkey for" : "Sign in to")
                .font(Theme.body)
                .foregroundStyle(Theme.soft)
            Text(host)
                .font(Theme.heading(35))
                .lineLimit(2)
                .minimumScaleFactor(0.5)
                .textSelection(.enabled)
                .accessibilityLabel("Site \(host)")
            Label {
                Text(Formatting.clean(d.verifiedOrigin)).font(Theme.data)
            } icon: {
                Image(systemName: "checkmark.seal.fill").foregroundStyle(Theme.approve)
            }
            .foregroundStyle(Theme.soft)
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Verified origin \(d.verifiedOrigin), checked by the broker")
        }

        Card {
            Text("You said")
                .font(Theme.label)
                .foregroundStyle(Theme.soft)
                .textCase(.uppercase)
            Text("“\(Formatting.clean(d.intentText))”")
                .font(Theme.body)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Text("\(Date(timeIntervalSince1970: Double(d.intentAt) / 1000), style: .relative) ago")
                .font(Theme.small)
                .foregroundStyle(Theme.soft)
        }
        .accessibilityElement(children: .combine)

        Card {
            DetailRow(icon: "cpu", label: "Agent", value: Formatting.clean(d.agentName))
            Divider()
            DetailRow(icon: d.credentialType == "passkey" ? "person.badge.key" : "key.horizontal",
                      label: "Credential", value: Formatting.credentialLabel(d.credentialType))
            Divider()
            DetailRow(icon: "clock", label: "Requested",
                      value: Date(timeIntervalSince1970: Double(request.createdAt) / 1000).formatted(date: .omitted, time: .standard))
            Divider()
            DetailRow(icon: "server.rack", label: "Broker", value: item.broker.host)
        }

        if let ms = d.allowForMs {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "clock.arrow.circlepath")
                    .font(Theme.body)
                    .foregroundStyle(Theme.notice)
                    .accessibilityHidden(true)
                Text(sentence(Formatting.allowForText(ms: ms)) + ".")
                    .font(Theme.emphasis)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.notice.opacity(0.12), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .accessibilityElement(children: .combine)
        }

        if let keepSite = d.keepSignedInSite {
            Card {
                Toggle(isOn: $keepSignedIn) {
                    Text(Formatting.keepSignedInText(site: keepSite))
                        .font(Theme.body)
                        .foregroundStyle(Theme.paper)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .tint(Theme.blue)
                .disabled(deciding || ended)
            }
        }

        if !d.extra.isEmpty {
            Label("Update Keyflap to review this request. You can still deny it.",
                  systemImage: "exclamationmark.shield")
                .font(Theme.body)
                .foregroundStyle(Theme.paper)
        }
    }

    // MARK: Pair request

    @ViewBuilder
    private func pair(_ p: PairView) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Image(systemName: p.newDevice == "ios-app" ? "iphone.badge.plus" : "plus.app")
                .font(.system(size: 44))
                .foregroundStyle(Theme.notice)
                .accessibilityHidden(true)
            Text(Formatting.title(for: request))
                .font(Theme.heading(35))
            Text("Someone used a pairing link to add \(p.newDevice == "ios-app" ? "an iPhone with the Keyflap app" : "a phone") as an approver for \(item.broker.host).")
                .font(Theme.body)
                .foregroundStyle(Theme.soft)
                .fixedSize(horizontal: false, vertical: true)
        }
        Card {
            Text("Check code")
                .font(Theme.label)
                .foregroundStyle(Theme.soft)
                .textCase(.uppercase)
            Text(p.check)
                .font(Theme.monospace(28, relativeTo: .largeTitle))
                .minimumScaleFactor(0.5)
                .lineLimit(1)
                .accessibilityLabel("Check code \(p.check.map { String($0) }.joined(separator: " "))")
            Label("Approve only if the new phone shows exactly this code. If you didn't start pairing, deny.",
                  systemImage: "exclamationmark.shield")
                .font(Theme.body)
                .foregroundStyle(Theme.notice)
        }
    }

    private var unknown: some View {
        Text("This version of Keyflap can’t show this request, so it can’t be approved here. Update the app, or deny it.")
            .font(Theme.body)
            .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: Actions

    private var actions: some View {
        VStack(spacing: 10) {
            if ended && !deciding {
                Label("This request has ended: it expired, was withdrawn, or was answered on another phone.",
                      systemImage: "clock.badge.xmark")
                    .font(Theme.body)
                    .foregroundStyle(Theme.soft)
                Button("Close") { dismiss() }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
            } else {
                statusLine
                HStack(spacing: 12) {
                    Button {
                        decide(.deny)
                    } label: {
                        Label("Deny", systemImage: "xmark")
                            .font(Theme.label)
                            .foregroundStyle(Theme.ink)
                            .frame(maxWidth: .infinity, minHeight: 56)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Theme.paper)
                    .disabled(deciding)
                    .accessibilityHint("Refuses this request. No Face ID needed.")

                    if approvable {
                        Button {
                            decide(.approve)
                        } label: {
                            Label("Approve", systemImage: "faceid")
                                .font(Theme.label)
                                .foregroundStyle(Theme.paper)
                                .frame(maxWidth: .infinity, minHeight: 56)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Theme.blue)
                        .disabled(deciding)
                        .accessibilityHint("Approves with \(ApprovalKey.biometryName)")
                    }
                }
                .buttonBorderShape(.roundedRectangle(radius: 16))
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 14)
        .padding(.bottom, 8)
        .background {
            Rectangle().fill(.regularMaterial)
                .overlay(Theme.ink.opacity(0.35))
                .ignoresSafeArea(edges: .bottom)
        }
    }

    private var approvable: Bool {
        switch request.kind {
        case .credential(let display): display.extra.isEmpty
        case .pair: true
        case .unknown: false
        }
    }

    @ViewBuilder
    private var statusLine: some View {
        switch phase {
        case .checking:
            ProgressView("Checking the request…").font(Theme.body)
        case .biometry:
            Label("Confirm with \(ApprovalKey.biometryName)", systemImage: "faceid").font(Theme.body)
        case .sending:
            ProgressView("Sending your approval…").font(Theme.body)
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.triangle.fill")
                .font(Theme.body)
                .foregroundStyle(Theme.paper)
                .fixedSize(horizontal: false, vertical: true)
        default:
            if decision == .deny && !result { ProgressView("Sending your denial…").font(Theme.body) }
        }
    }

    private func decide(_ choice: Decision) {
        guard !deciding, !result, choice == .deny || approvable,
              model.beginReview(of: item) else { return }
        decision = choice
        phase = choice == .approve ? .checking : .idle
        Task {
            defer {
                model.endReview()
                decision = nil
                if result { model.closeReview() }
            }
            if choice == .approve {
                await model.approve(item, keepSignedIn: keepSignedIn) { phase = $0 }
                if case .failed(let message) = phase { phase = .failed("Not approved: \(message)") }
            } else if let message = await model.deny(item) {
                phase = .failed("Not denied: \(message)")
            } else {
                phase = .denied
            }
            if result {
                // Keep the original confirmation visible before returning to the request list.
                try? await Task.sleep(for: .milliseconds(1300))
            }
        }
    }

    @ViewBuilder
    private var addressHoldBanner: some View {
        let st = model.status[item.broker.id]
        if case .addressChanged(let on) = st?.reachability {
            AddressBanner(
                title: "Approval address changed",
                message: Formatting.addressChangedText(on: on),
                inverted: true
            )
        } else if let hold = st?.addressHold {
            AddressBanner(
                title: "Approvals paused",
                message: Formatting.addressUnverifiedText(on: hold.on),
                inverted: false
            )
        }
    }

    private func sentence(_ s: String) -> String {
        s.prefix(1).uppercased() + s.dropFirst()
    }
}

extension ApprovalPhase {
    var isFailure: Bool {
        if case .failed = self { return true }
        return false
    }
}

struct ResultOverlay: View {
    let approved: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: approved ? "checkmark.circle.fill" : "xmark.circle.fill")
                .font(.system(size: 96, weight: .semibold))
                .foregroundStyle(approved ? Theme.paper : Theme.ink, approved ? Theme.blue : Theme.paper)
            Text(approved ? "Approved" : "Denied")
                .font(Theme.heading(30, relativeTo: .title))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.ultraThinMaterial)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isStaticText)
    }
}
