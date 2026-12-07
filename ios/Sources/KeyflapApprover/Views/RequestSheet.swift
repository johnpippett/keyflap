import KeyflapApproverCore
import SwiftUI

struct RequestSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityVoiceOverEnabled) private var voiceOver
    let item: PendingItem

    @State private var phase: ApprovalPhase = .idle
    @State private var deciding = false
    @State private var width: CGFloat = 0
    @GestureState private var drag: CGFloat = 0

    private var request: PendingRequest { item.request }
    private var ended: Bool { !model.isPending(item) || request.expiresAt <= model.brokerNow(item.broker) }
    private var next: PendingItem? { model.pending.first { $0.id != item.id } }
    private var result: Bool { phase == .approved || phase == .denied }

    private var approvable: Bool {
        switch request.kind {
        case .credential(let display): display.extra.isEmpty
        case .pair: true
        case .unknown: false
        }
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            ScrollView {
                VStack(spacing: 18) {
                    header
                    stack
                    actions
                }
                .padding(24)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .background(Theme.ink.ignoresSafeArea())
        .interactiveDismissDisabled(deciding)
        .sensoryFeedback(.success, trigger: phase) { _, new in new == .approved }
        .sensoryFeedback(.warning, trigger: phase) { _, new in new == .denied }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            SectionHeader(title: "Review request")
            Spacer(minLength: 8)
            if !deciding {
                Button("Later") { dismiss() }
                    .font(Theme.emphasis)
                    .foregroundStyle(Theme.paper)
                    .frame(minHeight: 44)
                    .accessibilityHint("Closes this request without deciding it")
            }
        }
    }

    private var stack: some View {
        face
            .background(alignment: .bottom) {
                if next != nil && !result {
                    RoundedRectangle(cornerRadius: Theme.radius)
                        .fill(Theme.steel)
                        .padding(.horizontal, 10)
                        .offset(y: 8)
                        .accessibilityHidden(true)
                        .allowsHitTesting(false)
                }
            }
            .padding(.bottom, next != nil && !result ? 8 : 0)
    }

    private var face: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(requestLabel).font(Theme.label).textCase(.uppercase).tracking(1.2)
                Spacer(minLength: 8)
                if !ended && !result {
                    Text(Formatting.countdown(ms: request.expiresAt - model.brokerNow(item.broker)))
                        .font(Theme.data)
                        .accessibilityLabel("Time remaining")
                        .accessibilityValue(Formatting.countdown(ms: request.expiresAt - model.brokerNow(item.broker)))
                }
            }
            .foregroundStyle(Theme.paperMuted)
            rule
            switch request.kind {
            case .credential(let display): credential(display)
            case .pair(let pair): pairing(pair)
            case .unknown:
                Text("This version of Keyflap cannot review this request. Update the app, or deny it.")
                    .font(Theme.body)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundStyle(Theme.ink)
        .background(Theme.paper, in: RoundedRectangle(cornerRadius: Theme.radius))
        .contentShape(Rectangle())
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
        .overlay(alignment: .topTrailing) {
            if !reduceMotion && meetsThreshold(drag) {
                stamp(approved: drag > 0)
                    .padding(12)
                    .accessibilityHidden(true)
                    .allowsHitTesting(false)
            }
        }
        .offset(x: reduceMotion ? 0 : drag)
        .rotationEffect(.degrees(reduceMotion || width == 0 ? 0 : Double(drag / width) * 9))
        .animation(reduceMotion ? nil : .easeOut(duration: 0.18), value: drag == 0)
        .simultaneousGesture(swipe, including: deciding || ended || voiceOver ? .none : .all)
        .accessibilityIdentifier("approval-face")
    }

    private var requestLabel: String {
        switch request.kind {
        case .credential(let display): display.action == "register" ? "New passkey" : "Sign-in request"
        case .pair: "Add a phone"
        case .unknown: "Unknown request"
        }
    }

    private var rule: some View { Rectangle().fill(Theme.paperRule).frame(height: 1) }

    @ViewBuilder
    private func credential(_ display: Display) -> some View {
        let origin = Formatting.clean(display.verifiedOrigin)
        Text(Formatting.siteHost(origin))
            .font(Theme.heading(38))
            .textCase(.uppercase)
            .foregroundStyle(Theme.blue)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
        Text(origin)
            .font(Theme.data)
            .foregroundStyle(Theme.paperMuted)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel("Verified origin: \(origin)")
        rule
        field("You said", value: Formatting.clean(display.intentText), font: Theme.emphasis)
        rule
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 20) {
                field("Agent", value: Formatting.clean(display.agentName))
                Spacer(minLength: 0)
                field("Credential", value: Formatting.credentialLabel(display.credentialType))
            }
            VStack(alignment: .leading, spacing: 10) {
                field("Agent", value: Formatting.clean(display.agentName))
                field("Credential", value: Formatting.credentialLabel(display.credentialType))
            }
        }
        if let ms = display.allowForMs {
            rule
            field("Allow for", value: Formatting.allowForText(ms: ms))
        }
    }

    @ViewBuilder
    private func pairing(_ pair: PairView) -> some View {
        Text("Add another phone?").font(Theme.heading(38)).accessibilityAddTraits(.isHeader)
        Text("Only approve if the phone you're pairing shows exactly this code.").font(Theme.body)
        rule
        field("Check code", value: pair.check, font: Theme.data)
            .accessibilityLabel("Check code \(pair.check.map(String.init).joined(separator: " "))")
        field("Broker", value: Formatting.clean(item.broker.origin), font: Theme.data)
    }

    private func field(_ title: String, value: String, font: Font = Theme.body) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(Theme.label).textCase(.uppercase).tracking(1).foregroundStyle(Theme.paperMuted)
            Text(value).font(font).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var actions: some View {
        if result {
            Flap(title: phase == .approved ? "Approved" : "Denied",
                 icon: phase == .approved ? "checkmark" : "xmark", approved: phase == .approved)
            continueButton
        } else if ended {
            notice("This request has ended. It may have expired or been answered on another phone.")
            continueButton
        } else {
            switch phase {
            case .checking: ProgressView("Checking the request…")
            case .biometry: Label("Confirm with \(ApprovalKey.biometryName)", systemImage: "faceid")
            case .sending: ProgressView("Sending your approval…")
            case .failed(let message): notice(message)
            default: EmptyView()
            }
            if !approvable {
                notice("This version of Keyflap cannot approve this request. Update the app, or deny it.")
            }
            if !voiceOver {
                Text(approvable ? "Swipe right to approve, left to deny" : "Swipe left to deny")
                    .font(Theme.small)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(Theme.soft)
            }
            HStack(alignment: .top, spacing: 32) {
                decisionButton(.deny, title: "Deny", icon: "xmark", hint: "Refuses this request without biometric verification")
                if approvable {
                    decisionButton(.approve, title: "Approve", icon: "checkmark", hint: "Starts approval with \(ApprovalKey.biometryName)")
                }
            }
            .disabled(deciding)
        }
    }

    private var continueButton: some View {
        Button(next == nil ? "Close" : "Next request") {
            if let next, model.isPending(next) { model.show(next) } else { dismiss() }
        }
        .buttonStyle(BoardButton())
    }

    private func notice(_ message: String) -> some View {
        Label(message, systemImage: "exclamationmark")
            .font(Theme.emphasis)
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.paper, in: .rect(cornerRadius: 4))
    }

    private enum Decision { case approve, deny }

    private func decisionButton(_ decision: Decision, title: String, icon: String, hint: String) -> some View {
        Button { decide(decision) } label: {
            VStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(decision == .approve ? Theme.paper : Theme.ink)
                    .frame(width: 58, height: 58)
                    .background(decision == .approve ? Theme.blue : Theme.paper, in: Circle())
                Text(title).font(Theme.label).textCase(.uppercase).foregroundStyle(Theme.paper)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .opacity(deciding ? 0.5 : 1)
        .accessibilityLabel(title)
        .accessibilityHint(hint)
    }

    private func stamp(approved: Bool) -> some View {
        Image(systemName: approved ? "checkmark" : "xmark")
            .font(.title2.weight(.bold))
            .frame(width: 56, height: 56)
            .foregroundStyle(approved ? Theme.paper : Theme.ink)
            .background(approved ? Theme.blue : Theme.paper, in: Circle())
            .overlay { Circle().strokeBorder(approved ? Theme.paper : Theme.ink, lineWidth: 2) }
    }

    private var swipe: some Gesture {
        DragGesture(minimumDistance: 16, coordinateSpace: .global)
            .updating($drag) { value, offset, _ in
                let x = horizontal(value.translation)
                if x <= 0 || approvable { offset = x }
            }
            .onEnded { value in
                let x = horizontal(value.translation)
                if meetsThreshold(x) { decide(x > 0 ? .approve : .deny) }
            }
    }

    private func horizontal(_ distance: CGSize) -> CGFloat {
        abs(distance.width) > abs(distance.height) * 1.5 ? distance.width : 0
    }

    private func meetsThreshold(_ offset: CGFloat) -> Bool {
        width > 0 && abs(offset) >= width * 0.35
    }

    private func decide(_ decision: Decision) {
        guard !deciding, !result, decision == .deny || approvable,
              model.beginReview(of: item) else { return }
        deciding = true
        phase = .checking
        Task {
            defer {
                model.endReview()
                deciding = false
            }
            switch decision {
            case .approve:
                await model.approve(item) { phase = $0 }
                if case .failed(let message) = phase { phase = .failed("Not approved: \(message)") }
            case .deny:
                if let message = await model.deny(item) {
                    phase = .failed("Not denied: \(message)")
                } else {
                    phase = .denied
                }
            }
        }
    }
}
