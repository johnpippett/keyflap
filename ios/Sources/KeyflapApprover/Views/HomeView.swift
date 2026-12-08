import KeyflapApproverCore
import SwiftUI
import UIKit

struct HomeView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.openURL) private var openURL
    @State private var pairing = false

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                StatusHero()
                if model.brokers.isEmpty {
                    WelcomeCard { pairing = true }
                } else {
                    if !addressAlerts.isEmpty { addressBannerSection }
                    if !model.handoffs.isEmpty { handoffsSection }
                    if !model.pending.isEmpty { pendingSection }
                    brokersSection
                    activitySection
                }
            }
            .padding(.horizontal)
            .padding(.bottom, 32)
        }
        .background(Theme.background.ignoresSafeArea())
        .refreshable { await model.refresh() }
        .navigationTitle("Keyflap")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if let mark = UIImage(named: "KeyflapMark.png", in: .main, compatibleWith: nil) {
                    Image(uiImage: mark.withRenderingMode(.alwaysOriginal))
                        .resizable()
                        .scaledToFit()
                        .frame(width: 28, height: 28)
                        .accessibilityHidden(true)
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink {
                    SettingsView()
                } label: {
                    Image(systemName: "gearshape")
                }
                .accessibilityLabel("Settings")
            }
        }
        .sheet(isPresented: $pairing) {
            PairingView()
                .environmentObject(model)
        }
    }

    private enum AddressAlert: Identifiable {
        case changed(broker: PairedBroker, on: String)
        case paused(broker: PairedBroker, hold: AddressHold)

        var id: UUID {
            switch self {
            case .changed(let broker, _): return broker.id
            case .paused(let broker, _): return broker.id
            }
        }
    }

    private var addressAlerts: [AddressAlert] {
        model.brokers.compactMap { b in
            let st = model.status[b.id]
            if case .addressChanged(let on) = st?.reachability {
                return .changed(broker: b, on: on)
            }
            if let hold = st?.addressHold {
                return .paused(broker: b, hold: hold)
            }
            return nil
        }
    }

    private var addressBannerSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(addressAlerts) { alert in
                switch alert {
                case .changed(let broker, let on):
                    AddressBanner(
                        title: model.brokers.count > 1 ? "Approval address changed · \(broker.host)" : "Approval address changed",
                        message: Formatting.addressChangedText(on: on),
                        inverted: true
                    )
                case .paused(let broker, let hold):
                    AddressBanner(
                        title: model.brokers.count > 1 ? "Approvals paused · \(broker.host)" : "Approvals paused",
                        message: Formatting.addressUnverifiedText(on: hold.on),
                        inverted: false
                    )
                }
            }
        }
    }

    private var handoffsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Live checks")
            ForEach(model.handoffs) { item in
                if let url = Formatting.handoffURL(brokerOrigin: item.broker.origin, handoffId: item.handoff.id) {
                    Button { openURL(url) } label: {
                        HandoffCard(item: item, showBroker: model.brokers.count > 1)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Waiting for you")
            ForEach(model.pending) { item in
                Button { model.show(item) } label: { PendingCard(item: item) }
                    .buttonStyle(.plain)
            }
        }
    }

    private var brokersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: model.brokers.count == 1 ? "Broker" : "Brokers")
            Card(padding: 0) {
                ForEach(Array(model.brokers.enumerated()), id: \.element.id) { index, b in
                    if index > 0 { Divider().padding(.leading, 56) }
                    BrokerRow(broker: b, status: model.status[b.id] ?? BrokerStatus())
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                }
            }
        }
    }

    private var activitySection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionHeader(title: "Recent activity")
                Spacer()
                if !model.history.isEmpty {
                    NavigationLink("See all") { HistoryView() }
                        .font(.subheadline.weight(.medium))
                }
            }
            if model.history.isEmpty {
                Card {
                    Label("Approvals and denials made on this iPhone show up here.", systemImage: "clock")
                        .font(Theme.body)
                        .foregroundStyle(Theme.soft)
                }
            } else {
                Card(padding: 0) {
                    ForEach(Array(model.history.prefix(5).enumerated()), id: \.element.id) { index, e in
                        if index > 0 { Divider().padding(.leading, 56) }
                        HistoryRow(entry: e)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                    }
                }
            }
        }
    }
}

struct SectionHeader: View {
    let title: String

    var body: some View {
        Text(title)
            .font(Theme.emphasis)
            .foregroundStyle(Theme.soft)
            .accessibilityAddTraits(.isHeader)
    }
}

/// The calm top of the home screen: a shield and one line of status.
struct StatusHero: View {
    @EnvironmentObject private var model: AppModel
    @ScaledMetric(relativeTo: .largeTitle) private var size: CGFloat = 76

    private var line: (String, String, String, Color) {
        if model.brokers.isEmpty {
            return ("Not paired yet", "Pair this iPhone with your Keyflap broker to approve sign-ins.", "checkmark.shield.fill", Theme.accent)
        }
        for b in model.brokers {
            if case .addressChanged(let on) = model.status[b.id]?.reachability {
                return ("Approval address changed", Formatting.addressChangedText(on: on), "exclamationmark.shield.fill", Theme.paper)
            }
        }
        for b in model.brokers {
            if let hold = model.status[b.id]?.addressHold {
                return ("Approvals paused", Formatting.addressUnverifiedText(on: hold.on), "exclamationmark.shield", Theme.soft)
            }
        }
        let n = model.pending.count
        if n > 0 {
            return (n == 1 ? "1 request waiting" : "\(n) requests waiting", "Review it before your agent signs in.", "bell.badge.fill", Theme.accent)
        }
        if !model.handoffs.isEmpty {
            return ("Human check waiting", "Open the live view in Safari to complete the check.", "rectangle.and.hand.point.up.left.filled", Theme.paper)
        }
        let offline = model.brokers.filter {
            if case .offline = model.status[$0.id]?.reachability { return true }
            return false
        }
        if !offline.isEmpty {
            return ("Can't reach \(offline.count == 1 ? offline[0].host : "\(offline.count) brokers")", "Pull down to try again.", "wifi.exclamationmark", Theme.soft)
        }
        return ("All quiet", "Nothing is waiting. Requests appear here the moment an agent needs to sign in.", "checkmark.shield.fill", Theme.accent)
    }

    var body: some View {
        let state = line
        VStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(Theme.rail)
                Image(systemName: state.2)
                    .font(.system(size: size * 0.42, weight: .semibold))
                    .foregroundStyle(state.3)
            }
            .frame(width: size, height: size)
            .accessibilityHidden(true)
            Text(state.0)
                .font(Theme.heading(25, relativeTo: .title2))
            Text(state.1)
                .font(Theme.body)
                .foregroundStyle(Theme.soft)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 8)
        .accessibilityElement(children: .combine)
    }
}

/// Steel-framed LIVE handoff card (zero blue; opens `/handoff` in Safari).
struct HandoffCard: View {
    let item: HandoffItem
    var showBroker = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center) {
                LiveFlapTag()
                Spacer()
                Image(systemName: "arrow.up.right.square")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Theme.soft)
                    .accessibilityHidden(true)
            }
            Text(Formatting.handoffCardTitle(host: item.handoff.host).uppercased())
                .font(Theme.heading(20, relativeTo: .headline))
                .foregroundStyle(Theme.paper)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
            Text(subtitle)
                .font(Theme.small)
                .foregroundStyle(Theme.muted)
                .lineLimit(1)
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Theme.steel, lineWidth: 2)
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the live view in Safari to complete the human check")
    }

    private var subtitle: String {
        let base = "Agent: \(Formatting.clean(item.handoff.agentName))"
        return showBroker ? "\(base) · \(item.broker.host)" : base
    }
}

struct LiveFlapTag: View {
    var body: some View {
        Text("LIVE")
            .font(Theme.label)
            .tracking(1.6)
            .foregroundStyle(Theme.ink)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                VStack(spacing: 0) {
                    Theme.paper
                    Theme.paper.opacity(0.92)
                },
                in: RoundedRectangle(cornerRadius: 3, style: .continuous)
            )
            .overlay {
                Rectangle()
                    .fill(Theme.ink.opacity(0.18))
                    .frame(height: 1)
            }
    }
}

/// Keyflap-branded address-hold / address-changed banner (no red).
struct AddressBanner: View {
    let title: String
    let message: String
    let inverted: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: inverted ? "exclamationmark.shield.fill" : "exclamationmark.shield")
                .font(Theme.emphasis)
                .foregroundStyle(inverted ? Theme.ink : Theme.paper)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title.uppercased())
                    .font(Theme.label)
                    .tracking(1.0)
                    .foregroundStyle(inverted ? Theme.ink : Theme.paper)
                Text(message)
                    .font(Theme.body)
                    .foregroundStyle(inverted ? Theme.ink : Theme.soft)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            inverted ? Theme.paper : Theme.card,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(inverted ? Theme.ink : Theme.steel, lineWidth: 2)
        }
        .accessibilityElement(children: .combine)
    }
}

struct WelcomeCard: View {
    let pair: () -> Void

    var body: some View {
        Card(padding: 20) {
            Text("How it works")
                .font(Theme.emphasis)
            Step(n: 1, text: "On the broker machine, start the daemon with `--approver phone`. It prints a pairing QR code.")
            Step(n: 2, text: "Scan it here. This iPhone makes an approval key in its Secure Enclave, protected by \(ApprovalKey.biometryName).")
            Step(n: 3, text: "When an agent needs to sign in, you see the site, the agent and your own words, and approve with \(ApprovalKey.biometryName).")
            Button(action: pair) {
                Label("Pair with a broker", systemImage: "qrcode.viewfinder")
                    .font(Theme.label)
                    .foregroundStyle(Theme.paper)
                    .frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(.borderedProminent)
            .tint(Theme.blue)
            .buttonBorderShape(.roundedRectangle(radius: 14))
            .padding(.top, 4)
        }
    }

    struct Step: View {
        let n: Int
        let text: LocalizedStringKey

        var body: some View {
            HStack(alignment: .top, spacing: 12) {
                Text("\(n)")
                    .font(Theme.label)
                    .foregroundStyle(Theme.paper)
                    .frame(width: 24, height: 24)
                    .background(Theme.blue, in: Circle())
                    .accessibilityHidden(true)
                Text(text)
                    .font(Theme.body)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct PendingCard: View {
    @EnvironmentObject private var model: AppModel
    let item: PendingItem

    var body: some View {
        Card {
            HStack(spacing: 14) {
                switch item.request.kind {
                case .credential(let d):
                    SiteMonogram(host: Formatting.siteHost(d.verifiedOrigin))
                        .scaleEffect(0.75)
                        .frame(width: 48, height: 48)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(Formatting.siteHost(d.verifiedOrigin))
                            .font(Theme.emphasis)
                            .lineLimit(1)
                        Text("\(Formatting.clean(d.agentName)) · \(Formatting.credentialLabel(d.credentialType))")
                            .font(Theme.body)
                            .foregroundStyle(Theme.soft)
                            .lineLimit(1)
                    }
                case .pair:
                    Image(systemName: "iphone.badge.plus")
                        .font(.title)
                        .foregroundStyle(Theme.accent)
                        .frame(width: 48, height: 48)
                    Text("Add another phone?").font(Theme.emphasis)
                case .unknown:
                    Image(systemName: "questionmark.circle").font(.title).frame(width: 48, height: 48)
                    Text("Unknown request").font(Theme.emphasis)
                }
                Spacer()
                CountdownRing(
                    expiresAt: item.request.expiresAt,
                    total: item.request.expiresAt - item.request.createdAt,
                    now: { model.brokerNow(item.broker) }
                )
                .scaleEffect(0.8)
            }
        }
        .overlay {
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(Theme.accent.opacity(0.35), lineWidth: 1)
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the request to approve or deny")
    }
}

struct BrokerRow: View {
    let broker: PairedBroker
    let status: BrokerStatus

    private var dot: (Color, String) {
        switch status.reachability {
        case .unknown: return (Theme.muted, "Checking…")
        case .online:
            if status.addressHold != nil {
                return (Theme.notice, "Paused · address unverified")
            }
            return (Theme.approve, status.apnsRegistered ? "Connected · push on" : "Connected")
        case .offline(let why): return (Theme.notice, why)
        case .unpaired: return (Theme.deny, "No longer paired. Unpair and pair again.")
        case .addressChanged(let on): return (Theme.paper, Formatting.addressChangedText(on: on))
        }
    }

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "server.rack")
                .font(.title3)
                .foregroundStyle(Theme.accent)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(broker.host).font(Theme.emphasis).lineLimit(1)
                HStack(spacing: 6) {
                    Circle().fill(dot.0).frame(width: 8, height: 8).accessibilityHidden(true)
                    Text(dot.1).font(Theme.small).foregroundStyle(Theme.soft).lineLimit(2)
                }
            }
            Spacer()
        }
        .accessibilityElement(children: .combine)
    }
}

/// Steel-framed LIVE handoff card (zero blue; opens `/handoff` in Safari).
struct HandoffCard: View {
    let item: HandoffItem
    var showBroker = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center) {
                LiveFlapTag()
                Spacer()
                Image(systemName: "arrow.up.right.square")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Theme.soft)
                    .accessibilityHidden(true)
            }
            Text(Formatting.handoffCardTitle(host: item.handoff.host).uppercased())
                .font(Theme.heading(20, relativeTo: .headline))
                .foregroundStyle(Theme.paper)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
            Text(subtitle)
                .font(Theme.small)
                .foregroundStyle(Theme.muted)
                .lineLimit(1)
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Theme.steel, lineWidth: 2)
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the live view in Safari to complete the human check")
    }

    private var subtitle: String {
        let base = "Agent: \(Formatting.clean(item.handoff.agentName))"
        return showBroker ? "\(base) · \(item.broker.host)" : base
    }
}

struct LiveFlapTag: View {
    var body: some View {
        Text("LIVE")
            .font(Theme.label)
            .tracking(1.6)
            .foregroundStyle(Theme.ink)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                VStack(spacing: 0) {
                    Theme.paper
                    Theme.paper.opacity(0.92)
                },
                in: RoundedRectangle(cornerRadius: 3, style: .continuous)
            )
            .overlay {
                Rectangle()
                    .fill(Theme.ink.opacity(0.18))
                    .frame(height: 1)
            }
    }
}

/// Keyflap-branded address-hold / address-changed banner (no red).
struct AddressBanner: View {
    let title: String
    let message: String
    let inverted: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: inverted ? "exclamationmark.shield.fill" : "exclamationmark.shield")
                .font(Theme.emphasis)
                .foregroundStyle(inverted ? Theme.ink : Theme.paper)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title.uppercased())
                    .font(Theme.label)
                    .tracking(1.0)
                    .foregroundStyle(inverted ? Theme.ink : Theme.paper)
                Text(message)
                    .font(Theme.body)
                    .foregroundStyle(inverted ? Theme.ink : Theme.soft)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            inverted ? Theme.paper : Theme.card,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(inverted ? Theme.ink : Theme.steel, lineWidth: 2)
        }
        .accessibilityElement(children: .combine)
    }
}
