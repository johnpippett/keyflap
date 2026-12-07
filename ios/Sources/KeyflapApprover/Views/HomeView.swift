import KeyflapApproverCore
import SwiftUI
import UIKit

struct HomeView: View {
    @EnvironmentObject private var model: AppModel
    @State private var pairing = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 26) {
                statusBoard
                if model.brokers.isEmpty {
                    welcome
                } else {
                    if !model.pending.isEmpty { pendingSection }
                    brokersSection
                    activitySection
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 20)
        }
        .background(Theme.ink.ignoresSafeArea())
        .refreshable { await model.refresh() }
        .navigationTitle("Keyflap")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                HStack(spacing: 9) {
                    if let mark = UIImage(named: "KeyflapMark.png", in: .main, compatibleWith: nil) {
                        Image(uiImage: mark)
                            .renderingMode(.original)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 32, height: 32)
                            .accessibilityHidden(true)
                    }
                    Text("Keyflap").font(Theme.heading(26, relativeTo: .headline)).textCase(.uppercase).tracking(1)
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink { SettingsView() } label: { Image(systemName: "gearshape") }
                    .accessibilityLabel("Settings")
            }
        }
        .sheet(isPresented: $pairing) { PairingView().environmentObject(model) }
    }

    private var status: (title: String, detail: String) {
        if model.brokers.isEmpty { return ("Pair this iPhone", "Review your agents’ sign-ins without giving them a password or key.") }
        let count = model.pending.count
        if count == 1 { return ("One request waiting", "Review it before your agent signs in.") }
        if count > 1 { return ("\(count) requests waiting", "Review each request before its agent signs in.") }
        if model.brokers.contains(where: { if case .offline = model.status[$0.id]?.reachability { true } else { false } }) {
            return ("Broker offline", "Check your connection, then pull down to refresh.")
        }
        return ("No requests waiting", "New sign-in requests appear here while Keyflap is open.")
    }

    private var statusBoard: some View {
        VStack(alignment: .leading, spacing: 10) {
            PageHeading(title: status.title)
            Rectangle().fill(Theme.steel).frame(height: 1)
            Text(status.detail).font(Theme.body).foregroundStyle(Theme.soft)
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.lifted, in: .rect(cornerRadius: Theme.radius))
        .padding(5)
        .background(Theme.steel, in: .rect(cornerRadius: Theme.radius + 3))
    }

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionHeader(title: "On your broker")
            Text("Start Keyflap in phone mode. Then scan the pairing code or paste the pairing link here.")
                .font(Theme.body).foregroundStyle(Theme.soft)
            Text("keyflap approver qr")
                .font(Theme.data).textSelection(.enabled)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.lifted, in: .rect(cornerRadius: 4))
            Button { pairing = true } label: {
                Label("Pair with a broker", systemImage: "qrcode.viewfinder")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(BoardButton(primary: true))
        }
    }

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: "Waiting for you")
            ForEach(model.pending) { item in
                Button { model.show(item) } label: {
                    Card {
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                if case .credential(let display) = item.request.kind {
                                    Text(Formatting.siteHost(display.verifiedOrigin)).font(Theme.emphasis)
                                    Text("\(Formatting.clean(display.agentName)) · \(Formatting.credentialLabel(display.credentialType))")
                                        .font(Theme.small).foregroundStyle(Theme.soft)
                                } else {
                                    Text(Formatting.title(for: item.request)).font(Theme.emphasis)
                                }
                            }
                            Spacer(minLength: 0)
                            Countdown(expiresAt: item.request.expiresAt, now: { model.brokerNow(item.broker) })
                            Image(systemName: "chevron.right").font(.footnote).accessibilityHidden(true)
                        }
                        .foregroundStyle(Theme.paper)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .combine)
                .accessibilityHint("Opens the request for review")
            }
        }
    }

    private var brokersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeader(title: model.brokers.count == 1 ? "Broker" : "Brokers")
            Card(padding: 14) {
                ForEach(model.brokers) { broker in
                    if broker.id != model.brokers.first?.id { Divider() }
                    BrokerRow(broker: broker, status: model.status[broker.id] ?? BrokerStatus())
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
                        .font(Theme.emphasis).frame(minHeight: 44)
                }
            }
            if model.history.isEmpty {
                Text("Approvals and denials made on this iPhone show up here.")
                    .font(Theme.body).foregroundStyle(Theme.soft)
            } else {
                ForEach(model.history.prefix(5)) { entry in
                    HistoryRow(entry: entry)
                    Divider()
                }
            }
        }
    }
}

struct BrokerRow: View {
    let broker: PairedBroker
    let status: BrokerStatus

    private var connection: (icon: String, text: String) {
        switch status.reachability {
        case .unknown: ("ellipsis", "Checking…")
        case .online: ("checkmark", status.apnsRegistered ? "Connected · push on" : "Connected")
        case .offline(let why): ("exclamationmark", why)
        case .unpaired: ("xmark", "No longer paired. Unpair and pair again.")
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Image(systemName: connection.icon)
                .foregroundStyle(Theme.soft)
                .frame(width: 22)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(broker.host).font(Theme.data).foregroundStyle(Theme.paper)
                Text(connection.text).font(Theme.small).foregroundStyle(Theme.soft)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }
}
