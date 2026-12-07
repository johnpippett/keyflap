import KeyflapApproverCore
import SwiftUI

enum Theme {
    static let ink = color(0x0a0b0f)
    static let lifted = color(0x14161d)
    static let rail = color(0x1f222b)
    static let steel = color(0x2c303b)
    static let paper = color(0xf4f5f7)
    static let paperRule = color(0xd6d9e0)
    static let paperMuted = color(0x4b5060)
    static let blue = color(0x1f3bd1)
    static let accent = color(0x7b91ff)
    static let muted = color(0x9ba1b0)
    static let soft = color(0xc4c8d2)
    static let radius: CGFloat = 8

    static func heading(_ size: CGFloat = 42, relativeTo style: Font.TextStyle = .largeTitle) -> Font {
        .custom("BarlowCondensed-ExtraBold", size: size, relativeTo: style)
    }

    static let label = Font.custom("BarlowCondensed-Bold", size: 16, relativeTo: .subheadline)
    static let body = Font.custom("Barlow-Regular", size: 18, relativeTo: .body)
    static let emphasis = Font.custom("Barlow-SemiBold", size: 18, relativeTo: .body)
    static let small = Font.custom("Barlow-Regular", size: 15, relativeTo: .footnote)
    static let data = Font.custom("MartianMonoSemiExpanded-Regular", size: 12, relativeTo: .footnote)

    private static func color(_ hex: UInt32) -> Color {
        Color(red: Double(hex >> 16) / 255, green: Double((hex >> 8) & 255) / 255, blue: Double(hex & 255) / 255)
    }
}

struct PageHeading: View {
    let title: String

    var body: some View {
        Text(title)
            .font(Theme.heading())
            .textCase(.uppercase)
            .foregroundStyle(Theme.paper)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }
}

struct SectionHeader: View {
    let title: String

    var body: some View {
        Text(title)
            .font(Theme.label)
            .textCase(.uppercase)
            .tracking(1.4)
            .foregroundStyle(Theme.soft)
            .accessibilityAddTraits(.isHeader)
    }
}

struct Card<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.lifted, in: RoundedRectangle(cornerRadius: Theme.radius))
            .overlay { RoundedRectangle(cornerRadius: Theme.radius).strokeBorder(Theme.steel) }
    }
}

struct Flap: View {
    let title: String
    let icon: String
    var approved = false

    var body: some View {
        Label(title, systemImage: icon)
            .font(Theme.label)
            .textCase(.uppercase)
            .foregroundStyle(approved ? Theme.paper : Theme.ink)
            .padding(.vertical, 8)
            .padding(.horizontal, 12)
            .background(approved ? Theme.blue : Theme.paper, in: .rect(cornerRadius: 4))
    }
}

struct BoardButton: ButtonStyle {
    var primary = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Theme.label)
            .textCase(.uppercase)
            .tracking(0.8)
            .foregroundStyle(primary ? Theme.paper : Theme.ink)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .frame(minHeight: 44)
            .background(primary ? Theme.blue : Theme.paper, in: .rect(cornerRadius: 4))
            .opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.45)
    }
}

struct Countdown: View {
    let expiresAt: Int64
    let now: () -> Int64

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let left = max(0, expiresAt - now())
            Text(Formatting.countdown(ms: left))
                .font(Theme.data)
                .accessibilityLabel("Expires in \(Int((Double(left) / 1000).rounded(.up))) seconds")
        }
    }
}

extension HistoryEntry.Outcome {
    var icon: String {
        switch self {
        case .approved: "checkmark"
        case .denied: "xmark"
        case .expired: "clock"
        case .failed: "exclamationmark"
        }
    }

    var label: String {
        switch self {
        case .approved: "Approved"
        case .denied: "Denied"
        case .expired: "Ended"
        case .failed: "Failed"
        }
    }
}

struct HistoryRow: View {
    let entry: HistoryEntry

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 12) {
                identity
                Spacer(minLength: 12)
                verdict
            }
            VStack(alignment: .leading, spacing: 8) {
                identity
                verdict
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var identity: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(entry.site.map(Formatting.siteHost) ?? "New phone")
                .font(Theme.emphasis)
                .foregroundStyle(Theme.paper)
            if let agent = entry.agentName, let credential = entry.credentialType {
                Text("\(Formatting.clean(agent)) · \(Formatting.credentialLabel(credential))")
                    .font(Theme.small)
                    .foregroundStyle(Theme.soft)
            }
            Text(entry.at, style: .time).font(Theme.data).foregroundStyle(Theme.muted)
        }
    }

    private var verdict: some View {
        Flap(title: entry.outcome.label, icon: entry.outcome.icon, approved: entry.outcome == .approved)
    }
}
