import KeyflapApproverCore
import SwiftUI

enum Theme {
    static let ink = color(0x0a0b0f)
    static let lifted = color(0x14161d)
    static let rail = color(0x1f222b)
    static let steel = color(0x2c303b)
    static let paper = color(0xf4f5f7)
    static let blue = color(0x1f3bd1)
    static let accent = color(0x7b91ff)
    static let muted = color(0x9ba1b0)
    static let soft = color(0xc4c8d2)
    static let background = ink
    static let card = lifted
    static let approve = accent
    static let deny = paper
    static let notice = soft

    static func heading(_ size: CGFloat = 42, relativeTo style: Font.TextStyle = .largeTitle) -> Font {
        .custom("BarlowCondensed-ExtraBold", size: size, relativeTo: style)
    }

    static let label = Font.custom("BarlowCondensed-Bold", size: 16, relativeTo: .subheadline)
    static let body = Font.custom("Barlow-Regular", size: 18, relativeTo: .body)
    static let emphasis = Font.custom("Barlow-SemiBold", size: 18, relativeTo: .body)
    static let small = Font.custom("Barlow-Regular", size: 15, relativeTo: .footnote)
    static let data = monospace(12, relativeTo: .footnote)

    static func monospace(_ size: CGFloat, relativeTo style: Font.TextStyle) -> Font {
        .custom("MartianMonoSemiExpanded-Regular", size: size, relativeTo: style)
    }

    private static func color(_ hex: UInt32) -> Color {
        Color(red: Double(hex >> 16) / 255, green: Double((hex >> 8) & 255) / 255, blue: Double(hex & 255) / 255)
    }
}

struct Card<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct SiteMonogram: View {
    let host: String
    @ScaledMetric(relativeTo: .largeTitle) private var size: CGFloat = 64

    var body: some View {
        Text(host.isEmpty ? "?" : host.prefix(1).uppercased())
            .font(Theme.heading(size * 0.45))
            .foregroundStyle(Theme.paper)
            .frame(width: size, height: size)
            .background(
                Theme.blue,
                in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
            )
            .accessibilityHidden(true)
    }
}

struct Tag: View {
    let text: String
    var color: Color = Theme.accent

    var body: some View {
        Text(text.uppercased())
            .font(Theme.label)
            .tracking(0.8)
            .foregroundStyle(color)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(color.opacity(0.12), in: Capsule())
    }
}

/// Remaining time as a ring with m:ss, ticking every second against the broker's clock.
struct CountdownRing: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let expiresAt: Int64
    let total: Int64
    let now: () -> Int64

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let left = max(0, expiresAt - now())
            let fraction = total > 0 ? min(1, Double(left) / Double(total)) : 0
            ZStack {
                Circle().stroke(Theme.steel, lineWidth: 4)
                Circle()
                    .trim(from: 0, to: fraction)
                    .stroke(left < 15_000 ? Theme.deny : Theme.accent, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(reduceMotion ? nil : .linear(duration: 1), value: fraction)
                Text(Formatting.countdown(ms: left))
                    .font(Theme.data)
            }
            .frame(width: 52, height: 52)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Expires in \(Int((Double(left) / 1000).rounded(.up))) seconds")
        }
    }
}

struct DetailRow: View {
    let icon: String
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(Theme.soft)
                .frame(width: 22)
                .accessibilityHidden(true)
            Text(label)
                .foregroundStyle(Theme.soft)
            Spacer(minLength: 12)
            Text(value)
                .font(Theme.emphasis)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .font(Theme.body)
        .accessibilityElement(children: .combine)
    }
}

extension HistoryEntry.Outcome {
    var icon: String {
        switch self {
        case .approved: return "checkmark.circle.fill"
        case .denied: return "xmark.circle.fill"
        case .expired: return "clock.badge.xmark"
        case .failed: return "exclamationmark.triangle.fill"
        }
    }

    var color: Color {
        switch self {
        case .approved: return Theme.approve
        case .denied: return Theme.deny
        case .expired: return Theme.soft
        case .failed: return Theme.notice
        }
    }

    var label: String {
        switch self {
        case .approved: return "Approved"
        case .denied: return "Denied"
        case .expired: return "Ended"
        case .failed: return "Failed"
        }
    }
}

struct HistoryRow: View {
    let entry: HistoryEntry

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: entry.outcome.icon)
                .font(.title3)
                .foregroundStyle(entry.outcome.color)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.site.map(Formatting.siteHost) ?? "New phone")
                    .font(Theme.emphasis)
                    .lineLimit(1)
                Text(subtitle)
                    .font(Theme.small)
                    .foregroundStyle(Theme.soft)
                    .lineLimit(1)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text(entry.outcome.label).font(Theme.label).foregroundStyle(entry.outcome.color)
                Text(entry.at, style: .time).font(Theme.small).foregroundStyle(Theme.soft)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var subtitle: String {
        var parts: [String] = []
        if let a = entry.agentName { parts.append(Formatting.clean(a)) }
        if let c = entry.credentialType { parts.append(Formatting.credentialLabel(c)) }
        if entry.site == nil { parts.append("added on another phone's request") }
        return parts.joined(separator: " · ")
    }
}
