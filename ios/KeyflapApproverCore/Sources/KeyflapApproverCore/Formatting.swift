import Foundation

/// Text the app shows, in the broker's own wording where one exists (render.ts / app.js).
public enum Formatting {
    /// Control characters and bidi controls become U+FFFD, so nothing in the user's words
    /// or an agent name can reorder or hide what the user reads. Same set as the broker's
    /// terminal prompt and phone page.
    public static func clean(_ s: String) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            let v = u.value
            let bad = (v <= 0x08) || (v >= 0x0b && v <= 0x1f) || (v >= 0x7f && v <= 0x9f) || v == 0x061c
                || v == 0x200e || v == 0x200f || (v >= 0x202a && v <= 0x202e) || (v >= 0x2066 && v <= 0x2069)
            out.append(bad ? "\u{FFFD}" : u)
        }
        return String(out)
    }

    public static func credentialLabel(_ type: String) -> String {
        switch type {
        case "passkey": return "Passkey"
        case "password": return "Password"
        case "password+totp": return "Password + one-time code"
        case "totp": return "One-time code"
        default: return "Unknown credential"
        }
    }

    /// The title of a request card.
    public static func title(for request: PendingRequest) -> String {
        switch request.kind {
        case .credential(let d): return d.action == "register" ? "Add a passkey?" : "Sign in?"
        case .pair(let p): return p.newDevice == "ios-app" ? "Add another iPhone?" : "Add another phone?"
        case .unknown: return "Unknown request"
        }
    }

    /// "30 minutes", "2 hours", "1 hour 30 minutes", "45 seconds" (`formatDuration`).
    public static func duration(ms: Int64) -> String {
        func unit(_ n: Int64, _ w: String) -> String { "\(n) \(w)\(n == 1 ? "" : "s")" }
        let s = Int64((Double(ms) / 1000).rounded(.toNearestOrAwayFromZero))
        if s < 60 { return unit(s, "second") }
        let m = Int64((Double(s) / 60).rounded(.toNearestOrAwayFromZero))
        if m < 60 { return unit(m, "minute") }
        let h = m / 60
        let rest = m % 60
        return rest == 0 ? unit(h, "hour") : "\(unit(h, "hour")) \(unit(rest, "minute"))"
    }

    /// The broker-authored allow-for line (`allowForText`).
    public static func allowForText(ms: Int64) -> String {
        "approving also lets this agent sign in here again without asking, for \(duration(ms: ms))"
    }

    /// The host of an origin for the big headline ("github.com"), or the origin itself.
    public static func siteHost(_ origin: String) -> String {
        OriginParts(origin).map { $0.host + ($0.port.map { ":\($0)" } ?? "") } ?? clean(origin)
    }

    /// "1:05" for a countdown.
    public static func countdown(ms: Int64) -> String {
        let s = max(0, Int((Double(ms) / 1000).rounded(.up)))
        return "\(s / 60):\(String(format: "%02d", s % 60))"
    }

    /// Broker-authored "Keep me signed in" label (`app.js`).
    public static func keepSignedInText(site: String) -> String {
        "Keep me signed in on \(clean(site)) (this agent's session is saved across broker restarts)"
    }

    public static func platformWord(_ on: String?) -> String {
        on == "Mac" ? "Mac" : "computer"
    }

    /// Fixed wording when the broker's approval address changed (`app.js`).
    public static func addressChangedText(on: String?) -> String {
        let host = platformWord(on)
        return "The approval address on your \(host) was changed. Don't approve anything until you've checked it at your \(host)."
    }

    /// Fixed wording when the broker cannot verify its approval address (`app.js`).
    public static func addressUnverifiedText(on: String?) -> String {
        "Keyflap can't check the approval address on your \(platformWord(on)) right now. Approvals are off until it can."
    }

    /// Fixed wording for a steel LIVE handoff card (`app.js`).
    public static func handoffCardTitle(host: String) -> String {
        "Human check waiting on \(clean(host)), open live view"
    }

    /// Safe `/handoff?id=<id>` URL for opening the web live view from a paired broker.
    public static func handoffURL(brokerOrigin: String, handoffId: String) -> URL? {
        guard let parts = OriginParts(brokerOrigin), isValidHandoffId(handoffId) else { return nil }
        var components = URLComponents(string: parts.origin)
        components?.path = "/handoff"
        components?.queryItems = [URLQueryItem(name: "id", value: handoffId)]
        return components?.url
    }

    private static func isValidHandoffId(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 64 && id.utf8.allSatisfy { b in
            (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) || b == 0x2d
        }
    }

    /// Format opaque display fields for diagnostic output, not for approval prompts.
    public static func extraLines(_ extra: [String: JSONValue]) -> [String] {
        extra.keys.sorted().map { k in
            let v = extra[k]!
            let text: String
            switch v {
            case .string(let s): text = s
            default: text = CanonicalJSON.encode(v)
            }
            return clean("\(k): \(text)")
        }
    }
}
