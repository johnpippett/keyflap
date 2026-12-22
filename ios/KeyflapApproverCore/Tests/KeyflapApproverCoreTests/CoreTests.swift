import Foundation
import XCTest
@testable import KeyflapApproverCore

final class PrimitivesTests: XCTestCase {
    func testSHA256KnownAnswers() {
        XCTAssertEqual(SHA256Digest.hash("").hexString, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(SHA256Digest.hash("abc").hexString, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(
            SHA256Digest.hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hexString,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        )
        XCTAssertEqual(
            SHA256Digest.hash(String(repeating: "a", count: 1000)).hexString,
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        )
    }

    func testBase64URL() {
        XCTAssertEqual(Base64URL.encode(Data([0xfb, 0xff, 0xfe])), "-__-")
        XCTAssertEqual(Base64URL.decode("-__-"), Data([0xfb, 0xff, 0xfe]))
        XCTAssertNil(Base64URL.decode("ab=="))
        XCTAssertNil(Base64URL.decode("a+b/"))
        XCTAssertNil(Base64URL.decode("abcde"))
    }

    func testJSONParserIsStrict() {
        for bad in [
            #"{"a":1,"a":2}"#, #"{"a":1.5}"#, #"{"a":1e3}"#, #"{"a":01}"#, #"{"a":9007199254740992}"#,
            #"{"a":"\ud800"}"#, "{\"a\":\"x\u{01}\"}", #"{"a":1} x"#, #"{"a":}"#, #"[1,]"#, #"{"a":tru}"#,
            String(repeating: "[", count: 40) + String(repeating: "]", count: 40),
        ] {
            XCTAssertThrowsError(try JSONParser.parse(bad), bad)
        }
        XCTAssertEqual(try JSONParser.parse(#" {"a" : [1, -2, true, null, "é😀\/"]} "#), .object([
            "a": .array([.int(1), .int(-2), .bool(true), .null, .string("é😀/")]),
        ]))
    }

    func testCanonicalQuotingFollowsJSONStringify() {
        XCTAssertEqual(CanonicalJSON.quote("a\"b\\c/d"), #""a\"b\\c/d""#)
        XCTAssertEqual(CanonicalJSON.quote("\u{08}\u{0c}\n\r\t\u{01}\u{1f}\u{7f}"), "\"\\b\\f\\n\\r\\t\\u0001\\u001f\u{7f}\"")
        XCTAssertEqual(CanonicalJSON.quote("é😀\u{2028}"), "\"é😀\u{2028}\"")
        // JavaScript sorts keys by UTF-16 code units: U+1F600 (D83D…) before U+FFFF.
        XCTAssertEqual(
            CanonicalJSON.encode(.object(["\u{FFFF}": .int(1), "😀": .int(2), "b": .int(3), "B": .int(4)])),
            "{\"B\":4,\"b\":3,\"😀\":2,\"\u{FFFF}\":1}"
        )
    }
}

final class StatementCheckTests: XCTestCase {
    let origin = "https://broker.tail1234.ts.net:8766"
    let now: Int64 = 1_760_300_010_000

    func display(
        type: String = "passkey", action: String = "sign-in", allowForMs: Int64? = nil,
        keepSignedInSite: String? = nil, site: String = "https://github.com"
    ) -> Display {
        Display(intentText: "sign in to github", intentAt: 1, verifiedOrigin: site, agentName: "claude",
                credentialType: type, action: action, allowForMs: allowForMs, keepSignedInSite: keepSignedInSite)
    }

    func request(_ d: Display, id: String = "r1") -> PendingRequest {
        PendingRequest(id: id, createdAt: now - 1000, expiresAt: now + 100_000, kind: .credential(d))
    }

    func statement(_ over: [String: JSONValue] = [:], drop: [String] = []) throws -> ApprovalStatement {
        var o: [String: JSONValue] = [
            "v": .int(1), "requestId": .string("r1"), "kind": .string("webauthn.get"),
            "verifiedOrigin": .string("https://github.com"), "rpId": .string("github.com"),
            "credentialId": .string("cred"), "intentHash": .string("aW50"), "clientDataHash": .string("Y2Q"),
            "userVerified": .bool(true), "issuedAt": .int(now - 500), "expiresAt": .int(now + 59_500),
        ]
        for (k, v) in over { o[k] = v }
        for k in drop { o.removeValue(forKey: k) }
        return try ApprovalStatement(json: .object(o))
    }

    func check(_ s: ApprovalStatement, _ r: PendingRequest, descriptor: String? = nil, keepSignedIn: Bool = false) throws {
        try StatementCheck.verify(s, for: r, descriptor: descriptor, brokerOrigin: origin, now: now, keepSignedIn: keepSignedIn)
    }

    func testAcceptsWhatWasShown() throws {
        try check(try statement(), request(display()))
        try check(try statement(["kind": .string("webauthn.create"), "credentialId": .null]), request(display(action: "register")))
        try check(try statement(["rpId": .string("github.com"), "verifiedOrigin": .string("https://login.github.com")]),
                  request(display(site: "https://login.github.com")))
        let scope = ApproverEncoding.sha256B64url("aab-fill-v1\npassword,totp")
        try check(try statement(["kind": .string("fill"), "clientDataHash": .string(scope)]), request(display(type: "password+totp")))
        try check(try statement(["strong": .bool(true)]), request(display()))
    }

    func testRefusesMismatches() throws {
        let r = request(display())
        let cases: [(String, ApprovalStatement, PendingRequest)] = [
            ("other site", try statement(["verifiedOrigin": .string("https://evil.com"), "rpId": .string("evil.com")]), r),
            ("rpId not covering the site", try statement(["rpId": .string("hub.com")]), r),
            ("other request", try statement(["requestId": .string("r2")]), r),
            ("no UV", try statement(["userVerified": .bool(false)]), r),
            ("registration shown as sign-in", try statement(["kind": .string("webauthn.create"), "credentialId": .null]), r),
            ("fill shown as passkey", try statement(["kind": .string("fill")]), r),
            ("wrong fill scope", try statement(["kind": .string("fill"), "clientDataHash": .string(ApproverEncoding.sha256B64url("aab-fill-v1\npassword,totp"))]), request(display(type: "password"))),
            ("approver.add for a sign-in", try statement(["kind": .string("approver.add")]), r),
            ("expired", try statement(["issuedAt": .int(now - 70_000), "expiresAt": .int(now - 10_000)]), r),
            ("issued in the future", try statement(["issuedAt": .int(now + 40_000), "expiresAt": .int(now + 90_000)]), r),
            ("lifetime over 5 minutes", try statement(["expiresAt": .int(now + 400_000)]), r),
            ("strong lifetime over 60 s", try statement(["strong": .bool(true), "expiresAt": .int(now + 61_000)]), r),
            ("grant not shown", try statement(["grant": .object(["agentId": .string("a"), "until": .int(now + 1_000_000)])]), r),
            ("grant shown but not signed", try statement(), request(display(allowForMs: 1_800_000))),
            ("grant window differs", try statement(["grant": .object(["agentId": .string("a"), "until": .int(now - 500 + 3_600_000)])]), request(display(allowForMs: 1_800_000))),
            ("grant on a strong statement", try statement(["strong": .bool(true), "grant": .object(["agentId": .string("a"), "until": .int(now - 500 + 1_800_000)])]), request(display(allowForMs: 1_800_000))),
        ]
        for (name, s, req) in cases {
            XCTAssertThrowsError(try check(s, req), name)
        }
        // A matching grant passes.
        try check(try statement(["grant": .object(["agentId": .string("a"), "until": .int(now - 500 + 1_800_000)])]),
                  request(display(allowForMs: 1_800_000)))
    }

    func testRefusesApprovalWhenTheDisplayHasAnUnreviewedTerm() throws {
        let shown = Display(intentText: "sign in to github", intentAt: now - 1_000,
                            verifiedOrigin: "https://github.com", agentName: "claude",
                            credentialType: "passkey", action: "sign-in",
                            extra: ["futureTerm": .string("yes")])
        let approval = try statement()
        XCTAssertThrowsError(try check(approval, request(shown))) {
            XCTAssertEqual($0 as? StatementError, .unknownField("display"))
        }
    }

    func testKeepSignedInMustMatchOfferAndUserChoice() throws {
        let offered = request(display(keepSignedInSite: "bank.example", site: "https://login.bank.example"))
        let unoffered = request(display(site: "https://login.bank.example"))
        let keepStatement = try statement([
            "verifiedOrigin": .string("https://login.bank.example"),
            "rpId": .string("bank.example"),
            "strong": .bool(true),
            "keepSignedIn": .object(["site": .string("bank.example")]),
        ])
        // Matching offer + user ticked + strong statement passes.
        try check(keepStatement, offered, keepSignedIn: true)
        // Unticked user choice refuses a statement carrying keepSignedIn.
        XCTAssertThrowsError(try check(keepStatement, offered, keepSignedIn: false)) {
            XCTAssertEqual($0 as? StatementError, .mismatch("keep me signed in"))
        }
        // Ticked user choice refuses a statement missing keepSignedIn, unoffered site, mismatched site, or non-strong.
        let plainStrong = try statement([
            "verifiedOrigin": .string("https://login.bank.example"),
            "rpId": .string("bank.example"),
            "strong": .bool(true),
        ])
        XCTAssertThrowsError(try check(plainStrong, offered, keepSignedIn: true))
        XCTAssertThrowsError(try check(keepStatement, unoffered, keepSignedIn: true))
        let wrongSite = try statement([
            "verifiedOrigin": .string("https://login.bank.example"),
            "rpId": .string("bank.example"),
            "strong": .bool(true),
            "keepSignedIn": .object(["site": .string("other.example")]),
        ])
        XCTAssertThrowsError(try check(wrongSite, offered, keepSignedIn: true))
        let nonStrong = try statement([
            "verifiedOrigin": .string("https://login.bank.example"),
            "rpId": .string("bank.example"),
            "keepSignedIn": .object(["site": .string("bank.example")]),
        ])
        XCTAssertThrowsError(try check(nonStrong, offered, keepSignedIn: true))
    }

    func testRefusesStatementsWithUnknownTerms() {
        XCTAssertThrowsError(try statement(["scope": .string("everything")])) { e in
            XCTAssertEqual(e as? StatementError, .unknownField("scope"))
        }
        XCTAssertThrowsError(try statement(["keepSignedIn": .object(["site": .string("bank.example"), "x": .int(1)])]))
        XCTAssertThrowsError(try statement(["keepSignedIn": .string("bank.example")]))
        XCTAssertThrowsError(try statement(["strong": .bool(false)]))
        XCTAssertThrowsError(try statement(["grant": .object(["agentId": .string("a"), "until": .int(1), "x": .int(1)])]))
        XCTAssertThrowsError(try statement(["v": .int(2)]))
        XCTAssertThrowsError(try statement(drop: ["rpId"]))
    }

    func testPairRequestNeedsTheDescriptorAndCheckCode() throws {
        let descriptor = ApproverEncoding.nativeApproverDescriptor(keyId: "kid", x: "xx", y: "yy", origin: origin)
        let code = ApproverEncoding.checkCode(descriptor: descriptor)
        let r = PendingRequest(id: "r1", createdAt: now, expiresAt: now + 100_000,
                               kind: .pair(PairView(requestedAt: now, check: code, newDevice: "ios-app")))
        let hash = ApproverEncoding.sha256B64url(descriptor)
        let good = try statement(["kind": .string("approver.add"), "verifiedOrigin": .string(origin),
                                  "rpId": .string("broker.tail1234.ts.net"), "credentialId": .string("kid"),
                                  "clientDataHash": .string(hash), "intentHash": .string(hash)])
        try check(good, r, descriptor: descriptor)
        XCTAssertThrowsError(try check(good, r))
        let other = ApproverEncoding.nativeApproverDescriptor(keyId: "kid", x: "xx", y: "zz", origin: origin)
        XCTAssertThrowsError(try check(good, r, descriptor: other))
        let wrongCheck = PendingRequest(id: "r1", createdAt: now, expiresAt: now + 100_000,
                                        kind: .pair(PairView(requestedAt: now, check: "0000-0000-0000", newDevice: "ios-app")))
        XCTAssertThrowsError(try check(good, wrongCheck, descriptor: descriptor))
        XCTAssertThrowsError(try check(try statement(["kind": .string("approver.add"), "verifiedOrigin": .string(origin),
                                                      "credentialId": .string("other"), "clientDataHash": .string(hash)]),
                                       r, descriptor: descriptor))

        // Finding 8: .pair parity (!s.strong, s.rpId == brokerOrigin host, descriptor device type).
        XCTAssertThrowsError(try check(try statement([
            "kind": .string("approver.add"), "verifiedOrigin": .string(origin),
            "rpId": .string("broker.tail1234.ts.net"), "credentialId": .string("kid"),
            "clientDataHash": .string(hash), "intentHash": .string(hash), "strong": .bool(true),
        ]), r, descriptor: descriptor)) { error in
            XCTAssertEqual(error as? StatementError, .mismatch("kind"))
        }
        XCTAssertThrowsError(try check(try statement([
            "kind": .string("approver.add"), "verifiedOrigin": .string(origin),
            "rpId": .string("other.tail1234.ts.net"), "credentialId": .string("kid"),
            "clientDataHash": .string(hash), "intentHash": .string(hash),
        ]), r, descriptor: descriptor)) { error in
            XCTAssertEqual(error as? StatementError, .mismatch("new phone's key"))
        }
        let passkeyDesc = "aab-approver-add-v1\n" + CanonicalJSON.encode(.object([
            "credentialId": .string("kid"), "origin": .string(origin),
            "rpId": .string("broker.tail1234.ts.net"), "x": .string("xx"), "y": .string("yy"),
        ]))
        let passkeyHash = ApproverEncoding.sha256B64url(passkeyDesc)
        let passkeyPairReq = PendingRequest(id: "r1", createdAt: now, expiresAt: now + 100_000,
                                            kind: .pair(PairView(requestedAt: now,
                                                                 check: ApproverEncoding.checkCode(descriptor: passkeyDesc),
                                                                 newDevice: "ios-app")))
        let passkeyPairStmt = try statement([
            "kind": .string("approver.add"), "verifiedOrigin": .string(origin),
            "rpId": .string("broker.tail1234.ts.net"), "credentialId": .string("kid"),
            "clientDataHash": .string(passkeyHash), "intentHash": .string(passkeyHash),
        ])
        XCTAssertThrowsError(try check(passkeyPairStmt, passkeyPairReq, descriptor: passkeyDesc))
    }

    func testFinding4EnforcesHttpsOrLocalhostOnVerifiedOrigin() throws {
        for badOrigin in ["http://github.com", "http://login.github.com:8080", "ftp://github.com"] {
            let r = request(display(site: badOrigin))
            let s = try statement(["verifiedOrigin": .string(badOrigin)])
            XCTAssertThrowsError(try check(s, r), badOrigin) { error in
                XCTAssertEqual(error as? StatementError, .mismatch("site"))
            }
        }
        let localOrigin = "http://rp.localhost:3000"
        try check(
            try statement(["verifiedOrigin": .string(localOrigin), "rpId": .string("rp.localhost")]),
            request(display(site: localOrigin))
        )

        let badBroker = "http://approver.example.net:8766"
        let badDesc = ApproverEncoding.nativeApproverDescriptor(keyId: "kid", x: "xx", y: "yy", origin: badBroker)
        let badHash = ApproverEncoding.sha256B64url(badDesc)
        let badPairReq = PendingRequest(id: "r1", createdAt: now, expiresAt: now + 100_000,
                                        kind: .pair(PairView(requestedAt: now,
                                                             check: ApproverEncoding.checkCode(descriptor: badDesc),
                                                             newDevice: "ios-app")))
        let badPairStmt = try statement([
            "kind": .string("approver.add"), "verifiedOrigin": .string(badBroker),
            "rpId": .string("approver.example.net"), "credentialId": .string("kid"),
            "clientDataHash": .string(badHash), "intentHash": .string(badHash),
        ])
        XCTAssertThrowsError(try StatementCheck.verify(badPairStmt, for: badPairReq, descriptor: badDesc, brokerOrigin: badBroker, now: now))

        let localBroker = "http://approver.localhost:8766"
        let localDesc = ApproverEncoding.nativeApproverDescriptor(keyId: "kid", x: "xx", y: "yy", origin: localBroker)
        let localHash = ApproverEncoding.sha256B64url(localDesc)
        let localPairReq = PendingRequest(id: "r1", createdAt: now, expiresAt: now + 100_000,
                                          kind: .pair(PairView(requestedAt: now,
                                                               check: ApproverEncoding.checkCode(descriptor: localDesc),
                                                               newDevice: "ios-app")))
        let localPairStmt = try statement([
            "kind": .string("approver.add"), "verifiedOrigin": .string(localBroker),
            "rpId": .string("approver.localhost"), "credentialId": .string("kid"),
            "clientDataHash": .string(localHash), "intentHash": .string(localHash),
        ])
        try StatementCheck.verify(localPairStmt, for: localPairReq, descriptor: localDesc, brokerOrigin: localBroker, now: now)
    }

    func testHostWithinRpId() {
        XCTAssertTrue(StatementCheck.host("github.com", isWithin: "github.com"))
        XCTAssertTrue(StatementCheck.host("a.github.com", isWithin: "github.com"))
        XCTAssertFalse(StatementCheck.host("notgithub.com", isWithin: "github.com"))
        XCTAssertFalse(StatementCheck.host("github.com", isWithin: ""))
        XCTAssertFalse(StatementCheck.host("github.com", isWithin: "GitHub.com"))
    }
}

final class PairingAndFormattingTests: XCTestCase {
    func testPairingLink() throws {
        let code = String(repeating: "A", count: 42) + "_"
        let l = try PairingLink.parse(" https://Broker.Tail1234.ts.net:8766/pair#\(code) \n")
        XCTAssertEqual(l, PairingLink(origin: "https://broker.tail1234.ts.net:8766", code: code))
        XCTAssertEqual(try PairingLink.parse("https://b.example:443/pair#\(code)").origin, "https://b.example")
        XCTAssertThrowsError(try PairingLink.parse("http://b.example/pair#\(code)")) { XCTAssertEqual($0 as? PairingLink.ParseError, .notHTTPS) }
        XCTAssertEqual(try PairingLink.parse("http://approver.localhost:9/pair#\(code)", allowInsecureLocalhost: true).origin, "http://approver.localhost:9")
        XCTAssertThrowsError(try PairingLink.parse("https://b.example/other#\(code)"))
        XCTAssertThrowsError(try PairingLink.parse("https://b.example/pair?x=1#\(code)"))
        XCTAssertThrowsError(try PairingLink.parse("https://u:p@b.example/pair#\(code)"))
        XCTAssertThrowsError(try PairingLink.parse("https://b.example/pair#short"))
        XCTAssertThrowsError(try PairingLink.parse("https://b.example/pair#\(String(repeating: "A", count: 42))+"))
        XCTAssertThrowsError(try PairingLink.parse("https://bröker.example/pair#\(code)"))
        XCTAssertThrowsError(try PairingLink.parse("not a link"))
    }

    func testFormattingMatchesTheBrokerWording() {
        XCTAssertEqual(Formatting.duration(ms: 45_000), "45 seconds")
        XCTAssertEqual(Formatting.duration(ms: 1_000), "1 second")
        XCTAssertEqual(Formatting.duration(ms: 30 * 60_000), "30 minutes")
        XCTAssertEqual(Formatting.duration(ms: 60 * 60_000), "1 hour")
        XCTAssertEqual(Formatting.duration(ms: 90 * 60_000), "1 hour 30 minutes")
        XCTAssertEqual(Formatting.duration(ms: 12 * 60 * 60_000), "12 hours")
        XCTAssertEqual(Formatting.allowForText(ms: 30 * 60_000),
                       "approving also lets this agent sign in here again without asking, for 30 minutes")
        XCTAssertEqual(Formatting.clean("a\u{202E}b\u{1b}[31mc\nd\u{2066}"), "a\u{FFFD}b\u{FFFD}[31mc\nd\u{FFFD}")
        XCTAssertEqual(Formatting.clean("a\u{2028}b\u{2029}c"), "a\u{FFFD}b\u{FFFD}c")
        XCTAssertEqual(Formatting.siteHost("https://GitHub.com"), "github.com")
        XCTAssertEqual(Formatting.siteHost("http://rp.localhost:3000"), "rp.localhost:3000")
        XCTAssertEqual(Formatting.countdown(ms: 65_000), "1:05")
        XCTAssertEqual(Formatting.countdown(ms: -5), "0:00")
        XCTAssertEqual(Formatting.extraLines(["zeta": .int(3), "alpha": .string("x\u{202E}y")]), ["alpha: x\u{FFFD}y", "zeta: 3"])
        XCTAssertEqual(
            Formatting.keepSignedInText(site: "bank.example"),
            "Keep me signed in on bank.example (this agent's session is saved across broker restarts)"
        )
        XCTAssertEqual(
            Formatting.addressChangedText(on: "Mac"),
            "The approval address on your Mac was changed. Don't approve anything until you've checked it at your Mac."
        )
        XCTAssertEqual(
            Formatting.addressChangedText(on: "<b>evil</b>"),
            "The approval address on your computer was changed. Don't approve anything until you've checked it at your computer."
        )
        XCTAssertEqual(
            Formatting.addressUnverifiedText(on: "Mac"),
            "Keyflap can't check the approval address on your Mac right now. Approvals are off until it can."
        )
        XCTAssertEqual(
            Formatting.handoffCardTitle(host: "rp.localhost"),
            "Human check waiting on rp.localhost, open live view"
        )
        XCTAssertEqual(
            Formatting.handoffURL(brokerOrigin: "https://broker.tail1234.ts.net:8766", handoffId: "abc-123")?.absoluteString,
            "https://broker.tail1234.ts.net:8766/handoff?id=abc-123"
        )
        XCTAssertNil(Formatting.handoffURL(brokerOrigin: "https://broker.tail1234.ts.net:8766", handoffId: "../evil"))
    }
}

/// The API client against a scripted transport.
final class BrokerClientTests: XCTestCase {
    final class Fake: HTTPTransport, @unchecked Sendable {
        var seen: [HTTPRequest] = []
        var replies: [(Int, String)] = []
        func send(_ request: HTTPRequest) async throws -> HTTPResponse {
            seen.append(request)
            let (status, body) = replies.removeFirst()
            return HTTPResponse(status: status, body: Data(body.utf8))
        }
    }

    let origin = "https://broker.example:8766"
    let token = String(repeating: "t", count: 43)

    func testStateChallengeDecide() async throws {
        let fake = Fake()
        let c = BrokerClient(origin: origin, deviceToken: token, transport: fake)
        fake.replies = [(200, """
        {"now":1000,"pending":[{"id":"r1","createdAt":900,"expiresAt":120900,"kind":"credential",
          "display":{"intentText":"hi","intentAt":1,"verifiedOrigin":"https://github.com","agentName":"claude",
          "credentialType":"passkey","action":"sign-in","allowForMs":1800000,"keepSignedInSite":"github.com","futureField":"shown"}},
          {"id":"p1","createdAt":950,"expiresAt":120950,"kind":"pair","requestedAt":950,"check":"ABCD-EF01-2345","newDevice":"ios-app"},
          {"id":"z1","createdAt":960,"kind":"teleport"}],
         "handoffs":[{"id":"h1","host":"rp.localhost","agentName":"claude"}],
         "address":{"kind":"paused","detail":"Tailscale is not connected","on":"Mac"},
         "device":{"id":"dev_1","keyId":"kid"},"apns":{"configured":true,"registered":false}}
        """)]
        let st = try await c.state()
        XCTAssertEqual(st.now, 1000)
        XCTAssertEqual(st.pending.count, 3)
        XCTAssertEqual(st.pending[0].display?.allowForMs, 1_800_000)
        XCTAssertEqual(st.pending[0].display?.keepSignedInSite, "github.com")
        XCTAssertEqual(st.pending[0].display?.extra, ["futureField": .string("shown")])
        XCTAssertEqual(st.handoffs, [HandoffSummary(id: "h1", host: "rp.localhost", agentName: "claude")])
        XCTAssertEqual(st.address, AddressHold(kind: "paused", detail: "Tailscale is not connected", on: "Mac"))
        XCTAssertEqual(st.pending[1].kind, .pair(PairView(requestedAt: 950, check: "ABCD-EF01-2345", newDevice: "ios-app")))
        XCTAssertEqual(st.pending[2].kind, .unknown("teleport"))
        XCTAssertEqual(st.keyId, "kid")
        XCTAssertTrue(st.apnsConfigured)
        XCTAssertEqual(fake.seen[0].headers["authorization"], "Bearer \(token)")
        XCTAssertEqual(fake.seen[0].url.absoluteString, "\(origin)/api/native/state")

        fake.replies = [(200, """
        {"statement":{"v":1,"requestId":"r1","kind":"webauthn.get","verifiedOrigin":"https://github.com","rpId":"github.com",
          "credentialId":"c","intentHash":"i","clientDataHash":"d","userVerified":true,"issuedAt":1,"expiresAt":2,"strong":true,"keepSignedIn":{"site":"github.com"}},"descriptor":null}
        """), (200, #"{"ok":true}"#), (404, #"{"error":"no_such_request"}"#), (401, #"{"error":"approver_address_changed","on":"Mac"}"#), (401, #"{"error":"not_paired"}"#)]
        let ch = try await c.challenge(id: "r1", keepSignedIn: true)
        XCTAssertEqual(ch.statement.requestId, "r1")
        XCTAssertEqual(ch.statement.keepSignedIn, ApprovalStatement.KeepSignedIn(site: "github.com"))
        let chBody = try JSONParser.parse(XCTUnwrap(fake.seen.last?.body))
        XCTAssertEqual(chBody, .object(["id": .string("r1"), "keepSignedIn": .bool(true)]))
        XCTAssertNil(ch.descriptor)
        try await c.approve(id: "r1", signature: Data([1, 2, 3]))
        let body = try JSONParser.parse(XCTUnwrap(fake.seen.last?.body))
        XCTAssertEqual(body, .object(["id": .string("r1"), "decision": .string("approve"), "signature": .string("AQID")]))
        do { try await c.deny(id: "r1"); XCTFail() } catch { XCTAssertEqual(error as? BrokerError, .gone) }
        do { _ = try await c.state(); XCTFail() } catch { XCTAssertEqual(error as? BrokerError, .addressChanged(on: "Mac")) }
        do { _ = try await c.state(); XCTFail() } catch { XCTAssertEqual(error as? BrokerError, .notPaired) }
    }

    func testPairing() async throws {
        let fake = Fake()
        let c = BrokerClient(origin: origin, deviceToken: nil, transport: fake)
        fake.replies = [
            (200, #"{"status":"paired","deviceToken":"\#(token)","keyId":"kid"}"#),
            (202, #"{"status":"waiting","check":"ABCD-EF01-2345","keyId":"kid"}"#),
            (200, #"{"status":"waiting"}"#),
            (200, #"{"status":"paired","deviceToken":"\#(token)"}"#),
            (403, #"{"error":"bad_code"}"#),
            (200, #"{"status":"paired","deviceToken":"short"}"#),
        ]
        let r1 = try await c.pair(code: "c", x: "x", y: "y", proof: Data([9]))
        XCTAssertEqual(r1, .paired(deviceToken: token, keyId: "kid"))
        XCTAssertNil(fake.seen[0].headers["authorization"])
        let sent = try JSONParser.parse(XCTUnwrap(fake.seen[0].body))
        XCTAssertEqual(sent["userVerification"], .string("biometry"))
        XCTAssertEqual(sent["proof"], .string("CQ"))
        let r2 = try await c.pair(code: "c", x: "x", y: "y", proof: Data([9]))
        XCTAssertEqual(r2, .waiting(check: "ABCD-EF01-2345", keyId: "kid"))
        let w = try await c.pairStatus(code: "c")
        XCTAssertEqual(w, .waiting)
        let p = try await c.pairStatus(code: "c")
        XCTAssertEqual(p, .paired(deviceToken: token))
        do { _ = try await c.pair(code: "c", x: "x", y: "y", proof: Data()); XCTFail() } catch {
            XCTAssertEqual(error as? BrokerError, .server(status: 403, code: "bad_code"))
            XCTAssertTrue("\(error)".contains("invalid or expired"))
        }
        do { _ = try await c.pair(code: "c", x: "x", y: "y", proof: Data()); XCTFail() } catch {
            XCTAssertEqual(error as? BrokerError, .badResponse)
        }
    }
}
