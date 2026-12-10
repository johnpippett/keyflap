import Foundation
import KeyflapApproverCore
import XCTest
@testable import KeyflapApprover

@MainActor
final class ParityTests: XCTestCase {
    func testKeepSignedInOfferAndVerification() async throws {
        let broker = PairedBroker(id: UUID(), origin: "https://approver.example.test", keyId: "kid", pairedAt: .now)
        let now = AppModel.nowMs
        let transport = ScriptedTransport(responses: [
            HTTPResponse(status: 200, body: Data("""
            {"now":\(now),"pending":[{"id":"req-keep","createdAt":\(now - 1000),"expiresAt":\(now + 60_000),
            "kind":"credential","display":{"intentText":"Sign in to my bank","intentAt":\(now),
            "verifiedOrigin":"https://login.bank.example","agentName":"Test agent",
            "credentialType":"password","action":"sign-in","keepSignedInSite":"bank.example"}}],
            "handoffs":[]}
            """.utf8))
        ])
        let model = AppModel(brokers: [broker], history: [], makeClient: {
            BrokerClient(origin: $0.origin, deviceToken: "fixture-only", transport: transport)
        }, saveHistory: { _ in })

        await model.refresh()
        let item = try XCTUnwrap(model.pending.first)
        XCTAssertEqual(item.request.display?.keepSignedInSite, "bank.example")

        let signedWithKeep = try Challenge(json: JSONParser.parse(Data("""
        {"statement":{"v":1,"requestId":"req-keep","kind":"fill",
        "verifiedOrigin":"https://login.bank.example","rpId":"bank.example",
        "credentialId":"item-1","intentHash":"aW50","clientDataHash":"\(ApproverEncoding.sha256B64url("aab-fill-v1\npassword"))",
        "userVerified":true,"issuedAt":\(now),"expiresAt":\(now + 60_000),
        "strong":true,"keepSignedIn":{"site":"bank.example"}},"descriptor":null}
        """.utf8)))

        try model.verify(signedWithKeep, for: item, keepSignedIn: true)
        XCTAssertThrowsError(try model.verify(signedWithKeep, for: item, keepSignedIn: false))
    }

    func testAddressHoldAndLatchedStatesAndHandoffs() async throws {
        let broker = PairedBroker(id: UUID(), origin: "https://approver.example.test", keyId: "kid", pairedAt: .now)
        let now = AppModel.nowMs
        let transport = ScriptedTransport(responses: [
            HTTPResponse(status: 200, body: Data("""
            {"now":\(now),"pending":[],
            "handoffs":[{"id":"h-1","host":"rp.localhost","agentName":"Test agent"}],
            "address":{"kind":"paused","detail":"Tailscale is not connected","on":"Mac"}}
            """.utf8)),
            HTTPResponse(status: 401, body: Data("""
            {"error":"approver_address_changed","on":"Mac"}
            """.utf8)),
        ])
        let model = AppModel(brokers: [broker], history: [], makeClient: {
            BrokerClient(origin: $0.origin, deviceToken: "fixture-only", transport: transport)
        }, saveHistory: { _ in })

        await model.refresh()
        XCTAssertEqual(model.status[broker.id]?.addressHold, AddressHold(kind: "paused", detail: "Tailscale is not connected", on: "Mac"))
        XCTAssertEqual(model.handoffs, [HandoffItem(broker: broker, handoff: HandoffSummary(id: "h-1", host: "rp.localhost", agentName: "Test agent"))])
        XCTAssertEqual(
            Formatting.handoffURL(brokerOrigin: broker.origin, handoffId: "h-1")?.absoluteString,
            "https://approver.example.test/handoff?id=h-1"
        )

        await model.refresh()
        XCTAssertNil(model.status[broker.id]?.addressHold)
        XCTAssertEqual(model.status[broker.id]?.reachability, .addressChanged("Mac"))
        XCTAssertTrue(model.handoffs.isEmpty)
        XCTAssertEqual(
            AppModel.decisionProblem(BrokerError.server(status: 503, code: "approver_address_unverified")),
            "Keyflap can't check the approval address right now. Try again in a moment."
        )
    }

    func testURLSessionTransportRefusesHTTPRedirects() throws {
        let session = URLSessionTransport.session
        let delegate = try XCTUnwrap(session.delegate as? URLSessionTaskDelegate)
        let originURL = try XCTUnwrap(URL(string: "https://approver.example.test/api/native/state"))
        let redirectURL = try XCTUnwrap(URL(string: "https://evil.example.test/steal"))
        let task = session.dataTask(with: originURL)
        let response = try XCTUnwrap(HTTPURLResponse(
            url: originURL,
            statusCode: 302,
            httpVersion: "HTTP/1.1",
            headerFields: ["Location": redirectURL.absoluteString]
        ))
        var resolved: URLRequest? = URLRequest(url: redirectURL)
        let done = expectation(description: "redirect callback invoked")
        delegate.urlSession?(
            session,
            task: task,
            willPerformHTTPRedirection: response,
            newRequest: URLRequest(url: redirectURL)
        ) { req in
            resolved = req
            done.fulfill()
        }
        wait(for: [done], timeout: 1.0)
        XCTAssertNil(resolved)
    }
}

private actor ScriptedTransport: HTTPTransport {
    private var responses: [HTTPResponse]

    init(responses: [HTTPResponse]) {
        self.responses = responses
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        guard !responses.isEmpty else {
            return HTTPResponse(status: 500, body: Data())
        }
        return responses.removeFirst()
    }
}
