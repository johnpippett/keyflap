import Foundation
import KeyflapApproverCore
import UserNotifications
import XCTest
@testable import KeyflapApprover

@MainActor
final class ApprovalBoundaryTests: XCTestCase {
    private let first = PairedBroker(id: UUID(), origin: "https://office.example.test", keyId: "office", pairedAt: Date())
    private let second = PairedBroker(id: UUID(), origin: "https://home.example.test", keyId: "home", pairedAt: Date())
    private let requestId = "6f1c2a8e-2b9e-4c51-9d0e-6b9f3f1d2a77"

    func testFinding10OnlyDenyIsOfferedAndRetiredApproveDoesNothing() async {
        let actions = Push.approvalCategory.actions.map(\.identifier)
        XCTAssertEqual(actions, ["AAB_DENY"])
        print("Approval notification category actions: \(actions)")

        let (model, transport) = makeModel()
        await transport.setState(for: second, requestId: requestId, now: AppModel.nowMs)
        await Push.handle(action: "AAB_APPROVE", userInfo: payload(second.id), model: model)
        XCTAssertNil(model.active)
        XCTAssertTrue(model.pending.isEmpty)
        let requests = await transport.requests
        XCTAssertTrue(requests.isEmpty)
        print("Retired notification action: active request \(model.active != nil), broker calls \(requests.count)")
    }

    func testFinding10ScopedActionsReachOnlyThePairedBroker() async throws {
        let (model, transport) = makeModel()
        let now = AppModel.nowMs
        await transport.setState(for: first, requestId: requestId, now: now - 1000)
        await transport.setState(for: second, requestId: requestId, now: now)

        await Push.handle(action: UNNotificationDefaultActionIdentifier, userInfo: payload(second.id), model: model)
        XCTAssertEqual(model.active?.broker.id, second.id)
        print("Scoped open selected: \(model.active?.broker.host ?? "none")")
        await Push.handle(action: "AAB_DENY", userInfo: payload(second.id), model: model)
        let decisions = await transport.requests.filter { $0.url.path == "/api/native/decide" }
        let destinations = decisions.compactMap { $0.url.host }
        XCTAssertEqual(destinations, ["home.example.test"])
        let body = try JSONParser.parse(XCTUnwrap(decisions.first?.body))
        XCTAssertEqual(body, .object(["decision": .string("deny"), "id": .string(requestId)]))
        XCTAssertEqual(model.pending.map(\.broker.id), [first.id])
        print("Scoped denial destinations: \(destinations); still pending: \(model.pending.map { $0.broker.host })")
    }

    func testFinding10LegacyAndMissingTargetsDoNotSelectOrDenyRequests() async {
        let (model, transport) = makeModel()
        let now = AppModel.nowMs
        await transport.setState(for: first, requestId: requestId, now: now - 1000)
        await Push.handle(action: UNNotificationDefaultActionIdentifier, userInfo: payload(nil), model: model)
        XCTAssertEqual(model.pending.map(\.broker.id), [first.id])
        XCTAssertNil(model.active)
        await Push.handle(action: "AAB_DENY", userInfo: payload(nil), model: model)
        await Push.handle(action: "AAB_DENY", userInfo: payload(UUID()), model: model)
        await Push.handle(action: "AAB_DENY", userInfo: payload(second.id), model: model)
        await Push.handle(action: UNNotificationDefaultActionIdentifier, userInfo: payload(second.id), model: model)
        XCTAssertNil(model.active)

        await transport.setState(for: second, requestId: requestId, now: now)
        await model.refresh()
        XCTAssertEqual(model.active?.broker.id, first.id, "Normal polling must not reopen the missed notification target")
        let requests = await transport.requests
        let writeCount = requests.filter { $0.method != "GET" }.count
        XCTAssertEqual(writeCount, 0)
        print("Legacy and missing target writes: \(writeCount); next poll selected: \(model.active?.broker.host ?? "none")")
    }

    func testFinding4StatementFreshnessUsesDeviceTimeDespiteBrokerSkew() async throws {
        let (model, transport) = makeModel()
        let now = AppModel.nowMs
        let brokerTime = now + 300_000
        await transport.setState(for: first, requestId: requestId, now: brokerTime)
        await model.refresh()
        let item = try XCTUnwrap(model.pending.first)
        try model.verify(challenge(issuedAt: now), for: item)
        print("Device-time statement accepted with broker clock 300 seconds ahead")
        XCTAssertThrowsError(try model.verify(challenge(issuedAt: brokerTime), for: item)) { error in
            XCTAssertEqual(error as? StatementError, .mismatch("expired"))
            print("Out-of-window statement rejected: \(error)")
        }
    }

    private func payload(_ brokerId: UUID?) -> [AnyHashable: Any] {
        var aab: [String: Any] = ["v": 1, "rid": requestId]
        if let brokerId { aab["brokerId"] = brokerId.uuidString }
        return ["aab": aab]
    }

    private func makeModel() -> (AppModel, BrokerFixture) {
        let transport = BrokerFixture()
        return (AppModel(brokers: [first, second], history: [], makeClient: { broker in
            BrokerClient(origin: broker.origin, deviceToken: "fixture-only", transport: transport)
        }, saveHistory: { _ in }), transport)
    }

    private func challenge(issuedAt: Int64) throws -> Challenge {
        try Challenge(json: JSONParser.parse(Data("""
        {"statement":{"v":1,"requestId":"\(requestId)","kind":"webauthn.get",
        "verifiedOrigin":"https://login.example.test","rpId":"example.test",
        "credentialId":"p8Fw3eWbYq2GQe0dXwJrW1m7r3nH1kqB0wqzv8N3H2Y",
        "intentHash":"Jx9nq0X0e3v8m8gZb1QqU1pV1f4Gk0bY3h2q1n0a9sE",
        "clientDataHash":"xJ7mE3l5Yb2KqK7nYw4hD0t3uR5bN8cV1aZ2sF6gH9k",
        "userVerified":true,"issuedAt":\(issuedAt),"expiresAt":\(issuedAt + 60_000)}}
        """.utf8)))
    }
}

private actor BrokerFixture: HTTPTransport {
    private var state: [String: Data] = [:]
    private(set) var requests: [HTTPRequest] = []

    func setState(for broker: PairedBroker, requestId: String, now: Int64) {
        state[broker.host] = Data("""
        {"now":\(now),"pending":[{"id":"\(requestId)","createdAt":\(now),"expiresAt":\(now + 60_000),
        "kind":"credential","display":{"intentText":"Sign in to the test account","intentAt":\(now),
        "verifiedOrigin":"https://login.example.test","agentName":"Test agent","credentialType":"passkey",
        "action":"sign-in"}}]}
        """.utf8)
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        switch (request.method, request.url.path) {
        case ("GET", "/api/native/state"):
            let body = request.url.host.flatMap { state[$0] } ?? Data("{\"now\":\(AppModel.nowMs),\"pending\":[]}".utf8)
            return HTTPResponse(status: 200, body: body)
        case ("POST", "/api/native/decide"):
            return HTTPResponse(status: 200, body: Data("{}".utf8))
        default:
            return HTTPResponse(status: 404, body: Data())
        }
    }
}
