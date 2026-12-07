import Foundation
import KeyflapApproverCore
import UserNotifications
import XCTest
@testable import KeyflapApprover

@MainActor
final class RequestReviewTests: XCTestCase {
    func testAnOpenNotificationCannotReplaceTheRequestBeingDecided() async throws {
        let office = PairedBroker(id: UUID(), origin: "https://office.example.test", keyId: "office", pairedAt: .now)
        let home = PairedBroker(id: UUID(), origin: "https://home.example.test", keyId: "home", pairedAt: .now)
        let transport = ReviewQueue()
        let model = AppModel(brokers: [office, home], history: [], makeClient: {
            BrokerClient(origin: $0.origin, deviceToken: "fixture-only", transport: transport)
        }, saveHistory: { _ in })
        await model.refresh()
        let first = try XCTUnwrap(model.active)
        let second = try XCTUnwrap(model.pending.first { $0.broker.id == home.id })
        XCTAssertEqual(first.broker.id, office.id)
        XCTAssertTrue(model.beginReview(of: first))

        let payload: [AnyHashable: Any] = ["aab": ["v": 1, "rid": second.request.id, "brokerId": home.id.uuidString]]
        await Push.handle(action: UNNotificationDefaultActionIdentifier, userInfo: payload, model: model)
        XCTAssertEqual(model.active?.id, first.id)
        XCTAssertFalse(model.beginReview(of: second))

        model.endReview()
        await Push.handle(action: UNNotificationDefaultActionIdentifier, userInfo: payload, model: model)
        XCTAssertEqual(model.active?.id, second.id)
    }
}

private struct ReviewQueue: HTTPTransport {
    let now = AppModel.nowMs

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        let office = request.url.host == "office.example.test"
        let origin = office ? "https://login.example.test" : "https://account.example.test"
        let id = office ? "6f1c2a8e-2b9e-4c51-9d0e-6b9f3f1d2a77" : "8c2ec84a-0ddf-48a2-85ba-cbfedbff53a0"
        return HTTPResponse(status: 200, body: Data("""
        {"now":\(now),"pending":[{"id":"\(id)","createdAt":\(office ? now - 1000 : now),"expiresAt":\(now + 60_000),
        "kind":"credential","display":{"intentText":"Sign in to the test account","intentAt":\(now),
        "verifiedOrigin":"\(origin)","agentName":"Test agent","credentialType":"passkey","action":"sign-in"}}]}
        """.utf8))
    }
}
