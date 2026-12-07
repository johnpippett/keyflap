import Foundation
import UIKit
import UserNotifications

/// APNs: the notification category with lock-screen actions, permission, and the device
/// token. Pushes come only when the paid developer program is set up and the broker runs
/// with --apns-*; without them the app polls while open.
enum Push {
    static let denyAction = "AAB_DENY"

    struct Target {
        let brokerId: UUID
        let requestId: String

        init?(userInfo: [AnyHashable: Any]) {
            guard let aab = userInfo["aab"] as? [String: Any],
                  let brokerId = aab["brokerId"] as? String, let id = UUID(uuidString: brokerId),
                  let rid = aab["rid"] as? String, !rid.isEmpty, rid.count <= 128 else { return nil }
            self.brokerId = id
            self.requestId = rid
        }

        func match(in items: [PendingItem]) -> PendingItem? {
            items.first { $0.broker.id == brokerId && $0.request.id == requestId }
        }
    }

    /// Debug builds (xtool dev) talk to the APNs sandbox; release builds (TestFlight, App
    /// Store) to production. The broker sends to whichever the device reports.
    static var environment: String {
        #if DEBUG
        return "sandbox"
        #else
        return "production"
        #endif
    }

    static let approvalCategory: UNNotificationCategory = {
        let deny = UNNotificationAction(
            identifier: denyAction,
            title: "Deny",
            options: [.destructive],
            icon: UNNotificationActionIcon(systemImageName: "xmark.circle")
        )
        return UNNotificationCategory(
            identifier: "AAB_APPROVAL",
            actions: [deny],
            intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: "Sign-in request",
            options: []
        )
    }()

    static func requestPermission() async -> Bool {
        let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        if granted { await MainActor.run { UIApplication.shared.registerForRemoteNotifications() } }
        return granted
    }

    static func authorizationStatus() async -> UNAuthorizationStatus {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    @MainActor
    static func handle(action: String, userInfo: [AnyHashable: Any], model: AppModel) async {
        let target = Target(userInfo: userInfo)
        switch action {
        case UNNotificationDefaultActionIdentifier:
            await model.openFromNotification(target)
        case denyAction:
            if let target { await model.denyFromNotification(target) }
        default:
            break
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        UNUserNotificationCenter.current().setNotificationCategories([Push.approvalCategory])
        Task {
            let status = await Push.authorizationStatus()
            if status == .authorized || status == .provisional {
                await MainActor.run { application.registerForRemoteNotifications() }
            }
        }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        Task { @MainActor in AppModel.shared.pushTokenChanged(hex) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        // Typically: no aps-environment entitlement (free provisioning). Polling still works.
        Task { @MainActor in AppModel.shared.pushUnavailable(error.localizedDescription) }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await Push.handle(
            action: UNNotificationDefaultActionIdentifier,
            userInfo: notification.request.content.userInfo,
            model: AppModel.shared
        )
        return []
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await Push.handle(
            action: response.actionIdentifier,
            userInfo: response.notification.request.content.userInfo,
            model: AppModel.shared
        )
    }
}
