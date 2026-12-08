import SwiftUI

@main
struct KeyflapApproverApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel.shared
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .tint(Theme.accent)
                .preferredColorScheme(.dark)
                .task { model.startPolling() }
                .onChange(of: scenePhase) { _, phase in
                    // Poll only while open; in the background, pushes (if set up) wake the user.
                    if phase == .active { model.startPolling() } else { model.stopPolling() }
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationStack {
            HomeView()
        }
        .sheet(isPresented: Binding(get: { model.active != nil }, set: { if !$0 { model.closeReview() } })) {
            if let item = model.active {
                RequestSheet(item: item)
                    .id(item.id)
                    .environmentObject(model)
                    .presentationDragIndicator(.visible)
            }
        }
    }
}
