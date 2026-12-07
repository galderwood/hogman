import SwiftUI

@main
struct HogmanApp: App {
    init() {
        HogmanCoreBridge.assertReleaseCoreBuild()
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
