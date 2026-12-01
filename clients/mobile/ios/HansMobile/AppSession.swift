import Foundation

/// Non-secret server profile, mirroring `hans_rune_ui::ServerProfile`.
/// There is deliberately no password field: secrets never leave memory.
struct ServerProfile: Identifiable, Hashable {
    let name: String
    let url: String
    let username: String
    var lastUsed: Date?

    var id: String { name }
}

/// Credentials entered at runtime. Held in memory only; never encoded,
/// written to disk or logged.
struct RuntimeCredentials {
    let server: String
    let user: String
    let password: String
}

@MainActor
final class AppSession: ObservableObject {
    @Published private(set) var profiles: [ServerProfile] = []
    @Published private(set) var credentials: RuntimeCredentials?

    /// Only http(s) URLs without embedded userinfo are accepted, matching the
    /// shared crate's `valid_server_url`.
    static func validServerURL(_ text: String) -> Bool {
        guard let components = URLComponents(string: text),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              components.host != nil,
              components.user == nil,
              components.password == nil
        else { return false }
        return true
    }

    func addProfile(name: String, url: String, user: String) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty,
              Self.validServerURL(url),
              !user.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !profiles.contains(where: { $0.name == trimmedName })
        else { return }
        profiles.append(
            ServerProfile(
                name: trimmedName,
                url: url,
                username: user,
                lastUsed: Date()
            )
        )
    }

    func connect(profile: ServerProfile, password: String) {
        guard !password.isEmpty else { return }
        var selected = profile
        selected.lastUsed = Date()
        if let index = profiles.firstIndex(where: { $0.name == profile.name }) {
            profiles[index] = selected
        } else {
            profiles.append(selected)
        }
        // The password exists only in this in-memory value.
        credentials = RuntimeCredentials(
            server: selected.url,
            user: selected.username,
            password: password
        )
    }

    func disconnect() {
        credentials = nil
    }
}
