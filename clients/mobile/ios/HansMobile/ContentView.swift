import SwiftUI

struct ContentView: View {
    @ObservedObject var session: AppSession
    @State private var name = ""
    @State private var server = "http://127.0.0.1:8787"
    @State private var user = ""
    @State private var secret = ""
    @State private var selectedProfileName: String?

    var body: some View {
        Group {
            if let credentials = session.credentials {
                RuneWebView(credentials: credentials)
                    .ignoresSafeArea()
                    .overlay(alignment: .topTrailing) {
                        Button("Disconnect") { session.disconnect() }
                            .padding(.trailing, 12)
                    }
            } else {
                connectionForm
            }
        }
    }

    private var connectionForm: some View {
        NavigationView {
            Form {
                Section("Server profile") {
                    TextField("Profile name", text: $name)
                        .autocapitalization(.none)
                    TextField("Server URL (http/https)", text: $server)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                        .keyboardType(.URL)
                    TextField("Username", text: $user)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("Save profile (no password stored)") {
                        session.addProfile(name: name, url: server, user: user)
                        name = ""
                    }
                    .disabled(!AppSession.validServerURL(server) || user.isEmpty || name.isEmpty)
                }

                if !session.profiles.isEmpty {
                    Section("Saved servers") {
                        Picker("Profile", selection: $selectedProfileName) {
                            Text("Choose…").tag(nil as String?)
                            ForEach(session.profiles) { profile in
                                Text(profile.name).tag(profile.name as String?)
                            }
                        }
                        Button("Use selected profile") {
                            if let chosen = session.profiles.first(where: {
                                $0.name == selectedProfileName
                            }) {
                                server = chosen.url
                                user = chosen.username
                            }
                        }
                        .disabled(selectedProfileName == nil)
                    }
                }

                Section("Connect") {
                    SecureField("Password (runtime only)", text: $secret)
                    Button("Connect to Rune") {
                        let profile = ServerProfile(
                            name: name.isEmpty ? "Runtime" : name,
                            url: server,
                            username: user,
                            lastUsed: Date()
                        )
                        session.connect(profile: profile, password: secret)
                        secret = ""
                    }
                    .disabled(!AppSession.validServerURL(server) || user.isEmpty || secret.isEmpty)
                }

                Section {
                    Text("Credentials are never saved, logged or embedded in the app bundle.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("Hans (Rune)")
        }
    }
}
