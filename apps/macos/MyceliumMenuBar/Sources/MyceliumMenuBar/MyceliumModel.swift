//! Observable state for the panel. One refresh reads four small JSON documents
//! and never blocks the main thread.

import AppKit
import Foundation
import SwiftUI

struct PeerRow: Identifiable, Hashable {
    let id: String
    let hostname: String
    let site: String
    let lastSeen: TimeInterval
    let daemonVersion: String
    let ssh: Bool?

    var lastSeenText: String {
        guard lastSeen > 0 else { return "never" }
        let seconds = Date().timeIntervalSince1970 - lastSeen
        switch seconds {
        case ..<5: return "now"
        case ..<90: return "\(Int(seconds))s ago"
        case ..<5400: return "\(Int(seconds / 60))m ago"
        case ..<172800: return "\(Int(seconds / 3600))h ago"
        default: return "\(Int(seconds / 86400))d ago"
        }
    }
}

struct UpdateStatus: Equatable {
    var checked = false
    var channel = LaneProfile.current.updateChannel
    var installedVersion = "—"
    var availableVersion = "—"
    var installedDigest = ""
    var availableDigest = ""
    var target = ""
    var available = false
    var channelMatches = true
    var downgrade = false
    var activation = "unrecorded"
    var progress = ""
    var lastError: String?
    var needsPermission = false

    var canInstall: Bool {
        available && channelMatches && !downgrade && installedVersion != availableVersion
    }
}

struct Spore: Identifiable, Hashable {
    let id: String
    let name: String
    let title: String
    let path: URL
    let hosts: [String]
    let modulePath: String?
    let hasWebSurface: Bool
    let webEntry: String?

    var openURL: String? {
        guard let host = hosts.first, !host.isEmpty else { return nil }
        return "https://\(host)"
    }

    var canOpen: Bool {
        openURL != nil || modulePath != nil || hasWebSurface
    }

    var displayTitle: String { title.isEmpty ? name : title }
}

@MainActor
final class MyceliumModel: ObservableObject {
    static let shared = MyceliumModel()
    @Published var hostname = LaneProfile.current.displayName
    @Published var site = ""
    @Published var nodeID = ""
    @Published var daemonRunning = false
    @Published var daemonDetail = ""
    @Published var peers: [PeerRow] = []
    @Published var tunnelEnabled = false
    @Published var tunnelRunning = false
    @Published var tunnelPublishing = false
    @Published var tunnelOverlay = "—"
    @Published var tunnelDetail = ""
    @Published var frontdoorRunning = false
    @Published var frontdoorDetail = ""
    @Published var syncEnabled = false
    @Published var publicRelays = false
    @Published var spores: [Spore] = []
    @Published var busy = false
    @Published var lastError: String?
    @Published var update = UpdateStatus()
    @Published var lastRefresh = Date.distantPast

    private var refreshing = false
    private var poll: Task<Void, Never>?

    init() {
        // The menu bar label is visible before the panel is ever opened, so the
        // first read cannot wait for `.onAppear`. Poll slowly: the daemon is the
        // source of truth, and a menu item is not a status stream.
        refresh()
        poll = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 20 * 1_000_000_000)
                await self?.refresh()
            }
        }
    }

    deinit { poll?.cancel() }

    /// The Spore mark from `Resources/MenuBarIconTemplate*.png`. AppKit treats
    /// a name ending in `Template` as a template image, so the menu bar recolors
    /// it for light/dark and for the selected (inverted) state. A build that
    /// lost its resources still gets a status-bearing SF Symbol.
    var menuBarImage: NSImage {
        if let image = NSImage(named: LaneProfile.current.menuBarIconName) {
            image.isTemplate = LaneProfile.current.menuBarIconIsTemplate
            return image
        }
        if let image = NSImage(named: "MenuBarIconTemplate") {
            image.isTemplate = true
            return image
        }
        let symbol = !daemonRunning ? "network.slash" : "network"
        return NSImage(systemSymbolName: symbol, accessibilityDescription: "Mycelium")
            ?? NSImage()
    }

    var statusColor: Color {
        if !daemonRunning { return .secondary }
        if !tunnelEnabled { return .orange }
        // "running" for an external tunnel only means the owner is configured.
        // Green requires the child's fresh, published evidence; a stopped or
        // stale owner is yellow until it publishes.
        if tunnelRunning && tunnelPublishing { return .green }
        return .yellow
    }

    var usesSharedTransport: Bool { LaneProfile.current.usesSharedTransport }
    var canControlDaemon: Bool { !usesSharedTransport }
    var canRestartTunnel: Bool { !usesSharedTransport }

    func refresh() {
        if refreshing { return }
        refreshing = true
        Task {
            defer { refreshing = false }
            let shared = LaneProfile.current.usesSharedTransport
            async let node = shared
                ? MyceliumCLI.runShared(["node", "status", "--json"])
                : MyceliumCLI.run(["node", "status", "--json"])
            async let fleet = shared
                ? MyceliumCLI.runShared(["fleet", "status", "--json"])
                : MyceliumCLI.run(["fleet", "status", "--json"])
            async let tunnel = shared
                ? MyceliumCLI.runShared(["iroh-tun", "status", "--json"])
                : MyceliumCLI.run(["iroh-tun", "status", "--json"])
            async let front = MyceliumCLI.run(["frontdoor", "status", "--json"])
            async let selfCheck = MyceliumCLI.run(["_self-check"])
            async let updateResult = MyceliumCLI.run([
                "update", "status", "--channel", LaneProfile.current.updateChannel, "--json",
            ])

            let (nodeResult, fleetResult, tunnelResult, frontResult, checkResult, updateState) =
                await (node, fleet, tunnel, front, selfCheck, updateResult)

            applyNode(nodeResult)
            applyFleet(fleetResult)
            applyTunnel(tunnelResult)
            applyFrontdoor(frontResult)
            applySelfCheck(checkResult)
            applyUpdateStatus(updateState)
            loadSpores()
            lastRefresh = Date()
        }
    }

    // MARK: - Reads

    private func applyNode(_ result: CommandResult) {
        guard result.ok, let root = result.json as? [String: Any],
              let node = root["node"] as? [String: Any],
              let hello = node["hello"] as? [String: Any] else {
            daemonRunning = false
            daemonDetail = result.stderr.isEmpty ? "daemon is not running" : result.stderr
            return
        }
        daemonRunning = true
        daemonDetail = ""
        hostname = hello["hostname"] as? String ?? "Mycelium"
        site = hello["site"] as? String ?? ""
        nodeID = hello["node_id"] as? String ?? ""
    }

    private func applyFleet(_ result: CommandResult) {
        guard result.ok, let rows = result.json as? [[String: Any]] else {
            peers = []
            return
        }
        // `fleet status --json` is already the flat projection this panel
        // needs, so the same code also accepts a raw `peers --json` row when
        // an older binary answers.
        peers = rows.map { row in
            let hello = row["hello"] as? [String: Any] ?? row
            let health = row["health"] as? [String: Any] ?? [:]
            let id = hello["node_id"] as? String ?? UUID().uuidString
            return PeerRow(
                id: id,
                hostname: hello["hostname"] as? String ?? "unknown",
                site: hello["site"] as? String ?? "",
                lastSeen: (hello["last_seen"] as? NSNumber)?.doubleValue
                    ?? (row["last_seen"] as? NSNumber)?.doubleValue ?? 0,
                daemonVersion: hello["daemon_version"] as? String ?? "?",
                ssh: (row["ssh_listening"] as? Bool) ?? (health["ssh_listening"] as? Bool)
            )
        }
        .sorted { $0.hostname.localizedCaseInsensitiveCompare($1.hostname) == .orderedAscending }
    }

    private func applyTunnel(_ result: CommandResult) {
        guard result.ok, let value = result.json as? [String: Any] else {
            tunnelEnabled = false
            tunnelRunning = false
            tunnelPublishing = false
            tunnelOverlay = "not configured"
            tunnelDetail = result.stderr.isEmpty ? "not configured" : result.stderr
            return
        }
        tunnelEnabled = value["enabled"] as? Bool ?? false
        tunnelRunning = value["running"] as? Bool ?? false
        tunnelPublishing = value["publishing"] as? Bool ?? false
        if let overlay = value["overlay"] as? [String], !overlay.isEmpty {
            tunnelOverlay = overlay.joined(separator: ", ")
        } else {
            tunnelOverlay = tunnelEnabled ? "no overlay" : "not configured"
        }
        if let error = value["config_error"] as? String, !error.isEmpty {
            tunnelDetail = error
        } else if tunnelPublishing {
            tunnelDetail = "publishing"
        } else if tunnelEnabled {
            let error = (value["last_error"] as? String) ?? ""
            tunnelDetail = error.isEmpty ? "configured, not publishing" : error
        } else {
            tunnelDetail = "not configured"
        }
    }

    private func applyFrontdoor(_ result: CommandResult) {
        guard result.ok, let value = result.json as? [String: Any] else {
            // Older installs call this `gateway`.
            frontdoorRunning = false
            frontdoorDetail = ""
            return
        }
        let installed = value["installed"] as? Bool
            ?? value["running"] as? Bool
            ?? value["listen"] != nil
        frontdoorRunning = installed
        frontdoorDetail = value["listen"] as? String ?? ""
    }

    private func applySelfCheck(_ result: CommandResult) {
        let text = result.stdout
        syncEnabled = text.contains("iroh-sync=true")
        if !syncEnabled {
            publicRelays = false
            return
        }
        // The feature can be compiled in while the config says relays are off.
        // Read the same file the daemon follows instead of guessing from the
        // build flag: that is what made the panel disagree with Settings.
        let home = URL(fileURLWithPath: LaneProfile.current.myceliumHome)
        let path = home.appendingPathComponent("iroh-sync.json")
        guard let data = try? Data(contentsOf: path),
              let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        if let relays = value["public_relays"] as? Bool {
            publicRelays = relays
        }
    }

    private func applyUpdateStatus(_ result: CommandResult) {
        if busy && !update.progress.isEmpty { return }
        var next = update
        next.checked = true
        next.channel = LaneProfile.current.updateChannel
        guard result.ok, let root = result.json as? [String: Any],
              let release = root["release"] as? [String: Any] else {
            next.available = false
            next.progress = ""
            let friendly = Self.friendlyUpdateError(result)
            next.lastError = friendly.message
            next.needsPermission = friendly.needsPermission
            update = next
            return
        }
        let activation = root["activation"] as? [String: Any] ?? [:]
        let releaseVersion = release["version"] as? String ?? "—"
        let releaseChannel = release["channel"] as? String ?? next.channel
        let installedVersion = activation["release_version"] as? String ?? "—"
        let target = release["target"] as? String ?? ""
        let artifactAvailable = root["available"] as? Bool ?? false
        let digest = release["artifact_digest"] as? String ?? ""
        let installed = root["installed_digest"] as? String ?? ""
        next.installedVersion = installedVersion
        next.availableVersion = releaseVersion
        next.installedDigest = installed
        next.availableDigest = digest
        next.target = target
        next.activation = activation["activation_state"] as? String ?? "unrecorded"
        next.channelMatches = releaseChannel == LaneProfile.current.updateChannel
        next.downgrade = Self.versionIsOlder(releaseVersion, than: installedVersion)
        next.available = artifactAvailable && next.channelMatches && !next.downgrade
            && releaseVersion != installedVersion
        next.progress = ""
        next.needsPermission = false
        if !next.channelMatches {
            next.lastError = "release channel \(releaseChannel) does not match this tray's \(next.channel) channel"
        } else if next.downgrade {
            next.lastError = "release \(releaseVersion) is older than installed \(installedVersion); downgrade is not offered"
        } else if let error = activation["last_error"] as? String, !error.isEmpty {
            next.lastError = error
        } else {
            next.lastError = nil
        }
        update = next
    }

    private static func friendlyUpdateError(_ result: CommandResult) -> (message: String, needsPermission: Bool) {
        let text = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let message = text.isEmpty ? "update status is unavailable" : text
        return (message, needsPermission(message))
    }

    private static func needsPermission(_ text: String) -> Bool {
        let lower = text.lowercased()
        return lower.contains("permission") || lower.contains("writes_not_permitted")
            || lower.contains("sudo") || lower.contains("elevat")
    }

    func checkForUpdates() {
        guard !busy else { return }
        update.progress = "Checking for updates…"
        update.lastError = nil
        Task {
            let result = await MyceliumCLI.run([
                "update", "status", "--channel", LaneProfile.current.updateChannel, "--json",
            ])
            applyUpdateStatus(result)
        }
    }

    func installUpdate() {
        guard update.canInstall, !busy else { return }
        let channel = LaneProfile.current.updateChannel
        let version = update.availableVersion
        busy = true
        update.progress = "Downloading \(version)…"
        update.lastError = nil
        update.needsPermission = false
        Task {
            var fetch = ["update", "fetch", "--channel", channel, "--write"]
            if !LaneProfile.current.updateFeed.isEmpty {
                fetch += ["--source", LaneProfile.current.updateFeed]
            }
            let fetched = await MyceliumCLI.run(fetch, timeout: 120)
            if !fetched.ok {
                finishUpdateFailure(fetched, action: "download")
                return
            }
            update.progress = "Verifying and activating \(version)…"
            let applied = await MyceliumCLI.run(
                ["update", "apply", "--channel", channel, "--write"], timeout: 120
            )
            if !applied.ok {
                finishUpdateFailure(applied, action: "activation")
                return
            }
            update.progress = "Update active. Quit and reopen the tray to use the new build."
            busy = false
            refresh()
        }
    }

    private func finishUpdateFailure(_ result: CommandResult, action: String) {
        busy = false
        let text = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        update.progress = ""
        update.lastError = text.isEmpty ? "update \(action) failed" : text
        update.needsPermission = Self.needsPermission(text)
    }

    static func versionIsOlder(_ candidate: String, than installed: String) -> Bool {
        guard installed != "—", candidate != "—", candidate != installed else { return false }
        let left = versionParts(candidate)
        let right = versionParts(installed)
        let count = max(left.count, right.count)
        for index in 0..<count {
            let a = index < left.count ? left[index] : 0
            let b = index < right.count ? right[index] : 0
            if a != b { return a < b }
        }
        return candidate.contains("-") && !installed.contains("-")
    }

    private static func versionParts(_ value: String) -> [Int] {
        let core = value.split(separator: "-", maxSplits: 1).first.map(String.init) ?? value
        return core.split(separator: ".").map { part in
            Int(part.prefix(while: { $0.isNumber })) ?? 0
        }
    }

    // MARK: - Writes

    func toggleDaemon() {
        guard canControlDaemon else { return }
        perform(busyLabel: daemonRunning ? "Stopping daemon…" : "Starting daemon…") {
            if self.daemonRunning {
                _ = await MyceliumCLI.run(["daemon", "stop"])
            } else {
                _ = await MyceliumCLI.run(["daemon", "start"])
            }
        }
    }

    func restartTunnel() {
        guard canRestartTunnel else { return }
        perform(busyLabel: "Restarting tunnel…") {
            _ = await MyceliumCLI.run(["iroh-tun", "restart", "--write"])
        }
    }

    func togglePublicRelays() {
        let enable = !publicRelays
        // Optimistic: a Toggle that snaps back while the command runs reads as
        // a broken control. The refresh below reconciles with the file.
        publicRelays = enable
        perform(busyLabel: enable ? "Enabling relays…" : "Disabling relays…") {
            let result = await MyceliumCLI.run(["sync", "relays", enable ? "enable" : "disable", "--write"])
            if !result.ok {
                await MainActor.run { self.publicRelays = !enable }
            }
        }
    }

    private func perform(busyLabel: String, _ work: @escaping () async -> Void) {
        busy = true
        lastError = nil
        Task {
            await work()
            busy = false
            refresh()
        }
    }

    // MARK: - Spores

    private func loadSpores() {
        let roots = LaneProfile.current.sporesRoots.map(URL.init(fileURLWithPath:))
        var found: [String: Spore] = [:]
        for root in roots {
            guard let children = try? FileManager.default.contentsOfDirectory(
                at: root, includingPropertiesForKeys: [.isDirectoryKey]
            ) else { continue }
            for child in children {
                let manifest = child.appendingPathComponent("spore.toml")
                guard FileManager.default.fileExists(atPath: manifest.path),
                      let spore = Self.parseSpore(at: child, manifest: manifest) else { continue }
                found[spore.id] = spore
            }
        }
        // Docs web is still a separate host process from the PR #61 slice, not
        // yet a Loam static surface. Present it in the same launcher until the
        // Spores owner makes it one.
        if let docs = LaneProfile.current.docsURL, URL(string: docs) != nil {
            found["dev.fungos.docs-web"] = Spore(
                id: "dev.fungos.docs-web",
                name: "docs",
                title: "Docs",
                path: URL(fileURLWithPath: LaneProfile.current.myceliumHome),
                hosts: [],
                modulePath: nil,
                hasWebSurface: true,
                webEntry: nil
            )
        }
        spores = found.values.sorted { $0.displayTitle.localizedCaseInsensitiveCompare($1.displayTitle) == .orderedAscending }
    }

    /// A deliberately small TOML reader: the Spore manifest is a flat table plus
    /// a `[http] hosts = [...]` list, and adding a TOML dependency for five keys
    /// would be the larger program.
    static func parseSpore(at directory: URL, manifest: URL) -> Spore? {
        guard let text = try? String(contentsOf: manifest, encoding: .utf8) else { return nil }
        var section = ""
        var values: [String: String] = [:]
        var hosts: [String] = []
        var webSurface = false
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                continue
            }
            guard let equals = line.firstIndex(of: "=") else { continue }
            let key = line[..<equals].trimmingCharacters(in: .whitespaces)
            var value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("\"") && value.hasSuffix("\"") && value.count >= 2 {
                value = String(value.dropFirst().dropLast())
            }
            switch (section, key) {
            case ("spore", "id"): values["id"] = value
            case ("spore", "name"): values["name"] = value
            case ("spore", "title"): values["title"] = value
            case ("module", "path"): values["module"] = value
            case ("surfaces", "kind") where value == "web": webSurface = true
            case ("surfaces", "entry") where webSurface || value.hasSuffix("drive.html") || value.hasSuffix("index.html"):
                values["web-entry"] = value
            case ("http", "hosts"):
                hosts = value
                    .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\"")) }
                    .filter { !$0.isEmpty }
            default:
                break
            }
        }
        guard let id = values["id"], !id.isEmpty else { return nil }
        let module = values["module"].map { module in
            module.hasPrefix("/") ? module : directory.appendingPathComponent(module).path
        }
        return Spore(
            id: id,
            name: values["name"] ?? id,
            title: values["title"] ?? "",
            path: directory,
            hosts: hosts,
            modulePath: module,
            hasWebSurface: webSurface || !hosts.isEmpty,
            webEntry: values["web-entry"]
        )
    }

    func reveal(_ spore: Spore) {
        NSWorkspace.shared.activateFileViewerSelecting([spore.path])
    }

    func open(_ spore: Spore) {
        if spore.id == "dev.fungos.docs-web",
           let url = LaneProfile.current.docsURL,
           MyceliumCLI.launchWeb(url: url, title: "Mycelium Canary Docs", profile: LaneProfile.current) {
            return
        }
        // The Files web app uses the lane's Loam listener, but its Drive route
        // needs the selected desktop. Keep that route in the lane profile.
        if spore.id == "dev.fungos.files",
           let url = LaneProfile.current.filesURL,
           MyceliumCLI.launchWeb(url: url, title: spore.displayTitle, profile: LaneProfile.current) {
            return
        }
        if let url = spore.openURL {
            MyceliumCLI.open(url)
            return
        }
        // Native surfaces use the already-installed Canvas host and the
        // lane's VFS/Spore roots. No second app or runtime is created.
        if let module = spore.modulePath,
           FileManager.default.fileExists(atPath: module),
           MyceliumCLI.launchCanvas(module: module, profile: LaneProfile.current) {
            return
        }
        // A static web surface is served by the lane's own Loam daemon and
        // presented by the existing Wry host, not the system browser.
        if spore.hasWebSurface, LaneProfile.current.loamPort > 0 {
            var path = (spore.webEntry as NSString?)?.lastPathComponent ?? ""
            if path == "index.html" { path = "" }
            let url = "http://127.0.0.1:\(LaneProfile.current.loamPort)/\(path)"
            if MyceliumCLI.launchWeb(url: url, title: spore.displayTitle, profile: LaneProfile.current) {
                return
            }
            MyceliumCLI.open(url)
            return
        }
        MyceliumCLI.open("https://home.myc/")
    }
}
