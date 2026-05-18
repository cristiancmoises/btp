# btpview-gui — BTP graphical browser

Desktop browser for BTP. Reuses the same `btp` motor crate as the
terminal `btpview`, but renders documents in a native webview
(WebKitGTK on Linux, WebView2 on Windows, WebKit on macOS) instead of
in the terminal.

```
btp://origin.btp.securityops.co/ ──▶ ML-KEM-1024 handshake ──▶
   fetch .btp bytes ──▶ ML-DSA-87 verify ──▶ block→HTML render ──▶
   sandboxed webview ──▶ pixels on screen
```

| | |
|---|---|
| Build target | Linux (AppImage / deb), macOS (.app), Windows (.exe / MSI) |
| Bundle size  | ~8–12 MB (no Chromium bundled — uses OS webview) |
| Frontend     | Vanilla HTML/CSS/JS, no framework, no web fonts |
| Runtime      | Tauri 1.5 |
| Crypto       | All operations route through `btp` crate (audited) |
| License      | Apache-2.0 |

## Prerequisites

### Linux (Debian/Ubuntu)

```sh
sudo apt update
sudo apt install -y \
    libwebkit2gtk-4.1-dev \
    build-essential \
    curl \
    wget \
    file \
    libxdo-dev \
    libssl-dev \
    libayatana-appindicator3-dev \
    librsvg2-dev
```

On older Ubuntu (22.04) the package name is `libwebkit2gtk-4.0-dev`;
adjust accordingly.

### macOS

Xcode Command Line Tools:

```sh
xcode-select --install
```

### Windows

- [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) — pre-installed on Windows 11; on Windows 10 the Tauri installer fetches it.
- Microsoft Visual Studio C++ Build Tools

### All platforms

```sh
# Rust stable (≥ 1.85)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

## Build

From the workspace root:

```sh
# Development build — opens the GUI directly
cargo run -p btpview-gui --release

# Release build — produces a single executable
cargo build -p btpview-gui --release
# Binary: target/release/btpview-gui  (Linux/macOS)
# Binary: target\release\btpview-gui.exe  (Windows)
```

## Bundling (installers)

The `tauri` CLI produces native installers for each OS. Install once:

```sh
cargo install tauri-cli --version "^1.5"
```

Then, from the `crates/btpview-gui/` directory:

```sh
# Builds the release binary AND wraps it in a native installer
cargo tauri build
```

Output locations (under `target/release/bundle/`):

| OS      | Path                                           | Format |
|---------|------------------------------------------------|--------|
| Linux   | `appimage/btpview-gui_0.1.0_amd64.AppImage`    | AppImage (single file, runs anywhere) |
| Linux   | `deb/btpview-gui_0.1.0_amd64.deb`              | Debian package |
| macOS   | `macos/BTPView.app`                            | App bundle |
| macOS   | `dmg/BTPView_0.1.0_x64.dmg`                    | Disk image |
| Windows | `msi/BTPView_0.1.0_x64_en-US.msi`              | MSI installer |
| Windows | `nsis/BTPView_0.1.0_x64-setup.exe`             | NSIS installer |

The AppImage and `.app` are signed with the project's signing key
on release; CI verifies the binary against the reproducible-build
hash before publishing.

## Architecture

```
crates/btpview-gui/
├── Cargo.toml
├── tauri.conf.json          ← bundle identifier, CSP, allowlist
├── build.rs
├── src/
│   ├── main.rs              ← Tauri runtime + command registration
│   ├── btp_bridge.rs        ← ONLY place that calls into `btp` crate
│   ├── render.rs            ← block → HTML conversion
│   ├── history.rs           ← local history (~/.config/btpview/...)
│   └── commands.rs          ← #[tauri::command] surface
├── ui/                       ← frontend (HTML/CSS/JS, no framework)
│   ├── index.html
│   ├── styles.css
│   └── app.js
└── icons/                    ← bundling icons (PNG, ICNS, ICO)
```

The security boundary is enforced at three layers:

1. **Tauri allowlist** in `tauri.conf.json` — the frontend can call
   `shell.open` for `http(s)://` URLs only; everything else is
   blocked at the runtime.
2. **Content-Security-Policy** in `tauri.conf.json` — the webview
   cannot load external resources; only `data:` images and
   `'self'` scripts/styles.
3. **`btp_bridge::fetch_and_verify`** — the only function that
   touches the network. Every byte the user sees has passed through
   `Document::verify()` first.

## Adding a new operation

If the GUI needs a new host-side capability:

1. Add the function to `src/commands.rs` with `#[tauri::command]`.
2. Register it in `main.rs` inside `invoke_handler![…]`.
3. Call it from `app.js` via `invoke('command_name', { ...args })`.

There is no `eval` path, no untrusted-`innerHTML` path, and no
dynamic command registration. Adding a capability requires
recompiling.

## What this does NOT do (yet)

The Fatia 1 release covers static documents. Pending for later
fatias:

| Feature | Fatia | Status |
|---|---|---|
| Image rendering (PNG/JPEG/WebP) | 1 | ✓ done |
| Sandboxed HTML blocks | 1 | ✓ done (re-validates) |
| Local history | 1 | ✓ done |
| Fingerprint pinning per visit | 1 | ✓ done |
| Video playback | 2 | not yet — requires libmpv or platform-specific decoders |
| Android build | 3 | not yet — requires Tauri Mobile (alpha) |
| Trust-bundle (witness quorum) verification | 2 | not yet — currently single-key TOFU |
| Tabs / multi-document UI | 2 | not yet |
| BTP RR DNS resolution | 2 | not yet — currently host:port literal only |

## Known limitations

- **WebKitGTK 4.1 vs 4.0**: Ubuntu 22.04 ships 4.0; later distros
  ship 4.1. The `Cargo.toml` currently targets the version Tauri
  defaults to. If your distro has the other, set `WEBKIT2GTK=4.0`
  before building.
- **No screen reader testing yet**. The app uses semantic HTML so
  it *should* work, but it has not been verified with NVDA or
  VoiceOver. v0.1.x.
- **No automatic update**. v0.1 ships without the auto-update
  channel intentionally; the user must reinstall manually. This
  will be revisited once the project has reproducible-build CI.

## Contact

Vulnerabilities: <sac@securityops.co> · PGP: <https://securityops.co/.well-known/security.asc>

Project: <https://btp.securityops.co>

---

*In Code We Trust.*
