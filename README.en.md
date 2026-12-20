<p align="center">
  <img src="assets/brand/source/banner.png" alt="Sumunjang — self-hosted mesh VPN, SSO and remote access" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Rust 1.96" src="https://img.shields.io/badge/rust-1.96-orange.svg?logo=rust">
  <img alt="Server: Linux | macOS | Windows | Docker" src="https://img.shields.io/badge/server-linux%20%7C%20macos%20%7C%20windows%20%7C%20docker-lightgrey.svg">
  <img alt="Client: macOS | Windows" src="https://img.shields.io/badge/client-macos%20%7C%20windows-lightgrey.svg">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/design.md">Design (Korean)</a> ·
  <a href="CONTRIBUTING.en.md">Contributing</a>
</p>

<p align="center">
  <a href="README.md">한국어</a> | <b>English</b>
</p>

**Sumunjang** (수문장, 守門將) is a self-hosted **mesh VPN, SSO and remote access** server and client.
A single server binary written in Rust handles sign-in, per-device access policy, mesh control and relay, the remote desktop catalog and the admin console,
and a single macOS/Windows client app handles the VPN and remote access.
A *sumunjang* is the general who guards the gate. It decides, in one place, who may come in through which gate and how far they may go.

> [!NOTE]
> The first release is in preparation, and the API and configuration format may still change. For now, build from source
> or install from the bundles built by GitHub Actions ([docs/server-install.md](docs/server-install.md), Korean).

## Why Sumunjang?

- **One server does it all.** SSO, policy, mesh control, relay, STUN, HTTPS with ACME certificates and the web console run in one process.
  One line of the install script puts it on Linux (systemd), macOS (launchd), a Windows service or Docker.
- **Deny by default.** Groups are computed dynamically from user attributes, and access rights and egress routes are computed
  per device from the directory. When a policy has no result or fails to compute, access is denied.
- **Sign-in and access are one flow.** The same account opens the web console, the VPN and remote desktops, and users only see the targets they are allowed.
- **Remote access is built in.** SSH, SFTP, FTP, RDP and VNC, plus **Sumunjang Remote**, its own remote desktop protocol carried over SSH.
- **MIT licensed** and self-hosted. Accounts, policies and logs stay on your own server.

## Features

| | |
|---|---|
| **SSO** | OIDC, SAML and session sign-in, MFA, admin and user screens |
| **Directory** | Stores and validates users, devices and groups with an audit trail. Groups are computed from user attributes |
| **Policy** | Computes access rights and egress routes per device. No result or a failure means deny |
| **Mesh VPN** | Own control server and relay. The mesh IPv4 range is chosen at install time, explicitly or at random |
| **Exit nodes** | Only the subnets set in the server configuration leave through the chosen exit nodes, with failover when there are several |
| **Remote access** | SSH, SFTP, FTP, RDP, VNC, Sumunjang Remote |
| **Remote desktop catalog** | Shows each user only the remote targets they are allowed |
| **Web console** | Admin UI built into the server binary (Svelte 5 SPA) |
| **Client app** | Tauri 2 app (macOS, Windows). Privileged work is done by the OS service `mesh-agent`, and secrets go to a per-user vault |
| **VPN engines** | Tailscale, AnyConnect, FortiGate and AXGate engines besides the Sumunjang mesh |
| **Self-update** | Updates the client from signed update metadata |
| **Tailscale compatibility** (optional) | Off by default |

## Quick start

### Install the server

Run it in the folder of the install bundle (binary, `.sha256`, install script). It asks for the domain and email if you leave them out,
and for the first admin's user name and password if there is no admin yet.

```bash
# Linux · macOS
cd sumunjang-server && sudo bash install.sh install --domain mesh.example.com --email ops@example.com
```

```powershell
# Windows (PowerShell as administrator)
powershell -ExecutionPolicy Bypass -File .\sumunjang-server\install.ps1 install -Domain mesh.example.com -Email ops@example.com
```

How to get the bundle, the install options, updating and uninstalling are in [docs/server-install.md](docs/server-install.md).
The configuration fields are in [docs/server-config.md](docs/server-config.md) (both in Korean).

### Docker

```bash
docker run -d --name sumunjang-server --restart unless-stopped \
  -p 443:443 -p 80:80 -p 3478:3478/udp -v sumunjang-data:/var/lib/sumunjang \
  -e SUMUNJANG_DOMAIN=mesh.example.com -e SUMUNJANG_EMAIL=ops@example.com \
  -e SUMUNJANG_ADMIN_USER=admin -e SUMUNJANG_ADMIN_PASSWORD='<password>' \
  sumunjang-server
```

After the first start, remove `SUMUNJANG_ADMIN_PASSWORD` and recreate the container. The Compose file is
[deploy/docker/compose.yaml](deploy/docker/compose.yaml), and the environment variables are in [docs/server-install.md §8](docs/server-install.md).

### Client

The macOS `.pkg` and the Windows installer are built from [installer/](installer) ([docs/installer.md](docs/installer.md)).
The configuration and behavior of the client service `mesh-agent` are in [docs/client-agent.md](docs/client-agent.md).

## Build from source

You need Rust 1.96 (the workflows' `RUST_TOOLCHAIN`) and Node.js 22 or later.

```bash
git clone https://github.com/KonnaCoffe/sumunjang.git
cd sumunjang
cd web && npm ci && npm run build && cd ..
cargo build -p sumunjang-server --release
```

Client app (macOS, debug bundle):

```bash
cd apps/sumunjang-app && ../../web/node_modules/.bin/tauri build --debug
```

Tests and checks are listed in [CONTRIBUTING.en.md](CONTRIBUTING.en.md#development-environment).

## Project layout

| Path | Contents |
|---|---|
| [`apps/sumunjang-server`](apps/sumunjang-server) | The server binary. Modules are assembled only here |
| [`apps/sumunjang-app`](apps/sumunjang-app) | Tauri 2 client app (UI in `web/app`). Privileged work goes to `mesh-agent` |
| [`crates/shared/mesh-proto`](crates/shared/mesh-proto) | The only contract between server, client and modules (types and traits) |
| `crates/shared/mesh-store`, `mesh-common` | Persistent storage, shared configuration and crypto utilities |
| [`crates/server/mesh-identity`](crates/server/mesh-identity) | SSO (OIDC, SAML, sessions, MFA) |
| `crates/server/mesh-directory`, `mesh-policy` | Directory storage, validation and audit; per-device policy computation |
| `crates/server/mesh-control`, `mesh-relay`, `mesh-gateway`, `mesh-edge` | Mesh control, relay, exit nodes, public listeners and certificates (ACME) |
| `crates/server/mesh-desk`, `mesh-console`, `mesh-prefs`, `mesh-ts-compat` | Remote desktop catalog, console static files, user preferences, Tailscale compatibility |
| [`crates/client/mesh-agent`](crates/client/mesh-agent) | The client's privileged service (macOS launchd, Windows service) |
| `crates/client/engine-*` | VPN engines (mesh, Tailscale, AnyConnect, FortiGate, AXGate) |
| `crates/client/platform`, `mesh-vault`, `mesh-update`, `mesh-tray-agent` | OS abstraction layer, user vault, signed self-update, Windows tray |
| [`crates/term`](crates/term) | Remote access core (separate Cargo workspace, edition 2024) |
| [`web/`](web) | Svelte 5 SPAs (`console`, `app`, `ui-shared`) and the user SSO screens (`sso`, React) |
| [`deploy/`](deploy) | Server install scripts (Linux, macOS, Windows, Docker) and Linux backup |
| [`installer/`](installer) | macOS and Windows client installers |
| [`docs/`](docs) | Design and API documents. Start with [docs/design.md](docs/design.md) |

## Contributing

Please read [CONTRIBUTING.en.md](CONTRIBUTING.en.md) before opening a pull request. Report security issues privately
as described in [SECURITY.en.md](SECURITY.en.md). Issues and pull requests are written in Korean. Please follow the [Code of Conduct](CODE_OF_CONDUCT.en.md).

Branches flow `develop` (development, default) → `release` (release preparation) → `main` (released). Send feature pull requests to `develop`.

## License

[MIT](LICENSE). The remote desktop virtual display driver script (`crates/term/vdisplay`) fetches an external repository at build time,
and that driver is under its own repository's license.

<p align="center">
  <img src="assets/brand/source/mark.png" alt="" width="96"><br>
  <sub>The general who guards the gate.</sub>
</p>
