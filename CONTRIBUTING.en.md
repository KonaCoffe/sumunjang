[한국어](CONTRIBUTING.md) | **English**

# Contributing to Sumunjang

Bug reports, documentation fixes and ideas are all welcome. Please write issues and pull requests in Korean.

## Before you start

- Unless the change is small, open an issue first so we can agree on its shape.
- The current behavior is described in [docs/design.md](docs/design.md) (overall) and [docs/frontend-design.md](docs/frontend-design.md) (screens), both in Korean.
  If you change behavior on purpose, update those documents too.
- All participation follows the [Code of Conduct](CODE_OF_CONDUCT.en.md).
- Report security issues privately, not in a public issue ([SECURITY.en.md](SECURITY.en.md)).
- Instructions read by coding agents are in [CLAUDE.md](CLAUDE.md).

## Development environment

You need Rust 1.96 (the workflows' `RUST_TOOLCHAIN`) and Node.js 22 or later. The server is developed on Linux, macOS and Windows,
the client on macOS and Windows.

Before opening a pull request, run the checks CI runs.

```bash
cargo check --workspace --exclude mesh-tray-agent --all-targets
cargo test --workspace --exclude mesh-tray-agent
cd crates/term && cargo test --workspace && cd ../..
cd web && npm ci && npm run build && npm run check && npx vitest run && cd ..
```

- Do not add new clippy warnings. The baseline is [`ci/clippy-baseline.json`](ci/clippy-baseline.json); if you removed warnings, lower the baseline too.

  ```bash
  cargo clippy --workspace --exclude mesh-tray-agent --all-targets --message-format=json | python3 ci/clippy_gate.py --key root --os macos
  ```

- `mesh-tray-agent` is Windows-only, so it is left out of the macOS and Linux checks. Check that Windows code compiles with `cargo check -p <crate> --target x86_64-pc-windows-gnu`.
- The user SSO screen `crates/server/mesh-identity/src/sso_ui.html` is generated. Do not edit it by hand; change `web/sso`
  and rebuild it with `cd web/sso && npm ci && npm run build`.
- `npm run dev -w app` serves the app screens in a browser with a fake backend. To run the client app with a fake agent, set `SUMUNJANG_FAKE_AGENT=1`.

The CI workflows and jobs are described in [docs/ci.md](docs/ci.md) (Korean).

## Please keep to these

- Server modules (`crates/server/*`) do not depend on each other directly; they meet only through the types and traits of `mesh-proto`. They are assembled only in `apps/sumunjang-server`.
- `mesh-proto` is the contract between modules. Do not remove fields or change their meaning; add new fields with `#[serde(default)]`.
  For a breaking change, bump `PROTOCOL_VERSION` and prefix the commit message with `proto:`.
- Deny by default. When a policy has no result or fails to compute, deny.
- Do not weaken authentication and token code (PKCE verification, `redirect_uri` and origin checks, token expiry, session cookie attributes).
- When you add a configuration field, update `Default`/`serde(default)` and [docs/server-config.md](docs/server-config.md) together.
- Split OS-specific code with `cfg(target_os = ...)` and hide it behind a single trait. If you changed the macOS side, check its Windows counterpart too.
- Do not commit secrets from `.env`, `data/`, `keys/` or production configuration.

## Branches

- `develop`: ongoing development and the default branch. Send pull requests here.
- `feature/<name>`: one feature. Branch from `develop` and merge back into `develop`. `fix/<name>` is fine for bug fixes.
- `release`: release preparation. `develop` comes in through a pull request, and the version (`workspace.package.version` in `Cargo.toml`) and release notes are finished here.
- `main`: what has been released. `release` is merged through a pull request, and the `main` commit is tagged `vX.Y.Z`.

```text
feature/* ──PR──▶ develop ──PR──▶ release ──PR──▶ main ──▶ tag vX.Y.Z
                     ▲               │              │
                     └──── PR ───────┘              │
                     └──────── back-merge ──────────┘
```

Fixes made on `release` also go to `develop` through a pull request. After a release, `main` is merged back into `develop` and `release`
so the three branches do not drift apart. `main` and `release` change only through pull requests.

## Pull requests

- One topic per pull request. Briefly describe what changes for users.
- Write commit messages in Korean, with a prefix such as `feat(server):`, `fix(web):`, `docs:`, `ci:`, `build:` or `proto:`.
- All the checks above must pass. CI currently runs only manually ([docs/ci.md](docs/ci.md)), so a maintainer runs the full workflows on the `release` pull request.
- By contributing, you agree that your code is published under the [MIT License](LICENSE).
