# SYSTEM service: design and extension points

**Status.** Implemented: the `service` CLI (`install`/`uninstall`/`start`/`stop`/`status`/`run [--console]`,
`term-cli/src/service.rs`, Win32 in `winsvc.rs`), the pipe helper (`agent --helper --pipe`, `helper.rs`),
`DesktopScreen`/`DesktopInput` with the failure watchdog (`term-remote`), and the pure decisions in
`term-sshd/src/service.rs`. Verified unelevated: unit tests, the pipe tunnel test, `service run --console`.
**Not verified:** anything that needs SYSTEM for real (SCM install, cross-session token, `tscon`, lock-screen
capture). **Deviation:** the service serves the desktop tunnel only; shell/exec/sftp are refused
(`Config::desktop_only`) because the owner-logon-token path from rule 2 is not built yet. Restart on session events
happens only when the console session actually changed; lock/unlock/logon/logoff never restart the helper.

This was the design for the SYSTEM-privileged pieces, so the work has one shape.

## Goal

Run `term-sshd` and the screen agent as a LocalSystem Windows service, so a login works
at the lock screen, before anyone signs in, and after an RDP window is closed. See
[ARCHITECTURE.md](ARCHITECTURE.md) ("Built-in SSH server") for how the user-level `sshd`/`agent`
commands work today — the service reuses that code, it does not replace it.

## Why SYSTEM at all

The lock screen, the logon screen and a UAC prompt render on a separate secure desktop
(`winlogon`) that an ordinary user-mode process cannot open a handle to, by Windows
design. Reaching it needs a process running as SYSTEM (or `TrustedInstaller`) with
`SeTcbPrivilege`-adjacent rights to open that desktop. That is the one reason this needs
elevated, persistent code; everything else in the app stays user-level.

## Non-negotiable security rules

Whoever writes this must keep every one of these. They are not suggestions:

1. **One owner account, password only, with one exception.** Exactly the account named at install time.
   The exception is off by default: on a sumunjang client, a connection as `sumunjang-sso` with a one-time key may open
   the desktop agent and nothing else (no shell, command or SFTP). `mesh-agent` decides, over a pipe whose owner and
   server process must both be SYSTEM. No answer means no. See `docs/remote-sso-login.md`.
   `term-sshd` already enforces this (`term-sshd/src/auth.rs`); the service reuses it
   unchanged.
2. **Shell and sftp run as the owner, never as SYSTEM.** Use the owner's logon token
   (`LogonUserW`, kept only for sessions authenticated with the Windows password) with
   `CreateProcessAsUserW` / `ImpersonateLoggedOnUser` for every shell, exec and file
   operation. In separate-password mode there is no token, so shell/exec/sftp must be
   refused outright — only the desktop tunnel is allowed. This mirrors the existing
   `Authenticator` split in `term-sshd/src/auth.rs` (`FixedPassword` vs `win::Logon`).
3. **No TCP port for the SYSTEM capture helper.** It talks over a named pipe with a DACL
   restricted to SYSTEM. Today's loopback TCP port 7001 (`term-cli agent --listen`,
   `term-sshd/src/forward.rs`) stays for the user-level path; the service must not expose
   an equivalent TCP port, since that would let any local user reach a SYSTEM-capture
   process.
4. **Config and any password hash live under an admin-only ACL'd registry key.** Never a
   plaintext password, never a value readable by a standard user.
5. **Nothing secret in logs, stderr, or a command line.** Use `term_session::log::line`
   (`term-session/src/log.rs`) the same way `term-sshd` already does.
6. **Fail loud, never fail open.** A capture or impersonation failure ends the session with
   a clear reason; it must never silently fall back to running something as SYSTEM.

## Pieces to add

All new code lives behind `cfg(windows)` in `crates/term/term-sshd` and `crates/term/term-remote`,
wired up through a `term-cli service ...` subcommand family in
`crates/term/term-cli/src/commands.rs` (next to the `agent` and `sshd` commands there).
On a sumunjang client the Windows installer and `mesh-agent` (IPC `remote_host`) drive these commands.

### 1. CLI surface (`term-cli/src/commands.rs`, `main.rs`)

- `service install --owner <user> [--port N] [--agent-port N] [--password-file PATH | --password-stdin | --windows-password]`
  Needs elevation (check and exit with a clear message if not elevated). Registers the
  service (`CreateServiceW`, auto-start, restart-on-failure), writes config to an HKLM registry key
  (`KEY_PATH` in `term-cli/src/winsvc.rs`) with an ACL of SYSTEM + Administrators only, adds the
  firewall rule, starts the service. Idempotent. Before changing anything it refuses a port another program holds.
  `--password-stdin` reads the separate password from one line of stdin, `--windows-password` forgets it, and with
  neither the stored one is kept - unless `--owner` names another account, which is refused.
- `service uninstall`, `service start`, `service stop` — needs elevation.
- `service status` — no elevation needed; prints `not-installed` / `stopped` / `running`
  and exits 1/2/0 respectively. Callers (the installer, `mesh-agent`) rely on this contract.
- `service config` — needs elevation; prints `{"owner", "port", "has_password", "host_key"}` (public host key) as one JSON line, never the hash.
- `service run` — the SCM entry point (`StartServiceCtrlDispatcherW`). Add
  `service run --console` so the same logic runs in the foreground for testing without
  installing anything.

### 2. The service process

One process. It:

- Hosts `term_sshd::serve` (reuse as-is) on the configured port, from service start.
- Keeps one capture helper (`term-cli agent --helper --pipe <name>`) running as SYSTEM
  inside the **active console session**
  (`WTSGetActiveConsoleSessionId` + `DuplicateTokenEx` + `SetTokenInformation(TokenSessionId)`
  + `CreateProcessAsUserW` with `lpDesktop = "winsta0\\default"`, hidden, inside a job
  object so it dies with the service). Restarts it on exit and on
  `SERVICE_CONTROL_SESSIONCHANGE` (register with `SERVICE_ACCEPT_SESSIONCHANGE`): console
  connect, logon, logoff, lock, unlock, remote connect/disconnect.
- On `WTS_SESSION_LOCK` / `WTS_SESSION_LOGOFF` for the console session, nothing special is
  needed — the helper keeps running and keeps following the input desktop (see below).
- On a user session going `Disconnected` (an RDP window closed), runs
  `tscon.exe <sessionId> /dest:console` as SYSTEM (no password needed as SYSTEM), debounced
  ~1s, only for sessions actually in `Disconnected` state, never the console session itself.
  Log every call via `term_session::log::line`.
- Relays the existing `direct-tcpip` tunnel (`term-sshd/src/forward.rs::allowed`/`relay`)
  to the helper's named pipe instead of a TCP port, when the service is the one serving.

### 3. The capture helper (`term-remote`)

Add `term-cli agent --helper --pipe <name>` as a sibling of the existing
`agent --listen <port>` (`term-cli/src/commands.rs::agent`). It reuses
`term_remote::agent::run` (`term-remote/src/agent.rs`) completely unchanged — only the
transport (named pipe instead of `TcpListener`) and the `Screen`/`Input` implementations
differ.

Wrap `GdiScreen` and `SendInputs` (`term-remote/src/win.rs`) in a `DesktopFollower` that,
before every `grab()` and every `apply()`, does `OpenInputDesktop()` +
`SetThreadDesktop()` so capture and input follow whichever desktop is actually showing —
the normal desktop, the lock screen, or the UAC secure desktop. Check cheaply each frame
(desktop handles are cheap to open/compare). If capture or desktop-switch fails
repeatedly (3 failures, or 5s with no frame), send the viewer a `Bye` with a reason and
log it — do not hang silently. This is exactly the gap that made the existing viewer sit
on "Connecting..." forever; the connection-log work already in `term-session/src/log.rs`
and the `LoggedScreen` wrapper in `term-cli/src/commands.rs` show the pattern to extend.

### 4. Where the existing user-level mode still applies

`term-cli sshd` and `term-cli agent --listen <port>` keep working exactly as today
when run by hand — the service is additive, not a replacement. The one coordination point
is that when the service is installed and running, nothing should also start a
user-level `sshd`/`agent` on the same ports; check `service status` first.

## What to test without ever running as SYSTEM

Everything that is a pure function or runs at user privilege can and should be tested the
same way `crates/term/tests/sshd.rs` tests the rest of `term-sshd`:

- Config/argument parsing, password hashing (constant-time compare, as
  `term-sshd/src/auth.rs::FixedPassword` already does).
- Session-state decisions: which `SERVICE_CONTROL_SESSIONCHANGE` events should trigger a
  helper restart or a `tscon` call — pure functions over an enum, independent of the Win32
  calls.
- Pipe/desktop name construction.
- `service run --console` plus `agent --helper --pipe X` can run unelevated in a normal
  user session, so the pipe transport and the existing `term_remote::agent::run` protocol
  can be exercised end-to-end exactly as `crates/term/tests/sshd.rs` does for TCP — only the
  SYSTEM-specific pieces (service registration, token duplication across sessions, `tscon`,
  winlogon-desktop capture) are untestable without installing the service for real.
