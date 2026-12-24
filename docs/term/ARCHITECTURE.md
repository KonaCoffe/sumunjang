# Remote access core (`crates/term`)

The remote access core of sumunjang: SSH, SFTP, FTP, RDP, VNC and Sumunjang Remote, with a CLI (`term-cli`).
The desktop app `sumunjang-app` links these crates as a library ([design.md](../design.md) 4.4).

## Layers

The core is a separate Cargo workspace (edition 2024) in `crates/term/`. Every crate below is a directory of that name
there. The root workspace excludes it; `apps/sumunjang-app` uses the crates through path dependencies
([design.md](../design.md) 5.1).

| Crate | Role |
|---|---|
| `term-model` | Connection tree: folders and sessions, `Conn` with no secrets, option validation against `schema/protocols.json` |
| `term-store` | Per-user JSON tree, atomic save (temp file then rename), export, import with fresh ids |
| `term-session` | The async traits `Opener`, `Launcher`, `Stream` and `Fs`, and the registry the protocols join |
| `term-proto-ssh` | Shells on `russh`: password, key, passphrase, known_hosts, PTY, jump host, forwards, agent |
| `term-proto-sftp` | `Fs` over `russh-sftp`, on the connection code of `term-proto-ssh` |
| `term-proto-ftp` | `Fs` over `suppaftp`, with explicit and implicit FTPS |
| `term-proto-rdp`, `term-proto-vnc` | External viewers: `mstsc` with a generated .rdp file, an installed VNC viewer. `sumunjang-app` draws RDP itself with IronRDP and uses these only for `embedded: false` |
| `term-proto-remote` | Sumunjang Remote over an ssh connection: starts the agent with `exec` or reaches a running one through a loopback port |
| `term-remote` | Sumunjang Remote agent (Windows screen capture, input, clipboard, virtual display), wire format, viewer (`view.rs`) and signed agent updates |
| `term-fsops` | Recursive transfer, remove and chmod on any `Fs`, and local listings |
| `term-serve` | The `serve` loop and its method table |
| `term-sshd` | A built-in SSH server on `russh`, so this PC is reachable without Windows' OpenSSH Server |
| `term-cli` | The executable: `list`, `add`, `rm`, `export`, `import`, `ssh`, `sftp`, `rdp`, `vnc`, `serve`, `agent`, `sshd` |

`sumunjang-app` calls the crates in process. `term-cli serve` offers the same operations to a front end that runs
the core as a child process and talks JSON lines over its stdio; the integration tests (`tests/serve.rs`,
`tests/replay.rs`) drive it that way.

## Serve protocol (one JSON object per line)

Requests carry `id`, `method`, `params`. Responses carry `id` and either `result` or `error`.
Events carry `event` and no `id`.

| Method | Params | Result |
|---|---|---|
| `tree.get` | none | root node |
| `tree.add` | `parentId`, `node` | node with id |
| `tree.remove` | `id` | `{}` |
| `tree.move` | `id`, `parentId`, optional `index` | `{}`; moves a node and its subtree into a folder, at that position among its children (the end when absent). The root, a folder into itself or below itself, and a non-folder target are refused |
| `tree.export` | `path` | `{}` |
| `tree.import` | `path`, `folder` | `{}` |
| `session.open` | `nodeId`, `password?`, `passphrase?`, `cols`, `rows` | `{sid, kind}`; kind is `terminal` or `external` |
| `session.write` | `sid`, `data` (base64) | `{}` |
| `session.resize` | `sid`, `cols`, `rows` | `{}` |
| `session.close` | `sid` | `{}` |

Events: `session.data {sid, data(base64)}`, `session.closed {sid, reason}`.

## Session options

Each protocol declares its settings as rows in `schema/protocols.json`: key, label, group, type
(`bool`, `int`, `string`, `text`, `enum`, `path`), default, choices, range. Values live in `Conn.Options` and are validated against those rows when a node is added or imported.

`schema/protocols.json` is maintained by hand; no generator writes it. `term-model` embeds it with
`include_str!` and serves it unchanged as `protocol.schema`. `Node.Note` and
`Node.Color` hold a comment and a tab accent for any session.

The app builds the MobaXterm-style new-session dialog from this schema: a row of protocol buttons, a
Basic tab (host, port, user, key file, name, folder) and one tab per option group. No per-protocol UI code.

| Method | Params | Result |
|---|---|---|
| `protocol.schema` | none | `[{id,label,defaultPort,fields,options}]` |
| `tree.update` | `node` (same id) | node; replaces name, note, color, conn |

## SSH, SFTP and FTP options

Where each option of `schema/protocols.json` takes effect in the Rust core. The lists `SSH_HONORED`,
`SSH_UI_ONLY` (`term-proto-ssh/src/options.rs`), `SFTP_HONORED`, `SFTP_UI_ONLY` (`term-proto-sftp`) and
`FTP_HONORED`, `FTP_UI_ONLY` (`term-proto-ftp`) record the same split, and `tests/options.rs`
fails when a schema option of these protocols is in neither list. An `ssh` tab's side panel and an `sftp`
node use the same connection code as the shell, so the connection options below apply to all three.

| Option | Protocols | Honored where |
|---|---|---|
| `connectTimeout` | ssh, sftp, ftp | Bounds dialing and authentication, through the jump host too (`Ssh::dial`; FTP control connection) |
| `keepAlive` | ssh, sftp | `keepalive@openssh.com` every N seconds; three unanswered end the session. 0 is off |
| `compression` | ssh, sftp | Offers `zlib@openssh.com`, `zlib`, `none`; off offers `none` only |
| `hostKeyCheck` | ssh, sftp | `tofu` records an unknown host and refuses a changed key. `strict` refuses an unknown host too. `off` accepts any key. Only `tofu` writes known_hosts. Applies to the jump host as well |
| `jumpHost` | ssh, sftp | `[user@]host[:port]`. Same password and key file; the user is the node's unless the string names one. SSH runs over a direct-tcpip channel of the jump connection. Errors from that hop start with `jump host user@host:port:` |
| `termType` | ssh | PTY terminal type |
| `agentForwarding` | ssh | Requests agent forwarding on the shell channel and relays to `SSH_AUTH_SOCK` (a named pipe on Windows), else `\\.\pipe\openssh-ssh-agent` on Windows. With the option on and no agent answering, the connect fails |
| `startupCommand` | ssh | Written to the shell, followed by a newline, once it opens |
| `forwards` | ssh | One per line: `L:port:host:port`, `R:port:host:port`, `D:port` (SOCKS5, CONNECT only). Local and SOCKS listeners bind 127.0.0.1, remote ones the server's loopback. They start with the session and stop when it closes. A malformed line or a port that cannot be bound fails the connect and names the line |
| `initialRemoteDir` | sftp, ftp | `fs.open` in `term-serve`: an existing folder (absolute, or relative to the server home) becomes `home`. Otherwise `home` is the server home and `homeNote` says why |
| `tls`, `insecureSkipVerify`, `disableEPSV` | ftp | FTP control and data connections (`term-proto-ftp`) |
| `initialLocalDir`, `showHidden` | sftp, ftp | UI only |
| `fontFamily`, `fontSize`, `scrollback`, `colorScheme`, `cursorStyle`, `cursorBlink`, `bell` | ssh | UI only |

## File browser protocol

`session.open` on an `sftp` or `ftp` node returns `kind: "files"` and no `sid`; the UI then calls
`fs.open`. An `ssh` tab shows a collapsible SFTP side panel (like MobaXterm) that calls `fs.open`
with the same node and password, which opens its own SFTP connection.

| Method | Params | Result |
|---|---|---|
| `fs.open` | `nodeId`, `password?`, `passphrase?` | `{fsid, home, homeNote?}`; `homeNote` explains why `initialRemoteDir` was not used |
| `fs.list` | `fsid`, `path` | `[{name,size,mode,modTime,isDir}]`, folders first |
| `fs.mkdir` | `fsid`, `path` | `{}` |
| `fs.remove` | `fsid`, `path`, `isDir` | `{}`; recursive for folders |
| `fs.rename` | `fsid`, `from`, `to` | `{}` |
| `fs.chmod` | `fsid`, `path`, `mode` (octal string such as `"755"`), `recursive?` | `{}`; recursive covers folder contents, skips links |
| `fs.transfer` | `fsid`, `direction` (`download`/`upload`), `remote`, `local` | `{tid}`; folders copy recursively |
| `fs.cancel` | `tid` | `{}` |
| `fs.close` | `fsid` | `{}` |
| `local.list` | `path` (empty: drives on Windows, home elsewhere) | `{path, entries}` |
| `local.mkdir` / `local.remove` / `local.rename` | like `fs.*` without `fsid` | `{}` |

Events: `transfer.progress {tid, name, done, total}`, `transfer.done {tid, error?}`.
Remote paths use forward slashes. Local paths use the OS form.

Semantics the table leaves open:

- Entries are `{name, size, mode?, octal?, modTime, isDir, isLink?}`. `mode` is the Unix string
  (`-rwxr-xr-x`) and `octal` the same bits as chmod writes them (`755`); both are absent when the server
  reports no permissions (FTP servers whose listing is not `ls -l` and whose MLSD lacks `unix.mode`).
  `isDir` is true for a link that points at a folder; `isLink` lets the UI mark it. `local.list` entries
  have the same shape; Windows has no mode bits, so files show `666` (`444` when read-only) and folders
  add execute.
- `fs.transfer` `remote` and `local` are the exact paths of the item on each side, never a destination
  folder: downloading `/a/b` to `C:\x\b` creates `C:\x\b`. An existing destination folder is merged into,
  an existing file is overwritten. Links to folders inside a tree are skipped.
- `total` in `transfer.progress` is the byte total of the whole tree and `done` is cumulative; `name` is the
  file in flight relative to the transferred item. `transfer.done.error` is `"canceled"` after `fs.cancel`.
  Progress is throttled to about ten events a second.
- `fs.remove` and `fs.chmod` with `recursive` do not follow links. `fs.chmod` fails with the server's reply
  when it refuses (FTP uses `SITE CHMOD`).

## Terminal interaction rules

- Drag selects and copies on mouse release (command terminals only).
- Right click pastes.
- Ctrl+Shift+C and Ctrl+Shift+V also copy and paste. Ctrl+C stays a signal.

## RDP and VNC options

Source of truth for keys, types and defaults is `schema/protocols.json`. The code is
`term-proto-rdp` (`file`) and `term-proto-vnc` (`command`). Each crate has `HONORED`
and `UI_ONLY` lists, and a test that fails when the schema gains an option that is in no list.

**Not observed.** `mstsc` and the VNC viewers were never launched while this was written. Every
.rdp key and viewer flag below comes from documentation as remembered. Tests check the generated text
and argument lists only. Rows marked "unsure" need a run against the real program before they are trusted.

### RDP (.rdp file written by `file`)

Every option is written even at its default, so the file alone decides the session. The file always
holds `full address`, `prompt for credentials:i:1` and `authentication level:i:2`. The password is never
written. Line breaks are rejected in host, user, domain and gateway.

| Option | .rdp line | Notes |
|---|---|---|
| `domain` | `domain:s:<v>` | Omitted when empty |
| `screen` | `screen mode id:i:2` (fullscreen) or `1` (custom) | Custom also writes `desktopwidth:i:` and `desktopheight:i:` |
| `width`, `height` | `desktopwidth:i:`, `desktopheight:i:` | Only when `screen` is custom |
| `colorDepth` | `session bpp:i:<16/24/32>` | |
| `smartSizing` | `smart sizing:i:<0/1>` | |
| `multimon` | `use multimon:i:<0/1>` | |
| `clipboard` | `redirectclipboard:i:<0/1>` | |
| `drives` | `redirectdrives:i:<0/1>` | When on, also `drivestoredirect:s:*` (unsure: whether the second line is needed) |
| `printers` | `redirectprinters:i:<0/1>` | |
| `audio` | `audiomode:i:` 0 local, 1 remote, 2 off | |
| `nla` | `enablecredsspsupport:i:<0/1>` | `authentication level:i:2` stays either way. Unsure: with `nla` off, mstsc may still negotiate CredSSP if the server requires it |
| `admin` | `administrative session:i:1` | Omitted when off |
| `gateway` | `gatewayhostname:s:<v>`, `gatewayusagemethod:i:1`, `gatewayprofileusagemethod:i:1`, `gatewaycredentialssource:i:0` | Only when set. Unsure: the value meanings of `gatewaycredentialssource` and whether `gatewayprofileusagemethod` is needed |

### VNC (arguments built by `command`)

`viewerPath`, when set, replaces discovery. The file must exist, else the error names the path.
The viewer kind comes from the file name: `tvnviewer` is TightVNC. `vncviewer` is UltraVNC when the path
contains `ultravnc` or `uvnc`, otherwise RealVNC. The otherwise case is the first `vncviewer` in
discovery order, so a renamed or relocated UltraVNC is treated as RealVNC. Any other file name is an error.

An option at its schema default adds no flag, so the viewer keeps its own setting. The target is
`host::port` for TightVNC and RealVNC and `host:port` for UltraVNC. No password is ever passed.

| Option | TightVNC `tvnviewer` | RealVNC `vncviewer` | UltraVNC `vncviewer` |
|---|---|---|---|
| `viewOnly` | `-viewonly=yes` | `-ViewOnly` | `/viewonly` |
| `colorDepth` 256 | `-8bit=yes` | `-ColorLevel=medium` | `/256colors` |
| `colorDepth` 64 | unsupported | `-ColorLevel=low` | `/64colors` |
| `colorDepth` 8 | unsupported | `-ColorLevel=verylow` | `/8colors` |
| `quality` low / medium / best | `-jpegimagequality=2` / `5` / `9` | `-PictureQuality=low` / `medium` / `high` | unsupported |
| `scale` (not 100) | `-scale=<n>` | `-Scaling=<n>%` | unsupported |
| `shared` off | unsupported | unsupported | unsupported |
| `viewerPath` | chooses the program | chooses the program | chooses the program |

Every flag in this table is unsure. Least sure are the RealVNC `-PictureQuality` and `-ColorLevel`
names and values, the TightVNC `-8bit` switch and `-jpegimagequality` numbers (the levels are a guess),
and the UltraVNC colour switches. `shared` has no known flag in any viewer, so `shared: false` is dropped.
A dropped option is silent: the launch still succeeds. The pairs are the Rust const
`UNSUPPORTED_BY_VIEWER`, and a test checks that each one adds no argument.

## Built-in SSH server

`term-cli sshd [--port N] [--agent-port N]` listens on 0.0.0.0, port 2222 by default, until killed. It
writes diagnostics to stderr only and exits non-zero when the port cannot be bound. It runs only on Windows.

- Login is by password (or, on a sumunjang client, by a one-time key that `mesh-agent` approves, see
  [SERVICE-DESIGN.md](SERVICE-DESIGN.md) rule 1), checked with `LogonUserW` as a network logon. Only the account that runs the
  server is accepted, named bare, as `DOMAIN\user` or as `user@domain`, in any case. Empty passwords are
  refused. Each failure takes about a second. The third failure on a connection ends it. Ten failures from
  one address within ten minutes block that address for ten minutes. A connection that has not logged in
  after 60 seconds is dropped. Passwords are never logged.
- The host key is ed25519, made on first start as `sshd_host_key` in the config folder
  (`SUMUNJANG_TERM_CONFIG` or the per-user default). On Windows only its owner and SYSTEM can open it. Later
  starts reuse it, so known_hosts entries stay valid.
- A shell request runs Windows PowerShell (else cmd) under ConPTY, with window-change resizing it. `exec`
  runs `cmd /c`, streams stdout and stderr, and returns the exit status. Both start in the user profile
  folder. `env` requests are refused and ignored.
- The `sftp` subsystem serves this machine's files. Paths look like `/C:/Users/me`; backslashes and
  `C:/x` are accepted too, a path without a drive is on the home folder's drive, and `.` is the home folder.
- `direct-tcpip` may reach only 127.0.0.1 or localhost at the agent port (7001 by default), which is what
  Sumunjang Remote uses. Remote forwarding, X11 and agent forwarding are refused.

## Sumunjang Remote wire (version 5)

`term-remote/src/wire.rs` defines `u32 length | u8 type | payload`, big-endian, over the ssh channel. Tests pin
the bytes.

- Screen. The agent sends `Hello` (size) and `Frame` (changed tiles, deflate). The viewer sends `View` (pixels it can
  show) and the agent shrinks the picture to fit; `View` of 0x0 ("Actual size") sends the screen at its own size, which
  the viewer pans at the window edges. `Resolution` ("Virtual display") makes the agent plug in
  a monitor of that size through the Indirect Display Driver (`vdisplay.rs`, built by `vdisplay/build-driver.ps1`)
  and make it the primary one, so the taskbar, new windows, the capture and the mouse mapping all follow it. `0x0`, or
  the end of the session, unplugs it and puts the physical monitor back as primary at its old place. Without the driver,
  or without the service's rights, the agent answers with a `Notice` and leaves the real screen alone; it never changes
  the physical monitor's mode, which blurs the remote PC's own screen.
- Pacing. The viewer sends `Ack` per drawn frame and one after each `Hello`. Once the first `Ack` arrives the agent
  (`flow.rs`) measures the round trip and the rate the link delivers, and keeps at most "rate × (shortest round trip +
  40 ms)" bytes and 4 frames in flight. While it waits it does not capture, so the next frame is the difference from
  the last one sent: the union of the skipped frames' changes. When one frame keeps taking over 120 ms to cross the
  link it sends the picture at 0.75 and then 0.5 of its size, and goes back after 3 calm seconds. A viewer that never
  acknowledges (version 2) is not paced. Measurements: [remote-performance.md](../remote-performance.md).
- Version 5: cursor. A version 5 viewer sends its own `Hello` (version, size 0x0) as soon as it connects; a version 4
  agent ignores it as a non-input message. Until it arrives (the agent waits up to 100 ms) the agent announces 4, since
  a version 4 viewer refuses a higher `Hello`; once it arrives it sends a version 5 `Hello`. Then the agent sends
  `CursorShape` (id, hotspot, BGRA up to 256x256) once per shape and `CursorPos` (position in the sent picture,
  visible, id) at most every 8 ms, between frames, and the viewer draws the cursor itself. The picture never carries
  the cursor. To a version 5 viewer the agent also sends `CopyRect` (move a rectangle of the viewer's screen) right
  before a `Frame` when part of the screen scrolled or a window moved (`moves.rs`), and the frame carries only what scrolled in.
  The viewer side lives in `term-remote/src/view.rs`; version 4 viewers keep working.
- Input. `Key` carries scan codes. The viewer installs a low level keyboard hook while its view has focus (the
  "Shortcuts" toggle) so Win, Alt+Tab and the like reach the remote PC. `Sas` asks for Ctrl+Alt+Del, which Windows
  honors only from the service-mode helper.
- Clipboard. Either side sends `ClipText` when its clipboard changes. Files go as `ClipFiles` (a flat list of
  entries) followed by `FileChunk`s of 32 KiB; the receiver rebuilds them under a scratch folder and puts them on its
  clipboard once complete. The transfer starts at copy time, so a selection over 1 GiB or 20 000 entries is not
  offered. The receiver refuses paths that are absolute, climb with `..`, or hold characters Windows rejects. A side
  does not send back what it just stored. Files dropped on the remote screen are sent the same way and pasted at the drop
  point. A SYSTEM agent keeps received files under the Public folder, which the signed-in user can read.
- Version and update (4). The viewer sends `Version` (its Sumunjang version) after the first `Hello` and only to an agent that
  announced 4, since an older agent ends the session on a message it does not know; the agent answers with its own. A
  viewer whose app carries a newer agent program (`term-cli.exe` with `term-cli.exe.update`, written by
  `term-cli update-sign`) sends `UpdateOffer` (version, size, SHA-256, signature), then `UpdateChunk`s and `UpdateEnd`; the
  agent answers with `UpdateStatus` (`Refused`, `Ready`, `Installed`, `Failed`). The agent accepts a program only if
  its Ed25519 signature over version, size and hash verifies against the release public key built into
  `term-remote/src/update.rs`, the version is higher than its own, and every byte arrived with the same hash: an SSH
  login alone must not be enough to run a program of one's choosing as SYSTEM. It sets its old program aside as
  `term-cli.exe.old`, copies the new one in, restarts the Sumunjang service from a scheduled task, and ends the session; the
  viewer then reconnects. The private key (`update-signing.seed`) stays outside the repository, and
  `term-cli update-key` and `update-sign` print the public half and write the `.update` file. The agent version is
  `workspace.package.version` in `crates/term/Cargo.toml`.
- Reconnecting. A session that ends without the user closing it keeps its tab, with a reason and a Reconnect button.
  `ReconnectPolicy` decides what happens by itself: a dropped connection is tried again at 2, 4, 8, 15 and 30 seconds; an
  agent that just updated every 5 seconds for a minute; an orderly end (the remote user ended it, or another viewer took
  the screen) and a refused login never, so two viewers do not trade a screen and a wrong password is not tried until the
  account locks. A first connection that fails also stays as a tab with the button.

## Secrets

The tree file holds host, port, user and key file path only. Passwords and passphrases are
supplied per connection and are never written. Exports are therefore safe to share.

## Protocol scope

| Protocol | v1 |
|---|---|
| ssh | in-process via `russh`, PTY, resize |
| sftp | in-process via `russh-sftp`, file browser and interactive prompt (`ls cd get put mkdir rm`) |
| ftp | in-process via `suppaftp`, file browser, FTPS |
| rdp | external viewer (`mstsc` with generated .rdp) |
| vnc | external viewer (first of TightVNC, RealVNC, UltraVNC found) |
