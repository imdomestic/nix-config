# Rex

On 2026-10-24, Hank's Ghostty settings were migrated to Rex Beta 0.1.0
(build 1408) on praxic. `home/hank/modules/rex/default.nix` applies the same preferences
to Hank's macOS GUI homes, using the evaluated Ghostty settings as the source
for the dark theme and fonts. The light theme is
[Kanso Pearl](https://github.com/webhooked/kanso.nvim/blob/main/extras/ghostty/kanso-pearl),
as requested. The appearance selector remains under the user's control.

Rex's [Lua configuration](https://www.superlogical.com/rex/docs/customize/config)
controls keys and actions. Appearance lives separately in the
`com.superlogical.rex` user defaults domain. Home Manager's
`targets.darwin.defaults` manages the supported preferences; the activation
fragment handles only the custom-theme JSON stored as `NSData`, which that
module cannot encode. It preserves other custom themes and unrelated settings.
No original application configuration file is copied into this repository.

| Ghostty setting | Rex migration |
| --- | --- |
| Kanso background, foreground, cursor, selection and ANSI 0–15 | Kanso Zen custom theme; exact sRGB values |
| Light appearance | Kanso Pearl; exact upstream Ghostty colors |
| ANSI 16–255 | Standard xterm palette, matching Ghostty |
| RecMonoSmCasual Nerd Font Mono, size 15 | Terminal font and size |
| Menlo, then PingFang SC | Ordered fallback fonts |
| Bar cursor, no blinking | Bar, blink interval 0; applications may still change its shape |
| `macos-option-as-alt = true` | Both Option keys send Alt |
| Tabs in the title bar | Rex already uses horizontal tabs; kept its existing setting |
| Opacity 0.85, blur radius 20 | No numeric equivalent found in this build's settings; Rex glass controls differ |
| Cursor thickness 250%, `font-thicken` | No equivalent found in this build's settings |
| Alt+i quick terminal | No matching global quick-terminal action found; not rebound to another action |
| Shell integration, clipboard policy, click-to-move, TERM, auto-update | Application-specific behavior; no unverified mapping added |

On 2026-12-07 the rest of the Settings choices then present in the domain
were added at their values on praxic: terminal padding, copy on select and
rendering, window, tab and pane styling, the experiments, the Rex Server
switches (Remote Control among them) and the preview update channel.
Activation writes them each time, so a change made in Settings lasts only
until the next home switch. Left to Rex: the appearance selector, the
sidebar's collapsed state, window frames, the quick terminal's session,
recent paths, onboarding and shortcut prompts, the saved hosts
(`RexSync.servers`, `overlay/hosts/everywhere.json`, which carry Rex's own
IDs), and `~/.config/rex/ssh_config`, which `rex terminfo setup` writes.

Kanso Zen and Kanso Pearl were first imported through Rex's Settings → Themes →
Import; the Nix module keeps their IDs so activation updates those themes
rather than creating duplicates. Updating defaults through Home Manager on
another Mac may require reopening the Rex client before its appearance refreshes.

Kanso Ink and Kanso Mist were added the same day. Upstream's Ghostty ports
([extras/ghostty](https://github.com/webhooked/kanso.nvim/tree/1afbbb449aa0254823dbe1932e3cbb51886ff9fe/extras/ghostty))
differ from Zen only in the background, ANSI 0 and the selection background,
so the module derives them from the Ghostty Zen theme; all four Kanso themes
match those files exactly.

On 2026-12-07 the five Evergarden variants (Winter, Fall, Spring, Summer,
Lunar) were added as further custom themes, with IDs fixed in the module. Their
colors come from `home/hank/modules/palettes/evergarden.nix`, shared with nixvim
and pi; which color goes where (ANSI 0–15, cursor, selection) follows
[evergardentheme/ghostty](https://github.com/evergardentheme/ghostty/blob/5a814f683d69b4cf2279ecdbdda23b6aa0e81515/ghostty.tera)
with the green accent nixvim uses. That repository's generated themes predate
the current palette (Summer most of all), so they are not copied. Lunar has no
upstream terminal port and uses the same roles. Kanso stays the selected dark
and light theme; pick an Evergarden one in Settings → Themes.

Use `just hm-dry <host> hank` to review a home generation, and
`just hm <host> hank` when activating it. A system rebuild does not apply this
module. Rex remains separately installed; this module does not install the app.

## CLI path

`~/.local/bin/rex` points to the installed server's `Versions/Current` CLI.
That directory is already on Hank's PATH, so ordinary terminals can run `rex`
without a version-specific path. The app and server are not copied into Nix.

Inside Rex, `programs.zsh.initContent` restores `REX_BIN_DIR` to the front at
order 2000, after Nix and Homebrew initialization. This keeps the CLI matched
to the server that opened that terminal, including when it differs from
`Versions/Current`. `REX_BIN_DIR` is not added to `home.sessionPath`, and an
unset variable does not add an empty PATH entry. See the
[upstream PATH documentation](https://www.superlogical.com/rex/docs/automate/cli#path).

## Tmux keys

`init.lua` is written by the official Home Manager module (`inputs.rex.homeManagerModules.default`,
`programs.rex.config`) with `package = null`: the Rex app provides the CLI and server, and terminfo
and the ssh guard stay with `rex terminfo setup`. `home/hank/modules/rex/module.nix` adds
`programs.rex.bindings` and `extraConfig` on top and builds the Lua from them. Hank's bindings are in `home/hank/modules/rex/default.nix`. Home activation
checks the file and reloads an already-running local Rex server.

Each sequence starts with **Ctrl-b**, then the key below. Escape cancels a
pending prefix. **Ctrl-b Ctrl-b** sends a literal Ctrl-b to the terminal,
including to a nested remote tmux.

| Key after Ctrl-b | Action |
| --- | --- |
| h / j / k / l | Focus left / down / up / right, wrapping at an edge |
| H / J / K / L | Swap with the neighboring pane; focus follows the original pane |
| Arrow keys | Move a divider in that direction by 5% of its split |
| % / " | Split right / down |
| c | New tab |
| n / p / 1–9 | Next / previous / numbered tab |
| Tab | Last used tab in this session, like tmux's last-window |
| , | Rename tab |
| < / > | Move the current tab backward / forward |
| [ | Copy mode (see below) |
| z | Toggle pane zoom |
| o | Focus next pane |
| x | Close pane using Rex's normal close behavior |
| ! | Move pane into a new tab |
| s / $ | Choose / rename session |
| : | Rex command palette |
| d | Close the client window; sessions remain on the server |
| r | Check/reload Rex configuration |

This uses Rex's native key sequences. Its resize unit is a percentage, rather
than tmux's five rows or columns, and it does not reproduce tmux's 300 ms
repeat-key table. Press Ctrl-b for each new sequence. Existing macOS shortcuts
remain available. Tmux's scratch popup, resurrect and thumbs bindings are
not mapped to unrelated actions.

Rex has no last-tab action, and `init.lua` is never sent events, so **Ctrl-b
Tab** is two parts (`home/hank/modules/rex/last-tab.nix`). The launch agent
`org.nix-community.home.rex-last-tab` runs `rex do last-tab.lua --all`, which
writes each session's previously active tab to
`~/.local/state/rex/last-tab.json`. The `tab_last` action in `init.lua` reads
that file and, if the tab still exists, queues `session.select` for the app
with `rex.client.queue`. `rex.session.focus_window` is not enough: it moves the
server's active tab, but the app keeps showing its own. Because the switch is
queued for the client that pressed the key, `rex do tab_last` from a shell
does nothing. Without the agent the key
does nothing. Its log is `~/Library/Logs/rex-last-tab.log`. The agent exits
when the Rex server stops, and launchd retries every 30 seconds until the server is back.

## Copy mode

**Ctrl-b [** runs Rex's own `pane.copy_mode.enter` (the app's, from Rex 1.0.1):
vi keys over the pane's scrollback, in place. Its other actions
(`pane.copy_mode.*`, `rex -C <client> actions` lists them) are not bound here;
the app's built-in copy-mode keys apply. The script that showed the scrollback
in nvim is gone ([decisions.md](../decisions.md#rex-native-copy-mode)).

## Smart-splits with Neovim

**Ctrl-b Ctrl-h/j/k/l** (`smart_splits_focus`) and **Ctrl-Arrow** (`smart_splits_resize`)
pair with `smart-splits.nvim` + `rawnly/smart-splits-backend-rex` in Neovim.
When the foreground process matches `^%.?n?vim` (covering Nix's `.nvim-wrapped`),
Rex forwards `ctrl+h/j/k/l` or `ctrl+<arrow>` to Neovim via `pane.send_key`;
Neovim navigates or resizes its own splits and hands off to Rex at an edge.
Bare **Ctrl-h/j/k/l** pass straight through to the terminal (so **Ctrl-l** clears
the screen in shells, and **Ctrl-h/j/k/l** still trigger `smart-splits.nvim`
directly inside Neovim). **Ctrl-b h/j/k/l** remain unchanged as direct Rex pane focus.

## Shell integration

Rex reads OSC 7 (working directory) and OSC 133 (prompt and command marks),
but does not inject a shell integration, and Ghostty's own loads only inside
Ghostty. `rex.nix` adds a small zsh hook, active only when `TERM_PROGRAM` is
`rex`: it reports the directory and marks prompt start, input start, command
start and exit status. Without the hook `rex block call pwd` returns `{}`. The
prompt marks are what Jump to Previous/Next Prompt and the program status
protocol's prompt-time cleanup rely on; those were not yet checked in the app.

## Claude Code pictures

Claude Code 2.1.310 draws an image (a mod's `Image` element, for one) only
when the terminal answers its kitty graphics query and its XTVERSION reply
names `kitty` 0.28 or later or `ghostty`; anywhere else it draws the image's
alt text. Rex answers the query, but its XTVERSION is `rex <version>`, so
Claude Code drew text, although Rex's emulator is libghostty. On 2026-10-25 a
picture sent the way Claude Code sends one (`a=T,U=1`, kitty Unicode
placeholders) displayed correctly in a Rex pane, so the same zsh block sets
`CLAUDE_CODE_FORCE_TERMINAL_IMAGES=1`, the switch Claude Code reads in place
of that check, when `TERM_PROGRAM` is `rex`. A Claude Code started before the
variable was set keeps its own verdict until it restarts. Inside tmux in Rex,
`TERM_PROGRAM` is `tmux`, the variable is not set, and Claude Code's tmux
rules apply. Claude Code's own thumbnails (2.1.353 and later) need the variable
in Rex too: without it 2.1.358 drew none. The mod that draws math and pictures
in replies this way: [claude-code-mods.md](claude-code-mods.md#inline-media).

## Quick terminal on alt-enter

`alt+enter` is bound to `client.quick_terminal.toggle` in `init.lua`, which
shows or hides Rex's quick terminal over any app. Until 2026-12-07 AeroSpace
held `alt-enter` and used it to ask Rex, through the CLI and Remote Control,
for a new window; AeroSpace no longer binds the key, so Rex can register it.

## Tailnet access on praxic {#tailnet-access}

Hank's `home/hank/praxic.nix` loads `modules/rex/tailnet-relay.nix`. Its
Home Manager launch agent, `org.nix-community.home.rex-tailnet-relay`, forwards
TCP port 7297 on the Mac's Tailscale IPv4 address to the existing Rex Unix
socket. It starts at login and restarts after exit, retrying every 30 seconds
if Tailscale is not ready. It does not start or restart Rex itself.

Connect from Rex for iOS with Tailscale enabled, using
`http://praxic.inner.imdomestic.com:7297` (currently `http://100.64.0.9:7297`).
Terminals display on iOS through this relay since the iOS app update of
2026-10-31; build 1577 had connected but never completed the terminal data
handshake ([iOS data handshake](../incidents.md#rex-ios-data-handshake)).
The relay binds only the Tailscale address and accepts sources in
`100.64.0.0/10`; Tailscale encrypts the HTTP connection. As requested, every
tailnet device that network policy permits can connect. Rex sees the relay as
the local Hank user, so those devices have full access to Hank's Rex sessions,
without separate Rex authentication.

The Mac must be awake, Hank logged in, and the Rex server running. Logs are in
`~/Library/Logs/rex-tailnet-relay.log`. To inspect or restart the relay:

```sh
launchctl print gui/$(id -u)/org.nix-community.home.rex-tailnet-relay
launchctl kickstart -k gui/$(id -u)/org.nix-community.home.rex-tailnet-relay
```

## Login server on Linux {#login-server}

Superlogical invited Hank to the Rex Linux alpha on 2026-10-31. The `rex` flake
input follows the snapshot channel
(`https://pkgs.superlogical.com/rex/nix/snapshot.tar.gz`). The package host
names a fixed release URL in a `Link: rel="immutable"` header, and
`flake.lock` records that URL, so `just upp rex` moves to the newest snapshot.
The flake packages the prebuilt binary; `inputs.nixpkgs.follows` links it
against this repo's glibc and pam.

`system/modules/rex-login-server.nix`, loaded by the server profile and on
wherever the host has a `tsName` (every tailnet server: encore, gizmo, h310,
h610, r2s, r5s, r6s, rpi4, seraph, taipan, tank, tokyo), imports the flake's
NixOS module and runs `rex login-server` as root.
It listens on `tailnet://:7297` (opened on `tailscale0`), asks the host's
tailscaled who each caller is, and starts or reuses a Rex server for the
matching operating system account, as that account. Every account in the
host's registry entry is listed in `/etc/rex/accounts.jsonc`, reachable only
by the headscale login of the same name (`tailscale:<account>@imdomestic.com`)
and by the account's logins on the official tailnet
(`users.<account>.tailscaleLogins` in `home/<account>/user.nix`); each is
also that login's default account. Each person therefore sees only
their own sessions, without naming an account:
`http://tank.inner.imdomestic.com:7297`. A login with no account of its name
on the host, such as `max`, is refused. Giving someone access to another host
means adding their account to its `users` in `host.nix`.

The module also puts `rex` in the system profile, its `xterm-rex` terminfo
entry, and its ssh guard in `/etc/ssh/ssh_config` for every account. On
logind hosts an account's server is that person's ordinary personal server,
so `rex` in an ssh shell on tank shows the same sessions as the app.

A login with no account of its name on the host is answered "not in the
account policy", and asking for another person's account is refused with 403.
An old Rex client can reach its account and start the shell but never complete
the terminal data connection
([iOS data handshake](../incidents.md#rex-ios-data-handshake)); update the app.

## Personal server on marble {#marble}

marble does not run the login server. Its container shares Android's network
namespace, where the Tailscale app already holds the tailnet (`tun0`). The
container's own `tailscaled` cannot reach the internet there: its bypass rules
send traffic marked `0x80000` to the `main` table, which has no default route
on Android, and then to `unreachable` (seen 2026-12-24). The login server needs
that daemon to identify callers.

`home/hank/marble.nix` instead runs Rex's Home Manager service as hank, with
Rex's embedded Tailscale node, `marble-rex`. It needs no tun device, routes or
root, and admits only the Tailscale account that enrolled it. Enroll it once
with the link in `rex server status`. A home switch does not restart a running
server; `systemctl --user restart rex` does, and ends its sessions.

## Linux client {#linux-client}

Superlogical ships no Rex app for Linux, only the server and CLI. linwhite's
home on encore installs [rex-rune](https://github.com/shuv1337/rex-rune), an
unofficial MIT client in Rust that attaches to existing Rex servers; closing it
detaches and leaves the sessions running. It was chosen on 2026-12-30 over
writing a client: the official docs describe the control API but not the
terminal data stream, and rex-rune already implements both.

`home/linwhite/modules/rex-rune/default.nix` owns:

- `shortcuts.json`, from `home/linwhite/modules/rex/bindings.nix`, the same
  bindings as linwhite's Macs (prefix Ctrl-a). `d` is dropped: rex-rune has no
  `client.window.close`. The app only reads this file; shortcuts recorded in
  its Settings go to `workspace.json` and win.
- `themes/flat-white.json`, from the shared palette.
- the first `workspace.json` (theme, fonts, opacity). The app rewrites that
  file, so it is written only when missing: later changes to those Nix values
  reach an existing install only after deleting it.

The `rex-rune` input is in no nightly lane; move it with `just upp rex-rune`.
Client and server agree on an API revision at connect: this version speaks
0–64, and the packaged server 0–75 (`rex version`), so a newer server only
means that its newer features are missing here. The input keeps its own nixpkgs
and builds from source, because its Cachix cache is not trusted here.
