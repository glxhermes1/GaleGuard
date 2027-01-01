# WindBro

<p align="center">
  <img src="docs/windbro.png" alt="WindBro main screen" width="320">
</p>

A Python client for Windows that sends your whole PC through Windscribe's HTTPS proxy servers
(port 443), for networks that block normal VPN protocols. It follows the design of
[acylicide/access](https://github.com/acylicide/access) and runs on the sing-box engine.

Licensed AGPL-3.0-or-later (see LICENSE; it also ports logic from that GPL-3.0+ project).
It uses Windscribe's private client API with your own account. It can break if Windscribe
changes that API, and Windscribe's terms of service may restrict it. Use at your own risk.

## Security design

**Least privilege (Windows).** The app you interact with runs as a normal user. Only a small
helper (`win_helper.py`) is started with administrator access — once, when you press Connect —
and it does exactly three things with that power: run sing-box, arm the firewall kill switch,
and clean up. It accepts one authenticated connection from the app (a random token passed
through the UAC launch), refuses any config it does not recognise, forces the log and cache
paths, and runs the engine from a private, admin-only copy. macOS works the same way through
`mac_helper.py`.

**Fail-closed kill switch (Windows).** Before the engine starts, the helper installs
persistent Windows Filtering Platform filters: while armed, every new outbound connection is
blocked except loopback, traffic already routed into the tunnel, DHCP renewals, and the
engine's own TCP connections to the proxy IPs on port 443. The filters are persistent, so:

- the engine crashing or being killed does not open a leak — the app restarts it and traffic
  is blocked in the meantime (status shows "Not protected");
- the helper being killed, the PC rebooting or losing power leaves the filters armed — that
  is deliberate (fail-closed);
- if the app itself crashes, the helper holds the filters for 60 seconds in case the app comes
  back, then restores normal internet;
- when you disconnect or quit normally, the filters are removed.

If a previous session's kill switch is still armed (after a crash or a reboot), the app tells
you when it cannot reach Windscribe; press ↻ (Reset network) to restore internet, or Connect
to set the tunnel up again. Filters can also be removed manually: they belong to the provider
named "WindBro" (delete them with `netsh wfp show filters` or any WFP tool). Connections that
were already established *before* connecting are not torn down by the kill switch; only new
connections are covered.

**Credentials.** Your account password is never stored. The session and proxy credentials
are encrypted for your Windows account with DPAPI (with an app-specific entropy) or your
macOS login Keychain. The sing-box config — which holds the proxy credentials — goes to the
engine through stdin and is never written to a file. API requests only ever go to domains on
a strict allowlist (`windscribe.com`, `totallyacdn.com`, `deepstateplatypus.com` — the
Windscribe-owned registrable domains, including the dynamically discovered one), so a
tampered cache file or DNS answer cannot divert your password or session token to a
third party. TLS verification is the system default everywhere and is never weakened.

**The local probe proxy** (used to show your public IP) listens on 127.0.0.1 only, on a random
port, with random per-session credentials, so other programs on the PC cannot use your
Windscribe traffic through it.

**Logs** live in your profile (`%APPDATA%\WindBro\logs` on Windows,
`~/Library/Application Support/WindBro/logs` on macOS), not next to the program: the engine
log keeps warnings and errors only, size-capped with rotation. Nothing next to the exe needs
to be writable, so it can be installed in a protected folder.

**Supply chain.** sing-box is downloaded with a pinned SHA-256 of the official archive, and the
elevated helper re-verifies the engine's hash against the manifest `fetch_engine.py` wrote
before running it. CI pins its actions by commit SHA, exact dependency versions, publishes
the SHA-256 of the release zip, and fails the build if the exe ever asks for Administrator.

## Setup (Windows 10/11 64-bit, Python 3.10+)
    pip install -r requirements.txt
    python fetch_engine.py      # optional: the app also offers to download sing-box if it is missing
    double-click PyAccess.pyw   # run as a normal user; approve the admin prompt when you connect

## Setup (macOS, Python 3.10+)
Double-click `WindBro.command`. The first run installs the Python packages into `.venv`, and Flet downloads
its window (about 56 MB). Then use the app's "Download sing-box" button, or run
`.venv/bin/python fetch_engine.py`.

What is different on macOS:
- The app runs as you. Only the engine runs as administrator, through `mac_helper.py`. macOS asks for
  your password at the first Connect after opening the app. Quitting or crashing stops the engine.
- Turn off other VPN apps first. WindBro refuses to connect while one is on.
- No app skips the tunnel, WindBro included. Only local network addresses go direct.
- The tunnel becomes the system's DNS server. If a check shows that macOS isn't using it, the tunnel is
  closed instead of leaking your DNS lookups.
- The session is saved in your login Keychain, and the proxy credentials are never written to a file.
- There is no menu bar icon.
- The firewall kill switch is Windows-only; on macOS the routing-based switch of the original applies.

Logs: `%APPDATA%\WindBro\logs\log` (app errors) and `...\logs\engine.log` (engine warnings).

## Use
1. Sign in with your Windscribe username and password (2FA code only if you use it).
   If a puzzle appears, drag the piece into the gap yourself. It is never solved automatically.
2. All servers are ping-checked once at start. Best servers lists them fastest first (tap one to
   select it, or check them all again while disconnected). Then press Connect, and approve the
   administrator prompt for the engine helper.
3. Status shows "Protected" and your new public IP. Closing the window (or tray -> Quit)
   disconnects, disarms the kill switch and exits.

## What it does and doesn't cover
- TCP for every app. UDP is blocked while connected (games and calls won't work).
- DNS stays inside the proxy (fake-IP answers, DoH to 1.1.1.1 through the proxy). IPv6 is captured too.
- Private/LAN addresses go direct; this app's own API calls go direct while the tunnel is down and
  are simply blocked while it is up (nothing of the app needs them then).
- Kill switch (Windows): see "Security design" above — fail-closed on engine/helper failure,
  reboot and app crash; removed on clean disconnect. Not tested against: a filter driver
  that reorders WFP arbitration, and ICMP-only leaks (ping may still answer).
- Switching servers restarts the engine (a brief drop); the kill switch stays armed throughout.
- Your password is never stored. The session is saved encrypted for your Windows account
  (%APPDATA%\WindBro\secrets.bin); Sign out deletes it.
- The temporary engine config holds the proxy credentials only inside the helper's memory
  (stdin), never on disk.

## Files
main.py (start + Windows helper entry) · ui.py (Flet) · captcha.py · logsetup.py · windscribe_api.py (domain allowlist) ·
config_builder.py (probe auth) · engine.py (shared supervision) · win_engine.py + win_helper.py (Windows: elevated engine
+ kill switch) · mac_engine.py + mac_helper.py (macOS) · net_utils.py · secrets_store.py · tray.py · fetch_engine.py · tests/

## Remaining known risks
- The elevated helper trusts the app process that launched it (same user); a compromised app
  session could instruct it to connect elsewhere — but that session can already see everything
  you type, so this adds no new boundary.
- The kill switch blocks *new* connections at the connect layer; already-established
  connections are not force-closed, and raw ICMP echo is not covered.
- Windows itself (update, NCSI) shows "no internet" while the kill switch is armed: that is
  the intended behaviour.
- Domain allowlisting is only as trustworthy as the fixed DoH resolver (1.1.1.1) and the
  system's root store; a machine with an attacker-installed CA has bigger problems.
