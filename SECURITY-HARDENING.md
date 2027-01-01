# WindBro Security Hardening — Implementation Report

**Fork:** glxhermes1/GaleGuard · **Base:** rasool-mrr/windbro @ d9b86a0 · **Date:** 2027-01-02
**One patch series on `main`, ending at commit `b02a8a4` ("tests: patch net_utils.resolve_hosts…")**
**All CI runs green: final run #53195449663 — 43 tests OK, build OK, artifact published.**

---

## What changed

### New files
| File | Purpose |
|---|---|
| `win_helper.py` | The only elevated component on Windows (stdlib-only, runs with `python -I -S` like mac_helper). Runs sing-box, owns the WFP kill switch, manages the engine by PID. |
| `win_engine.py` | App-side Windows engine: launches the helper through UAC (`runas`), authenticated loopback IPC (random token), arming before start, supervised restarts without further prompts. |
| `tests/test_win_security.py` | Domain allowlist, config validation, kill-switch filter set, probe auth, DPAPI migration; live WFP and helper end-to-end tests (elevated runner). |
| `tests/mock_engine.py` | sing-box stand-in for the helper tests (stdin config, "sing-box started" on stderr, BADCONFIG/EXITEARLY markers). |

### Modified files
| File | Change |
|---|---|
| `main.py` | Removed whole-app elevation; `--win-helper` entry point for the helper. |
| `engine.py` | Shared supervision base (start/_supervise/_RemoteProc); platform engines subclass it. |
| `config_builder.py` | `ProbeAuth`: the probe proxy gets a random port + random per-session credentials. |
| `net_utils.py` | `public_ip_via_tunnel(proxy_url)` uses the current launch's credentials. |
| `windscribe_api.py` | Strict domain allowlist (`is_trusted_api_domain`) applied to the cache, static and dynamically discovered domains; untrusted ones are never contacted. |
| `secrets_store.py` | DPAPI entropy (with migration from the old format); save/clear failures are raised/logged, no longer swallowed. |
| `paths.py` | Logs moved to `%APPDATA%\WindBro\logs` (works in read-only installs); `STATE_DIR` (ProgramData) for the helper's state files. |
| `ui.py` | Passes the probe URL; surfaces credential-save failures and the stale-kill-switch hint; engine `shutdown()` on quit; "lost" state explains the fail-closed switch. |
| `fetch_engine.py` | Writes a SHA-256 manifest of the installed engine, verified by the elevated helper. |
| `mac_engine.py` | Only: `_RemoteProc` moved to `engine.py`, probe auth added to the config it builds. macOS behaviour otherwise unchanged. |
| `requirements.txt` | Exact pins (psutil==7.2.2, pystray==0.19.5, keyring==25.7.0, Pillow==13.0.0). |
| `.github/workflows/build.yml` | Actions pinned by commit SHA; elevated-runner assertion; mock-engine build + full test suite; manifest check (asInvoker, no requireAdministrator); release publishes the zip's SHA-256; always-sweep cleanup; job timeout. |
| `README.md` | Security design, kill-switch behaviour and recovery, remaining risks; license text corrected to AGPL-3.0-or-later. |

---

## Audit findings → resolution

| Audit finding | Resolution | Evidence |
|---|---|---|
| **H1** whole GUI runs elevated | The app runs as a normal user; only `win_helper.py` gets UAC, does three things (engine, kill switch, cleanup), validates every config, forces log/cache paths, private admin-only engine copy, token-authenticated IPC | Built exe is `asInvoker` (verified in CI and by inspecting the artifact); helper rejects malicious configs (CI test) |
| **H2** no fail-closed kill switch | Persistent WFP filters armed before the engine starts: block-all outbound except loopback / tunnel (TUN local address) / DHCP / engine→proxy:443. Survives engine crash, helper kill and reboot; 60 s grace after an app crash; disarmed on stop/quit/reset; stale state surfaces in the UI | Live CI test: connect to a restricted address is blocked and fails fast, loopback still works, filters persist after process kill, sweep restores connectivity |
| **H3** credentials written to disk | Config goes to sing-box through **stdin** on Windows (same as macOS); the temp file path is gone from the code | Helper e2e: mock engine receives config on stdin; no config file written |
| **M2/M7→4** unvalidated API domains | Allowlist of Windscribe-owned registrable domains (`windscribe.com`, `totallyacdn.com`, `deepstateplatypus.com` — the TXT record's current value); strict hostname syntax; cache and dynamic answers rejected if untrusted | Tests: evil/lookalike/URL/unicode inputs rejected; login refuses to send credentials when only an untrusted fallback exists |
| **M1/M5→5** taskkill by image name | PID-based lifecycle everywhere; leftover kills verify PID + image path + creation time | Helper e2e: engine crash (taskkill /PID) → `exited` event → restart by the same helper |
| **M4→6** engine logs | `%APPDATA%\WindBro\logs\engine.log`, WARN/ERROR only, 1 MB × 2 rotation; no writes next to the exe | Helper e2e: info line absent, error line present in the rotated log |
| **M5→7** open probe proxy | Random port + random credentials per launch; helper refuses any config without probe auth or a non-loopback listen | Config-validation tests + helper e2e |
| **L3/M3→8** silent store failures | save() raises and the UI shows a notice; DPAPI entropy added, old blobs migrated on read | DPAPI tests (round-trip, migration) on the CI runner |
| **M6→9** CI hardening | Actions at commit SHAs (checkout d23441a4, setup-python ece7cb06, upload-artifact b7c566a7); exact dependency pins; release publishes SHA-256 (`1563de46…`); build fails if the exe demands admin | Workflow + green run |
| **L1** quoting in `elevate()` | `elevate()` is gone with the app elevation; the helper launch quotes each argument | Code |
| **L7** license mismatch | README now says AGPL-3.0-or-later, matching the LICENSE file | README |

Not addressed (documented as remaining risks): certificate pinning for the API (M7) — kept out to avoid breaking on Windscribe CA changes; L2 (env override), L4 (PIL size cap), L6 (TUN address overlap) — unchanged behaviour by design; see "Remaining risks".

---

## Test results (CI run #53195449663, windows-latest, elevated)

- **43 tests, OK (1 skip: macOS-only suite).** Includes:
  - domain allowlist (trusted/untrusted/rejections/never-leak-credentials),
  - config validation (9 rejection cases + valid config),
  - kill-switch filter-set shape and restriction,
  - probe auth in the built config,
  - DPAPI round-trip + entropy migration + save failure raising,
  - **live WFP**: 8 filters armed → blocked connect fails fast (<1 s, not a SYN timeout), loopback permitted, filters persist after killing processes, disarm restores control connectivity, sweep → 0 filters,
  - **helper end-to-end**: token-authenticated IPC, arm ok, engine started from stdin config, crash + PID restart, bad config rejected by engine check, unauthenticated probe rejected by the helper, quit disarms + marker removed,
  - build checks: exe manifest `asInvoker`, `requireAdministrator` absent (also verified directly in the published artifact), SHA-256 of the zip published.

## What was NOT tested (be clear about it)

- A **real reboot** (impossible in CI): persistence across reboot relies on the documented WFP persistent-object semantics (FWPM_FILTER_FLAG_PERSISTENT + persistent provider/sublayer). The filters were verified to persist beyond the death of every process involved, which is the same store.
- The **real UAC prompt** path (`ShellExecuteW runas`): the CI runner is already elevated, so the helper was launched directly. The dev-mode launch line is the same code path minus the prompt.
- The **real sing-box engine** behind the helper (mock engine used): the TUN traffic path itself, and therefore the TUN-source permit under a live tunnel, was not exercised.
- ICMP and non-connect-layer leaks; the kill switch covers the ALE connect layers (TCP/UDP/ICMP echo as arbitrated there).
- The macOS suite was updated but not executed (no macOS runner); it is skipped on Windows.

## Remaining risks (also in README)

- The elevated helper trusts its launching app session (same user); that session can already see everything typed, so no new boundary is crossed, but a compromised app session can steer the helper.
- Already-established connections are not force-closed when the kill switch arms; only *new* connections are covered.
- If the app is uninstalled while the kill switch is left armed (crash + power loss), internet stays blocked until "Reset network" (or a new helper, or deleting the provider's filters) — that is the intended fail-closed trade-off.
- Domain allowlisting trusts the fixed DoH resolver (1.1.1.1) and the system root store.
