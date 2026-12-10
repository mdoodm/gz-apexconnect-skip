# Changelog

## v0.2.0 (pre-release)

- Telemetry blocking, on by default: hooks the game's `WinHttpConnect` (IAT patch of the exe's WINHTTP import)
  and points connections to `block_hosts` at a closed local port. Default hosts: `tracking2.avalanchestudios.com`,
  `metrics-web.avalanchestudios.com`. The account service is not listed.
- New ini keys: `block_hosts`, `block_dry_run`, `http_log`.
- Failing the connection with a NULL handle made the game exit (code -1), so blocked hosts get a valid handle
  to 127.0.0.1:1 instead. Verified live under Proton: main menu and a world session ran with tracking blocked,
  and the savegame was written.
- The log is now written under a lock, since the hook runs on game threads.
- 63 host checks, including the host-list matcher and the import-table finder run on a mapped copy of the exe.
- Not seen yet: `metrics-web` was not contacted in a short session.

## v0.1.0 (pre-release)

- First version: `xinput9_1_0.dll` proxy with `persist_optout`, which sets the Apex Connect
  social manager's "opted out" byte in memory so the prompt no longer returns at the main menu.
- Optional `patch_pa` and `patch_pb` (off by default).
- Build gate on Steam build `17040772`; dry-run key for every feature; log file next to the DLL.
- Verified in the live game under Proton on Linux: prompt gone at the main menu, one write, saves still written.
  Not tested on native Windows.
