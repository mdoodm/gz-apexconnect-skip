# gz-apexconnect-skip

Skips the "Avalanche Apex Connect" account prompt in **Generation Zero** (Steam, Windows build), and
blocks the game's usage telemetry. Steam ownership, DLC and Steam Cloud are not touched. Tested under Proton on Linux.

**Status: pre-release (v0.2.0).** Only game build `17040772` (Steam) is verified for the prompt skip. On any other
build the prompt skip checks itself, logs why and does nothing. Telemetry blocking does not depend on the build.

## What it does

The game shows the Apex Connect screen again at the main menu until a "don't ask again" flag on its
social manager is set. The game's own "Do not create an account" choice sets that flag, but it is
only reachable when the game allows opt-out. This mod is a small proxy DLL that, after the game
starts, waits for the social manager to exist and sets that one byte in memory. No game file on disk is changed.

- It writes **one byte** and nothing else. It stops after 60 seconds of the byte staying set.
- It verifies the build first (PE timestamp, image size and a masked code anchor that must match exactly once).
- Every feature has a dry-run key that logs what it would do without writing.

## What you give up

The screen says the account gives the Cyberpunk outfit and the special in-game Assignments.
Without an Apex Connect account those stay locked. This mod skips the prompt only. It does not
unlock rewards, and it does not touch DLC or Steam entitlements.

## Install

1. Close the game. Back up `Documents/Avalanche Studios/GenerationZero/Saves/` first.
2. Copy `xinput9_1_0.dll` and `gz_offline.ini` next to `GenerationZero_F.exe`.
   (The release ini has `persist_optout=1`. If you build it yourself, copy `mod/gz_offline.ini.release`.)
3. **Linux/Proton only**, set the Steam launch option:
   `WINEDLLOVERRIDES="xinput9_1_0=n,b" %command%`
   Windows needs no launch option.
4. Start the game. `gz_offline.log` appears next to the exe and should say
   `build verified` and `keeper: +0x44 was 0 -> writing 1`.

To remove the mod, delete `xinput9_1_0.dll` and `gz_offline.ini`.

To try it safely first, set `persist_optout_dry_run=1`: it logs the match and writes nothing.

## Why xinput9_1_0.dll

The game does not import `dwmapi.dll`, so that common proxy name never loads. It imports
`XInputGetState` and `XInputSetState` from `XINPUT9_1_0.dll`, which this DLL forwards to the system copy.

## Telemetry blocking (on by default in the release ini)

The game sends usage events (start, heartbeat, close and similar) to `tracking2.avalanchestudios.com`.
The proxy hooks the game's `WinHttpConnect` and, for hosts listed in `block_hosts`, hands the game a
connection that points at a closed local port. The game sees an ordinary "connection refused", as if
you were offline, and nothing is sent. The default list is `tracking2.avalanchestudios.com` and
`metrics-web.avalanchestudios.com`.

- **What is not blocked:** `genzero-social.avalanchestudios.com` (the account service), Steam, and the DLC art CDN.
- **How it fails:** an earlier version failed the connection outright (a NULL handle) and the game exited.
  This version does not do that; the game ran for several minutes in a live session with it on.
- `http_log=1` logs every host the game connects to (once each) in `gz_offline.log`.
  `block_dry_run=1` logs what would be blocked and lets it through.
- Set `block_hosts=` to nothing to turn it off.
- `metrics-web` was not seen in a short session. The game also has its own `--metrics-disable` switch,
  which this repo does not use and which has not been tested here.
- This only covers connections made through `WinHttpConnect`. Anything sent another way is not affected.

## Optional patches (off by default)

`patch_pa` and `patch_pb` stop the screen being requested at all. Each applies only if its masked
pattern matches exactly once. The default (`persist_optout`) is enough on the tested build and is
what I recommend.

## Build

Needs `x86_64-w64-mingw32-gcc` and a host `gcc`. The tests read your own copy of the exe
(no game files are in this repo):

```sh
GZ_EXE="/path/to/GenerationZero_F.exe" mod/build.sh
```

## Limits

- Only Steam build `17040772` is verified. A different build may not match, and the DLL then does nothing.
- Under Proton the override must name `xinput9_1_0`. Wine has its own built-in copy; this proxy forwards to it.
- No online features of Apex Connect work without an account. That includes the rewards listed above.

## Repository

- `mod/` - proxy DLL source, build script, tests, ini files.
- `docs/analysis-notes.md` - reverse-engineering notes (RVAs, FACT vs INFERENCE).

No game files or extracted game assets are in this repo.

---

Assisted with AI tools.
