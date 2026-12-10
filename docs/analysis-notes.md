# Generation Zero: Apex Connect signup gate - static analysis of the exe

Offline only. The game was never launched, no game file was modified. Work copy: `work/gz.exe`
(sha256 prefix `f8db1f45df1f83fc`, identical to the Steam install; Steam buildid 17040772, app 704270).
Tools (mine, read-only): `tools/sx.py` (xrefs/disasm/pdata, capstone+pefile in `.venv`), `tools/sfind.py`,
`tools/vt.py` (RTTI -> vtable), `tools/pat.py` (masked pattern builder + uniqueness count).
Other tools in `tools/` and `docs/data-and-research.md` belong to a parallel worker (data/GFX route).
RVAs are relative to ImageBase 0x140000000. FACT = read in the binary. INFERENCE = my reading, not run.
REA MCP was loaded but has no decompiler provider here (no Ghidra/IDA/Hopper configured), so everything is capstone disassembly.

## 1. PE / DRM (task 1)

FACT: x64, ImageBase 0x140000000, EntryPoint RVA 0xa7280, DllCharacteristics 0x8160 (ASLR + NX, reloc section present).
Sections: .text 0x1000 (0x1b3b44f, entropy 6.49), .rdata, .data, .pdata (0x2b64000, complete), _RDATA, .rodata,
.rsrc (0x2c71000, entropy 7.99, 0x28800 bytes, not inspected), .reloc. Imports include steam_api64.dll and WINHTTP.
FACT: no `.bind` section, entry point is in .text, .text disassembles cleanly. So no SteamStub-style wrapper.
INFERENCE: the exe on disk is plain code. A disk patch is technically possible, but the project rule is in-memory
(dwmapi/version proxy), and the game also has a loose-file `dropzone` loader (`--vfs-fs`, see other doc), so no disk
patch is planned. In-memory patching after start is not needed for DRM reasons, only to leave the exe untouched.
Unknown: whether the game checks its own exe hash (no integrity strings seen; no EAC/BattlEye).

## 2. Classes, vtables, handlers (task 2)

All FACT unless marked.

| item | RVA |
|---|---|
| `CApexConnectSignup` vtable (+ secondary at +0x50) | 0x1cdd4d8 (0x1cdd578) |
| ctor / factory (object size 0xa8, singleton ptr 0x2adfb88) | 0xbafdb0 / 0xbc1bc0 (registered from 0x3c5d0) |
| slot 2 per-frame Update | 0xbf5d60 |
| slot 4 event handler (hash switch) | 0xbd1060 |
| slot 22 (other handler, reads `m_AllowOptOut`) | 0xbd1550 |
| `CAvalancheAccount` vtable | 0x1ce68d0; ctor 0xc10570 / factory 0xc1fab0; Update 0xc647c0; event handler 0xc29f20; handler2 0xc313d0 |
| `CSocialManager` (RTTI 0x29524f0, vtable 0x1c58ac8, size 0x2d0) | global ptr `0x2abebe8`; Init 0xa00250 (called from 0x75f9f0 unconditionally); event handler 0x9f6030; per-frame Update 0xa03110 |
| social HTTP client (member `[mgr+0xf0]`) state getter / state enum | 0xd6ae10 reads `[client+0xe0]` |

CSocialManager fields (INFERENCE from use): `+0x3c` KPI-sent, `+0x3d` KPI-sent (state 0x11), `+0x3e` one-frame
"user dismissed" pulse (cleared every Update at 0xa03158, read by tiny getter 0x9f87a0), `+0x3f` "signup requested",
`+0x43`, `+0x44` **opted out / social disabled (sticky)**, `+0x46`, `+0x47`, `+0xc0` cached client state,
`+0xf0` client.

Client state values seen (FACT = written at these sites; names are INFERENCE):
1 = not logged in (ctor 0xd6b233, logout 0xd69cf0), 5 = logging in (0xd6a337), 6 = creating account (0xd6bf4b),
0xd = logged in (set after the login reply with a `token` field, 0xd68c0d), 0xe = login failed/offline
(0xd74195, only from 0x10 or 1), 0x10 = silent re-login (0xd6bfc6), 0x11 = "needs signup" (0xd75231), 0x12, 0x14, 0x16, 0x18.

Signup-screen event handler 0xbd1060 (FACT: event ids are 32-bit hashes in `edx`; hash function not identified, so the
button-to-hash mapping is INFERENCE from the callee):
| hash | action | sets `[screen+0x60]` |
|---|---|---|
| 0x882c2bc7 | `CSocialManager::Login(email,password)` via 0x9e8d80 -> client 0xd6a390 -> 0xd6a260 | 1 |
| 0x61e919eb | create account (0x9f9d00 -> client 0xd6beb0, state 6) | 2 |
| 0x24f2dda0 | submit name/field (0x9ee4c0 -> 0xd6a5d0, state 0x16) | 3 |
| **0xa7d0d0c3** | **Create Limited Account**: 0x9eb230 -> client 0xd6a3b0 | 1 |
| 0x28f32a52 | 2-string call 0xa04940 (INFERENCE: link-to-Steam variant) | 5 |
| 0xfc6ed40f | `NextPolicy` | n/a |
| 0xf4ccf433 | init, reads `m_HidePoliciesBackButton` | n/a |
| 0xbc435e64 | Back/Cancel -> 0xbc0150 -> 0x9eb930 (sets `+0x3e=1`, `+0x43=0`, `+0x3c=0`, logout if not 0xd) | 0 |
| 0x90f9c1a0 | reset | 0 |

**Limited Account** (FACT): client 0xd6a3b0 builds the account id with `"%s-%s-%s@avasocial-temp-account"` (string at
.rdata 0x1d082e8) from two client strings (`[client+0xf0]`, `[client+0x208]`) and a fresh value from 0xde64a0 (two calls),
then logs in through the same path as a normal login (0xd6a260 -> state 5 -> HTTP). INFERENCE: the id is regenerated
each time (random part), so it needs the server and cannot be "remembered" locally.

Tiny getter that the frontend uses: `0x9f87a0` = `movzx eax,[rcx+0x3e]; ret`. Another status helper `0xca41d0`
maps (platform ok, `+0x3e`, state) to 0 (none) / 1 (pending) / 2 (logged in).

## 3. What decides to show the screen (task 2, partly unresolved)

FACT, chain found:
1. `CSocialManager::Update` 0xa03110 (every frame). After refreshing `+0xc0` from the client state:
   - 0xa03281..0xa032b2: if `[+0x44]==0` and state in {0xe,0xf}: every N seconds (timer `+0x28`) call `0x9ee470`
     ("RequestSignup": if state is 1 or 0xe, call `0x990c70(global 0x2addef8, 0)` and set `+0x3f=1`).
   - 0xa031c6..0xa03227: state 0x11 and `+0x3d==0` and `+0x44==0`: post UI event 0x49dd70bd (via 0xc47990), set `+0x3d=1`.
   - 0xa032b7: state 0xd -> normal logged-in work.
2. Frontend game state, `GameStateFrontend::Update` 0x85d7a0 (source path gamestatefrontend.cpp), state var 0x28444e0,
   jump table 0x85e618. Case 13 (0x85e051): proceeds to the main menu only if `0x9f87a0()` (the `+0x3e` pulse) or
   `GetState()==0xd`; otherwise it stays in 13. Case 6 -> calls `0x9f9d50` (login/"RequestSignup" variant) at 0x85e009.
   State 13 is entered from 0x8615e0 (0x861a02) after the log "frontend.new.loaded" when the platform object
   (global 0x2adea40, vslot 0x70) returns true.
3. `CApexConnectSignup::Update` 0xbf5d60 bails out (posts event 0x3671ffff, calls Cancel 0xbc0150) if that same platform
   object's vslot 0x70 is false; otherwise it drives the screen sub-state in `[screen+0x60]` and reads the client state via 0x9f2c10.

INFERENCE (not proven): the screen is pushed by the Scaleform UI flow in response to `+0x3f`/state 0x11/state 0xe
(UI event posting goes through 0xc47990 with a hash id), not by a direct C++ call I could find. The
"on_cancel -> opt-out" path (button "Do not create an Avalanche Apex Connect account") is the game's own supported skip:
it ends in the event handler at `0x9f6399..0x9f63f1`: `+0x3e=1` (pulse, lets frontend case 13 proceed), hold SaveLock,
`0xd6a4a0`, **`+0x44=1`**. That is the state we want to reach without the click.

REJECTED (trap): `0x990c70` looks like the "request" and is only called from 4 social sites, but its consumer
(0x9997c0 loop at 0x999976, flag array at `[obj+0x1c8+i]`, i<2) calls a Steam API vtable (`SteamInternal_ContextInit` ->
vslot 0x68 with 0x400-byte buffers). It is a Steam text/name refresh flag, not the screen. Patching it would do nothing useful.

## 4. Persisted state (task 3)

FACT:
- Not the registry: ADVAPI32 Reg* calls exist only at 0xa08e0/0xa1b40/0xa27c0/0xa28d6 (GPU driver version, `INSTALL_ROOT_PATH` for
  benchmarks) and 0x953962. Nothing in the social client range 0xd60000-0xd80000 touches registry, files or ini.
- Not an ini: no `[Social]`-like key in the exe. Command line switches exist for the endpoint only
  (`--social-host`, `--social-port`, `--social-disable-ssl`, `--social-body-sig`, in 0xa00250; default hosts
  `social.avalanchestudios.com` and `genzero-social.avalanchestudios.com`). I did not copy the hard-coded signing constant.
- Profile save: `Documents/Avalanche Studios/GenerationZero/Saves/<steamid>/savegame` (path built by 0xb569b0:
  SHGetFolderPath + `\Avalanche Studios\` + `GenerationZero` + `Saves\`; this prefix has the file, 26 KB, container header
  `FDA` + `savegamedata.adf`, body not readable as text). Schema names in the exe (.rdata around 0x1c87d00): ProfileSaveData1..23
  with `SocialDisabled`, `TrackingEnabled`, `ShownTrackingOptIn`, `AcceptedEULA`, `EULA_PP_HASH`, `AcceptedPolicies`
  (`AcceptedPolicyPair`), `LastLogin`, `ApexStorage`, `ClaimedSocialRewards`.
- User setting `ESocialDisable` (settings table builder 0xb2b470, field at settings+0x1a0). Matches the in-game option string
  `option_apex_connect_disable` "ENABLE AVALANCHE APEX CONNECT" found by the other worker. `Saves/settings/` exists (empty here).
- Steam Cloud: `steam_autocloud.vdf` sits next to the savegame, so the profile is cloud-synced.
INFERENCE: the opt-out is remembered via `SocialDisabled` in the profile (the `+0x44` setter holds the SaveLock, and 0xc09c60/0xc0f430
copy `+0x44`/`+0x46` between objects). Account credentials are not stored locally; a linked account is re-found
server-side (Steam link: `steam_global` policy key, `apex_connect_..._already_linked_to_other_steam` errors).
Unknown (needs live): whether the opt-out click actually persists across restarts, and what file the settings table writes to.

## 5. Candidate patch points (task 4)

All patterns built by `tools/pat.py` (rel32/rip displacements wildcarded), counted over all of .text of `work/gz.exe`: each matches exactly once.

| id | purpose | RVA | masked pattern | change |
|---|---|---|---|---|
| **PC** | frontend case 13: stop waiting for account | 0x85e051 (patch byte at 0x85e070) | `48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 84 C0 75 ?? 48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 F8 0D 75 ??` | `75 4B` -> `90 90` (fall through to "proceed") |
| **PA** | Update: never re-request signup in state 0xe/0xf | 0xa0327e (patch at 0xa03281) | `38 5E 44 75 ?? 8B 86 C0 00 00 00 83 E8 0E 83 F8 01 77 ??` | `75` -> `EB` |
| **PB** | Update: never post state-0x11 signup event | 0xa031c6 (patch at 0xa031cc-0xa031d7) | `38 5E 3D 0F 85 ?? ?? ?? ?? 38 5E 44 0F 85 ?? ?? ?? ??` | second `0F 85 rel32` -> `90 E9 rel32+1` (or set `+0x44`, see below) |
| PE | emulate opt-out: set the sticky flag | 0xa03158 `C6 46 3E 00` (4 bytes, `mov [rsi+0x3e],0`) | `C6 46 3E 00 48 83 7E 18 00 0F 85 ?? ?? ?? ??` (not yet counted) | cannot hold both `+0x3e` and `+0x44` in 4 bytes; use a code cave or runtime poke |
| PD | `RequestSignup` 0x9ee470 force no-op | 0x9ee470 | `40 53 48 83 EC 20 48 8B D9 48 8B 89 F0 00 00 00 E8 ?? ?? ?? ?? 83 F8 01 74 ?? ... C6 43 3F 01 ...` (66 bytes, 1 match) | first byte `40` -> `C3` |
| P0 | GetState 0xd6ae10 returns 0xd always | 0xd6ae10 | 66 bytes, 1 match | rejected: fakes "logged in" for the whole HTTP/KPI layer |

Recommended in-memory set (INFERENCE, to be validated live): **PA + PB + PC** (3 byte-class edits, each unique,
all default off behind ini keys). Effect: Update never asks for the screen (0xe/0xf and 0x11 paths), and the frontend
proceeds to the main menu without waiting for the account. Already logged-in users are unaffected (state 0xd paths untouched).
Equivalent and even smaller alternative for the first live probe: poke `[*(0x2abebe8)+0x44] = 1` (runtime, no code change)
and see whether the screen stops; PA/PB would then be the static form of the same thing, PC still needed if the
frontend hangs in case 13.

"Auto-take Limited Account" is possible (call 0x9eb230 with the manager when state==0xe) but I do not recommend it: it needs a
reachable social server, creates a new server-side temp account every run, and the state machine for failure (0xe) loops
back to the prompt.

Cleaner non-binary alternative (other worker): force `m_AllowOptOut` true in `ui/apex_connect_signup.gfx` via the `dropzone`
loader, so the user clicks "Do not create..." once; and the `option_apex_connect_disable` setting. Both are data-side and
should be tried first live because they exercise the game's own persistence.

## 6. Risks (task 5)

- Does Limited need network? INFERENCE yes: it is a normal HTTP login with a generated temp id (0xd6a3b0 -> 0xd6a260 -> state 5).
- Entitlements/DLC/Cyberpunk outfit: no Steam DLC code is touched by any patch above (DLC checks go through steam_api64, not the social
  manager). The outfit is likely delivered as a server/Apex Connect reward (`ClaimedSocialRewards`, `apex_streaks`, `ApexStorage`)
  INFERENCE only, not traced. PA/PB/PC do not change a logged-in session and do not write any profile field, so a user who is
  already linked keeps it; a user who is not logged in simply is not prompted (and keeps whatever rewards the server holds for the
  Steam link). Rewards that require an active Apex session (storage, streaks) would be unavailable while skipped; that is the same as
  clicking "Do not create". Verify with the owner's save before shipping.
- Frontend case 13 skip (PC): the game then runs with state 1/0xe. The string `mainmenu_guest_account_no_save` "Guest account, no
  progress will be saved" suggests an offline/guest condition may block saving. Not traced: where it is shown, and whether the saveless
  rule applies to opt-out. **This is the main functional risk** and must be probed live (does the savegame still write?).
- State 0xe is also what an unreachable server produces; PA/PB then also hide the "server down" prompt. Intended.
- SaveLock: opt-out path holds the SaveLock around the profile write; our patches skip it, so `SocialDisabled` would not be persisted
  by PA/PB/PC. Harmless, but the game will re-evaluate on every launch (patch must be on every launch).
- Build specific: patterns are unique only for buildid 17040772 (exe sha256 prefix f8db1f45df1f83fc).
- Anti-cheat: none seen. Steam ownership: untouched (no steam_api64 code or ticket path changed).

## 7. Confidence

- PC/PA/PB mechanics and uniqueness: high (disassembly read, patterns counted).
- That PA+PB+PC removes the prompt: medium-low until the show trigger (UI side) is confirmed live; the exact trigger of the Scaleform push is
  the one link not found statically.
- That the game then plays and saves normally without an account: unknown (see guest/no-save risk).

## 8. Live probes for the game worker (nothing run yet)

1. Read: `*(u64*)(base+0x2abebe8)` = manager `M`; `M+0xc0` (u32 state) on the signup screen (expect 1/0xe/0x11); `M+0x44` (expect 0);
   `*(u32*)(base+0x28444e0)` frontend state (expect 13 while the screen waits); client = `*(u64*)(M+0xf0)`, `*(u32*)(client+0xe0)`.
2. Poke `M+0x44 = 1` while on the intro/title screen. Expected: screen not re-requested; if the frontend stays at 13, poke `M+0x3e = 1`
   each frame (or apply PC). Failure: screen still appears, or frontend stuck at 13.
3. Then apply PC/PA/PB with dry-run logging. Confirm the main menu loads, a new game saves (`Saves/<id>/savegame` mtime changes), Steam
   DLC list unchanged, and the Cyberpunk outfit state compared before/after.
4. Click-path control: click "Do not create ..." (needs the other worker's `m_AllowOptOut` override) and check `M+0x44`, `M+0x3e`, and that the choice
   persists after restart; this tells us if `SocialDisabled` is the persisted flag.
5. Open Options and look for "ENABLE AVALANCHE APEX CONNECT"; toggle it off and see whether the screen is skipped on next launch (no patch needed).
## 9. Implementation (offline-built, stub-tested only, not run in game)
`mod/` holds an xinput9_1_0.dll proxy (mingw; first attempt as dwmapi.dll never loaded: live finding, the exe does not import dwmapi; it imports XINPUT9_1_0 XInputGetState/XInputSetState by name): `src/gz_core.h` (portable: masked patterns PA/PB,
unique-match scanner, build gate, keeper loop), `src/xinput_proxy.c` (glue, 4 xinput exports forwarded to the system DLL), `xinput9_1_0.def`, `test/harness.c`, `build.sh`, `gz_offline.ini.sample`,
`README-notes`. Keys (all default 0, each with `*_dry_run`): `persist_optout`, `patch_pa`, `patch_pb`.
- persist_optout: thread waits for `*(base+0x2abebe8)` non-null then writes only byte `+0x44=1` and re-sets it if cleared; stops after
  `keep_stable_s` (60) stable, caps at `keep_max_s`. Build gate: PE timestamp 0x678a4e5b, SizeOfImage 0x2d0d000, and code anchor
  `GL` (fn 0x764c20, unique, 51 bytes masked) whose two `mov rcx,[rip+d]` both resolve to 0x2abebe8. `+0x3e` is not written.
- PA = 0xa0327e pattern, patch byte +3 (75->EB). PB = 0xa031c6 pattern, patch +12 (`0F 85` -> `90 E9`).
  CORRECTION to section 5: PB needs no rel32+1; `E9` starts one byte later and ends at the same address, so rel32 is unchanged (harness proves target 0xa032b7).
- Tests (`mod/build.sh`): ~38 checks (incl. export list covers every XINPUT9_1_0 import of the exe) pass: patterns unique in .text and whole file, patch/no-double-patch, mutation, gate refusal on wrong timestamp/size/anchor,
  keeper vs fake manager (late pointer, repeated clearing, already-1, dry run, null forever, unreadable pointer, cap, stop, other object).
  Not verified: anything in the running game (whether +0x44=1 alone stops the prompt, race with profile load, Proton loading the proxy).
  Install: `xinput9_1_0.dll` + `gz_offline.ini` next to the exe; Proton launch option `WINEDLLOVERRIDES="xinput9_1_0=n,b" %command% <args>`.
