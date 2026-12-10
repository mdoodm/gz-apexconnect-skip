# Changelog

## v0.1.0 (pre-release)

- First version: `xinput9_1_0.dll` proxy with `persist_optout`, which sets the Apex Connect
  social manager's "opted out" byte in memory so the prompt no longer returns at the main menu.
- Optional `patch_pa` and `patch_pb` (off by default).
- Build gate on Steam build `17040772`; dry-run key for every feature; log file next to the DLL.
- Verified in the live game under Proton on Linux: prompt gone at the main menu, one write, saves still written.
  Not tested on native Windows.
