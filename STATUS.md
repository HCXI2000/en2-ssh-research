# Status

Last updated after ~40 h of work against one physical unit (bench + in-car)
and full static analysis of the firmware image.

Legend: ✅ confirmed · ⚠️ partially · ❌ ruled out · ❓ untested

---

## 1. Access & discovery

| Item | Status | Notes |
| --- | --- | --- |
| Find the HU on the diagnostic Ethernet | ✅ | UDP 6811 broadcast → reply with VIN; then TCP `169.254.121.54:6801` |
| HSFZ frame format | ✅ | `[len:4 BE][00][01=data/02=ack][SA][TA][UDS…]`, `len` excludes `00 01` |
| Port scan (40 combinations) | ✅ | `22` closed, **`23` open but silent**, `6801` / `6811` open |
| ECU identity | ✅ | `22 F190` VIN, `22 F101` SVK, `22 F186` session, `22 2504` flash timing |
| Diagnostic mode requirement | ✅ | Community: press start button 3× quickly (no brake) keeps ECUs awake |

## 2. UDS surface

| Item | Status | Notes |
| --- | --- | --- |
| Sessions | ✅ | `01` default, `02` programming, `03` extended, `41` coding. `10 03 → 10 41` is the only route into coding. |
| L3 SecurityAccess | ✅ **cracked** | `27 11 <4>` → `67 11 <seed:8>`; key = `pow(md5_le([tester:4][000034AC:4][seed:8]), d, n)`; wire = `00 00 00 20` + word-reversed 128 B |
| L3 usable in session `02` | ✅ | programming session only |
| Full SID scan (`0x00`–`0xFF`) | ❓ | **tool written (`en2_sids.py`), never run against the car** |
| `0x23` / `0x3D` / `0xBA` / `0xBB` (memory read/write) | ❓ | never tested — the highest-value unknown |
| Routine enumeration | ⚠️ | A0xx, 02xx, 0Fxx, 10xx, 40xx, 70xx, FFxx partially mapped — see `01_UDS_SURFACE.md` |
| Coding write `2E 30 04` (33 bytes) | ❓ | never tested with the correct length; `3000/3001/3002` all return `NRC 13` |
| IDR read/write (`31 01 1002`, `34/36/37`) | ⚠️ | write path exists in PIA, parameter format not cracked |

## 3. The SSH gate

| Item | Status | Notes |
| --- | --- | --- |
| Gate chain identified end-to-end | ✅ | `m4/DebugModeFlag` → `earlystarter` → `/tmp/.DebugModeFlag` → `shadow-odp` → `/run/backdoor` → `sshd.rules` |
| Expected flag value | ✅ | **`0xBD4AC3A6`** (not a boolean) — 3 comparison sites in `earlystarter` |
| `Get_DebugModeFlag` location | ✅ | `0x0C478`, 16 bytes, file offset `0x4478` |
| 10-byte patch built and verified | ✅ | `patches/Get_DebugModeFlag.md` |
| Any UDS path to write the flag | ❌ | see `04_DEAD_ENDS.md` |
| `A0B0` SSH routine | ❌ as-is | exists in every session, always `NRC 0x33` |
| FSC write (`31 01 0F 1F 07`) | ❌ as-is | `NRC 0x7E` in sessions 01/02/03/41 |
| `27 13` / `27 09` / `27 1D` | ❓ | **never tested — see `06_SECURITY_LEVELS.md`** |
| `27 15` / `27 16` | ❓ | the gate `A0B0` actually needs. Known from FI logs, **never tested by us** (needs a code) |
| `31 01 A0 F6` | ❓ | read the A0B0 result/status — in the FI sequence, never tested |
| `31 01 A0 FC` | ❓ | turns debug mode **off**. The issue author ran it successfully (`A0FD` → `00`). **We never tried it** — and if it flips the same bit, its counterpart matters |
| Feature Installer run | ❓ | never executed; the flow is documented in `06_SECURITY_LEVELS.md` from static analysis + community logs |

## 4. Flashing

| Item | Status | Notes |
| --- | --- | --- |
| Reach the bootloader | ⚠️ | `10 02` sometimes reboots to session `0x02`; the *correct* prep sequence is documented in `05_FLASH_ANALYSIS.md` and differs from what we originally used |
| Erase `31 01 FF00 02 44 <lbn> 06` | ❌ as-is | `NRC 0x22` — three valid-flags must be cleared first |
| `34` requestDownload | ❌ as-is | `NRC 0x70` |
| Unsigned file-copy container (the NBT-Evo trick) | ❌ | **EN2 has no `TargetPath` / `FileCopy` job.** M4 parses whole-SWE images only |
| Signature bypass | ❌ | M4 computes per-SWE SHA-256 into RAM `hash_DataN`, compares, then sets `swe_validflag = 0x5A5A`. Nothing persistent to overwrite |
| Replacing the whole rootfs | ❌ | would require a valid RSA-2048 `.sal` or a hash collision |

## 5. Linux-side surface

| Item | Status | Notes |
| --- | --- | --- |
| Firewall fully mapped | ✅ | `INPUT DROP`; only `vbr0:6801`, `vbr0.73` SOME/IP range, `vbr0.80` SIP, ICMP |
| `lighttpd` + WebDAV + CGI | ❌ | listens `0.0.0.0:80` but the firewall drops it |
| `browserd` WebSocket 8082 | ❌ | firewalled |
| `mdnsd` 5353 | ❌ | firewalled |
| `sd-daemon` SOME/IP | ⚠️ | reachable only on VLAN 73; needs 802.1Q tagging; `StaticArray::push is full` looks buggy |
| DLT 3490 | ⚠️ | opens only after coding `TRACE = ext_tracing`; then `ShellEnable=0` limits it |
| `sshd` / `HDRadio` 3125 | ❌ | both gated by `/run/backdoor` |
| **Supplier menu** | ❓ | **`SERVICE_MENUE` is ON on this car.** Menu exists, never exercised. See `08_SUPPLIER_MENU.md` |
| — `DLT Setting` | ❓ | `LoggingMode 1/3` calls `control-dlt-firewall.sh open`. Never selected on the car |
| — `UART Tool Setting` | ❓ | never explored; could route a console |
| — `Debug Menu` | ❓ | `DSP_DEBUG_MENU`, `DSP_SPEED_LOCK_SWITCH`, `Survey mode` — untested |
| — `A15 Trace Recorder` | ❓ | writes trace to USB / uses `/dev/mem` SRAM read — untested |

## 6. Prior art contact points

| Item | Status |
| --- | --- |
| `vandelayautollc/nbt-evo-reversing` | ✅ public, NBT-Evo only |
| `Xayanix/nbt-evo-ssh-unlocker` | ✅ public, NBT-Evo only, wraps the above |
| `Jordan Worthington / NBTevo Tool` (GitLab) | ✅ documents `27 13`/`27 14` for FSC write |
| `Jiraiya43/EntryNav2-Android-Auto` | ✅ needs SSH already; has install docs |
| Commercial tools (BNT2 EVO, Smart Bimmer Tools, Feature Installer) | ✅ exist, have "activate SSH"; use a non-public key |
| Public L5 / level-15 key | ❌ **does not exist publicly** |

---

## The single most useful next step

Run `tools/en2_sids.py` against a live unit. It answers, in about 2 minutes:

1. whether `0x23` / `0x3D` / `0xBA` / `0xBB` exist (a raw memory write would end this)
2. which sessions expose them
3. whether the service set matches what we inferred from the firmware

Second: the four SecurityAccess sub-functions in `06_SECURITY_LEVELS.md`.
