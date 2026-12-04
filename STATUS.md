# Status

Split into two parts: what we could establish **before** paying for a code, and
what we measured **after**, once SSH was open.

Legend: ✅ confirmed · ⚠️ partially · ❌ ruled out · ❓ not fully answered

---

# Part A — before activation

Everything here was established with ENET diagnostics only, against one physical
unit, plus static analysis of the firmware image.

## 1. Access & discovery

| Item | Status | Notes |
| --- | --- | --- |
| Find the HU on the diagnostic Ethernet | ✅ | UDP 6811 broadcast → reply with VIN; then TCP `169.254.121.54:6801` |
| HSFZ frame format | ✅ | `[len:4 BE][00][01=data/02=ack][SA][TA][UDS…]`, `len` excludes `00 01` |
| Port scan (40 combinations) | ✅ | `22` closed, `23` open but silent, `6801` / `6811` open |
| The gateway and the head unit are **two devices** | ✅ | ZGW `169.254.121.54` (MAC `00-1A-37-60-7F-41`), HU `169.254.1.0` (MAC `B8-24-10-29-D7-62`). Both answer the same VIN. **Feature Installer wants the HU, not the gateway** |
| ECU identity | ✅ | `22 F190` VIN, `22 F101` SVK, `22 F186` session, `22 2504` flash timing |
| Diagnostic mode requirement | ✅ | Press the start button 3x quickly (no brake) to keep the ECUs awake |

## 2. UDS surface

| Item | Status | Notes |
| --- | --- | --- |
| Sessions | ✅ | `01` default, `02` programming, `03` extended. `41/40/42/60/61` all `NRC 0x22` |
| L3 SecurityAccess | ✅ **cracked** | `27 11 <4>` → `67 11 <seed:8>`; key = `pow(md5_le([tester:4][000034AC:4][seed:8]), d, n)`; wire = `00 00 00 20` + word-reversed 128 B |
| L3 payload length | ✅ | must be exactly 6 bytes (`27 11 <tester:4>`). 2/4/8/10 all give `NRC 0x13` |
| `27 15` (level 11) | ✅ exists, ❌ unreachable | With the correct 6-byte length it answers `NRC 0x7E` in every session. This is the level FI uses |
| `27 13` / `27 1D` | ❌ | `NRC 0x12` — they do not exist on this unit |
| Full SID scan (`0x00`–`0xFF`) | ✅ | **15 SIDs total.** No `0x23`, no `0x3D`, no `0xBA`, no `0xBB` |
| `0x23` / `0x3D` / `0xBA` / `0xBB` (memory read/write) | ❌ | Do not exist. This was the highest-value hope and it is gone |
| Routine enumeration | ✅ | See `01_UDS_SURFACE.md`. `A0B0` refuses, `A0F6` answers, `A0FD`/`A0B1`/`A0FE` do not exist |
| `22 F186` on a real unit | ✅ | returns **4 bytes** `62 F1 86 <session>` — the SVK is only in `22 F101` |
| Writable DIDs (`2E`) | ❌ | every tested DID → `NRC 0x31` |
| `35` RequestUpload | ❌ | `NRC 0x31` for every address attempted |

## 3. The SSH gate

| Item | Status | Notes |
| --- | --- | --- |
| Gate chain identified end-to-end | ✅ | `m4/DebugModeFlag` → `earlystarter` → `/tmp/.DebugModeFlag` → `shadow-odp` → `/run/backdoor` → `sshd.rules` |
| Expected flag value | ✅ | **`0xBD4AC3A6`** (not a boolean) — 3 comparison sites in `earlystarter` |
| `Get_DebugModeFlag` location | ✅ | `0x0C478`, 16 bytes, file offset `0x4478` |
| 10-byte patch built and verified | ✅ | `patches/Get_DebugModeFlag.md` |
| Any UDS path to write the flag | ❌ | see `04_DEAD_ENDS.md` |
| `A0B0` SSH routine | ❌ as-is | exists in every session, always `NRC 0x33` |
| `31 03 A0 F6` | ✅ | answers `71 03 a0 f6 00` before activation — the SSH status byte is **0** |
| `27 11` (L3) does not unlock `27 15` | ✅ | verified: with `67 12` held, `27 15` still `0x7E` and `A0B0` still `0x33` |
| Feature Installer | ❌ | not available without a purchased code |

## 4. Flashing

| Item | Status | Notes |
| --- | --- | --- |
| Reach the bootloader | ⚠️ | `10 02` sometimes reboots to session `0x02`; the correct prep sequence is in `05_FLASH_ANALYSIS.md` |
| Erase `31 01 FF00 02 44 <lbn> 06` | ❌ as-is | `NRC 0x22` — three valid-flags must be cleared first |
| `34` requestDownload | ❌ as-is | `NRC 0x70` |
| Unsigned file-copy container (the NBT-Evo trick) | ❌ | EN2 has no `TargetPath` / `FileCopy` job. M4 parses whole-SWE images only |
| Signature bypass | ❌ | M4 computes per-SWE SHA-256 into RAM `hash_DataN`, compares, then sets `swe_validflag = 0x5A5A`. Nothing persistent to overwrite |
| Replacing the whole rootfs | ❌ | would require a valid RSA-2048 `.sal` or a hash collision |

## 5. Linux-side surface (from the firmware image)

| Item | Status | Notes |
| --- | --- | --- |
| Firewall fully mapped | ✅ | `INPUT DROP`; only `vbr0:6801`, `vbr0.73` SOME/IP range, `vbr0.80` SIP, ICMP |
| `lighttpd` + WebDAV + CGI | ❌ | listens `0.0.0.0:80` but the firewall drops it |
| `browserd` WebSocket 8082 | ❌ | firewalled |
| `mdnsd` 5353 | ❌ | firewalled |
| `sd-daemon` SOME/IP | ⚠️ | reachable only on VLAN 73; needs 802.1Q tagging |
| DLT 3490 | ⚠️ | opens only after coding `TRACE = ext_tracing`; then `ShellEnable=0` limits it |
| `sshd` / `HDRadio` 3125 | ❌ | both gated by `/run/backdoor` |
| Supplier menu | ⚠️ | `SERVICE_MENUE` is ON on this car. See `08_SUPPLIER_MENU.md` |

## 6. Prior art contact points

| Item | Status |
| --- | --- |
| `vandelayautollc/nbt-evo-reversing` | ✅ public, **NBT-Evo only** |
| `Xayanix/nbt-evo-ssh-unlocker` | ✅ public, **NBT-Evo only**, wraps the above |
| Bavarian SSH Client | ✅ free, **NBT / NBT EVO only — does not work on EntryNav2** |
| `Jiraiya43/EntryNav2-Android-Auto` | ✅ needs SSH already |
| Commercial tools / Feature Installer | ✅ what actually works on EntryEvo |
| Public L5 / level-15 key | ❌ **does not exist publicly** |

---

# Part B — after activation (measured with root)

## 7. What the paid activation actually is

| Item | Status | Notes |
| --- | --- | --- |
| FI activation works on EntryNav2 | ✅ | confirmed on `R2144B1R` / build `202111011321` |
| Code is VIN-bound | ✅ | per the vendor, and consistent with what FI asks for |
| Code is reusable, unlimited | ✅ | vendor: "you can use the same code as much as you can" |
| Code is one-way | ✅ | vendor: "SSH cannot be closed" — there is no deactivation code |
| Result | ✅ | `uid=0(root) gid=0(root)`, `ssh root@169.254.1.0` |

## 8. Persistence — where the flag ends up

| Item | Status | Notes |
| --- | --- | --- |
| Flag is in the SPI NOR | ✅ | **`/dev/mtdblock257`, offset `0xA5100`, big-endian `BD 4A C3 A6`** |
| The record around it | ✅ | `bd 4a c3 a6  46 30 32 30  13 0b 02 1a` = magic, `"F020"`, a 4-byte date/rev, then erased `FF` |
| NOR also holds the identity | ✅ | VIN @ `0x278`, `HWEL`/`HWAP`/`DEVINFO` + serial @ `0x10AD`, `swe_validflag 5A5A` @ `0x53C08` and `0xA8000` |
| Survives reboot | ✅ | verified across multiple reboots |
| Boot log proof | ✅ | `EA(1):DebugModeFlag: BD4AC3A6` / `EA(1):create Debug Mode file` |
| Firewall after boot | ✅ | `ACCEPT tcp -- ... state NEW tcp dpt:22` and `dpt:3125` both present |
| `shadow-odp` behaviour | ✅ | service exits 0 at every boot; **it does not rewrite `/etc/shadow`** — the hash is in the shipped image |
| `/etc/shadow` root hash | ✅ | `$1$GGD19TX1$uYFd6JbKDzQdEXDT8Yu1c/`, identical in `/etc/shadow` and `/etc/shadow-`, both dated at image build time |

**Conclusion:** the security model is entirely "is `/run/backdoor` present".
The password is always valid; the port is simply closed until the flag says
otherwise.

## 9. Unit layout, as seen from root

| Item | Value |
| --- | --- |
| Root filesystem | `/dev/mmcblk0p3`, **6.0 GB, 90 % full, mounted `ro`** |
| Writable partitions | `/var/local` (p2, 1.8 G), `/opt/app/cisu` (p6, 362 M), `/opt/navd` (p7, 20 G) |
| NOR partitions | `mtdblock0` 64 MB (whole chip), `mtdblock256` 6.5 MB, `mtdblock257` 800 KB (persistence) |
| Network | `vbr0` 169.254.1.0/16, `vbr0.73` 160.48.199.119/25, `vbr0.77` +IPv6, `vbr0.80` |
| RAM | 1984 MB total |
| CPU | ARMv7, Jacinto6 EVM, 2 cores |

## 10. Things we learned the hard way afterwards

| Item | Status | Notes |
| --- | --- | --- |
| `systemctl reboot` / `reboot` | ❌ **does not work** | `reboot.target` is disabled; tried several times, never rebooted |
| Reliable software reboot | ✅ | `echo 1 > /proc/sys/kernel/sysrq` **then** `sync; sync` **then** `echo b > /proc/sysrq-trigger`. Default sysrq value is `16`, which does **not** include the reboot bit |
| `systemctl stop/restart HmiMain3D` | ❌ | `KillMode=none` — the old process is never killed, so a second HMI starts alongside it |
| `kill -9` on the HMI | ⚠️ | leaves the ILM surface allocated; the new instance dies with `view with id 'BMW HMI' already exists` → black screen until a reboot |
| HMI handles SIGTERM? | ❌ | `SigCgt = 0x0001000180002000` — SIGTERM and SIGINT are **not** caught |
| Framebuffer capture | ❌ | `/dev/fb0` is 800x480 stride **4096** and reads back all zeros — the compositor uses DRM planes |
| Screen capture that works | ✅ | `LayerManagerControl dump screen 0 to <file>` → PNG 800x480 |
| HMI plugin directory | ✅ | `/opt/hmi/data/ro/hmiplugins` on `R2144B1R` (not `Plugins`) |
| CJK rendering | ✅ | the latin TTFs have **zero** CJK glyphs; the HMI falls back to `common/font/china.dat` + `china.bp3` automatically |
| Plugin XML checksums | ✅ | `MD5SUMS` is only used by `setup.sh` at install time; the runtime `.so` does not verify |

## 11. What is still genuinely open

| Item | Why it matters |
| --- | --- |
| The actual FI wire traffic (`27 15`, `A0B0`) | Would let someone reproduce the activation without buying it — or prove that the key really is the only secret |
| A second unit's `en2_sids.py` output | One unit is not enough to say "no `0x23` anywhere" |
| Whether `31 01 A0 FC` (debug off) does anything now | If it flips the same bit, its counterpart matters for recovery |
| Supplier menu → `DLT Setting` | Still never exercised on the car; would open DLT 3490 |
