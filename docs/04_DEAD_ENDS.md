# 04 — Dead ends

**Read this file before starting.** Everything here was tried, or proven
impossible from the firmware. Each entry says *what was tried*, *what happened*,
and *why it cannot work*, so you do not spend the same time.

---

## 1. `31 01 A0 B0` — the "SSH routine"

**Tried:** in sessions `01`, `02`, `03`, `41`; before and after L3; before and
after `A000`/`A002`; during an active `A00A`.

**Result:** always `7F 31 33` (securityAccessDenied). Never a positive response.

**Why it is a dead end:** `A0B0` is not implemented in the application diag
server that we can reach. The `A0xx` family lives in the *supplier* diagnostic
function block; `A0B0` specifically requires an authorisation we cannot obtain
with `27 11`. See `06_SECURITY_LEVELS.md` for the one untested idea.

---

## 2. `31 01 0F 1F 07` — SWT / FSC write

**Tried:** in sessions `01`, `02`, `03`, `41`; with and without L3; with every
parameter width from 0 to 32 bytes.

**Result:** always `7F 31 7E` (subFunctionNotSupportedInActiveSession).

**Why:** the application diag server (`pia-pom-manager`) does not implement the
FSC write routine. Its `RoutineControl` handler compares the operation ID to
`0x208` only:

```asm
0x025540  cmp  sl, #0x208        ; only CHANGE_PROFILE is handled
0x025544  bne  #0x255d4          ; everything else -> NRC 0x10
```

**One thing we never did:** authenticate at **level 4** (`27 13` / `27 14`)
first. The GitLab NBTevo Tool reports that FSC write routines only run after
`67 14`. See `06_SECURITY_LEVELS.md`. This is the one surviving variant.

---

## 3. Setting `m4/DebugModeFlag` through the persistence layer

**Why it looked promising:** the flag is a key in the PCL key-value database at
`/Data/mnt-c/shared/public/pcl_custom_key_value_file.dat`. Write the database,
set the flag.

**Why it cannot work over UDS:**

- The DB is written only by `pclKeyWriteData`, which is a *client library*
  function. No UDS service reaches it with an arbitrary key.
- `DiagProxyIC` imports `pclKeyWriteData`, but the only keys it writes are four
  hard-coded constants:

  ```
  KEY_TELEFONNUMBEREMERGENCYSERVICES
  KEY_TELEFONNUMBERLOCALDEALER
  KEY_TELEFONNUMBERPASSO
  KEY_TELEFONNUMBERHOTLINE
  ```

  There is no format-string key construction, so there is no key injection.
- `PersistencyManager` (which owns the `.dat` / `.bak` / NOR copies) imports
  `pclKeyReadData` **only** — no write.
- The writes that *do* exist (`STEUERN_PERSISTENZ`, `SCHREIBEN_TELEFONNUMMERN`)
  are MOST function-block operations triggered by the HMI or the M4 — not by
  anything on the UDS wire.

**Verified by:** `DiagProxyIC` dynamic symbol table + the jump table at
`0x109E0` (14 commands, IDs `0x310`–`0x3BA`, all network/HTTP related).

---

## 4. The NBT-Evo "unsigned file-copy container" trick

**Background:** on NBT-Evo, a WOODOO container carrying
`TargetPath=…;Name=…` and **no signature record** is accepted by `SwdlMaster`,
which lets you overwrite a single file on the live partition. Tools
`vandelayautollc/nbt-evo-reversing` and `Xayanix/nbt-evo-ssh-unlocker` use this
to write a patched `starter.cfg` with `OPT_DEBUG: STOP → RUN`.

**Why it does not transfer to EntryEvo:**

- The EntryEvo bootloader (which runs on the **Cortex-M4 IPU**, not the A15)
  has no path-based copy job. A full string sweep of `m4.bin` for
  `TargetPath`, `FileCopy`, `CHB`, `Woodoo` returns only `[HIS]` history-copy
  noise and audio `Copy to shared`.
- EntryEvo updates are **whole-SWE**: the erase routine takes a `SWEID`, and the
  package is a TAR of the rootfs (`tail.bin`, 191 MB, starts `./` + `ustar`).
- The manifest is `.la` (per-file length + mode + SHA-256), and the signature is
  a *separate* `.sal` file (4-byte header `0x40` + 256-byte RSA-2048).
- `m4.bin` contains `[FLS]Signature NULL pointer. Invalid Sig Send` — a missing
  signature is explicitly the invalid case. Omitting `.sal` does not help.

**Also:** there is no `/fs/sda0/opt/sys/etc/starter.cfg` on EntryEvo. The
literal `OPT_DEBUG` only appears inside two unrelated shell scripts
(`gpio-config`, `ti-remoteproc-fw-loader.sh`) as a local debug switch.

---

## 4b. Measured on the unit, 2026-12-01

The two "untested" items above were finally run. Both came back negative,
and this is the measurement rather than the reasoning:

| Hypothesis | Result |
| --- | --- |
| `0x23` / `0x3D` / `0xBA` / `0xBB` exist | **No.** A full SID sweep found 15
services and none of these four. `en2_sids.py`'s one-shot write is closed. |
| `27 13` / `27 1D` exist | **No.** `NRC 0x12` for both. |
| `27 15` exists | **Yes** — `NRC 0x7E` (right length, wrong session) in the
programming session. |
| `27 15` can be reached | **No.** Not from `01`, `03`, `02`, and `41`/`40`/
`42`/`60`/`61` cannot be entered at all. |
| L3 is a prerequisite for level 11 | **No.** With `67 12` held, `27 15`
still answers `0x7E` and `A0B0` still answers `0x33`. |

Full transcript and payload-length sweep in `06_SECURITY_LEVELS.md` §5.
The tools that produced it are in `tools/`: `en2_quicktest.py`,
`en2_progmode_probe.py`, `en2_len_probe.py`, `en2_l3_then_l11.py`,
`en2_sess41.py`.

---

## 5. Whole-partition replacement

**Why it also fails:** the M4 keeps 32-byte hashes for 21 SWEs in RAM
(`hash_Data0..21` at `0x827E0290+`), computes the hash of each image at boot, and
compares against them. Changing a single byte in a SWE image breaks the hash.

**Correction to an earlier version of this page:** both tables are
`SHT_PROGBITS`, not `.bss`. `hash_DataN` is all-zero in the image (it is populated
at runtime), but `swe_validflag` boots **already set** — the image carries
`5a 5a 00 00 …` at `0x827E0000`, so bytes 0 and 1 are valid from the first
instruction. The exact semantics and the code that clears the flag are in
`05_FLASH_ANALYSIS.md` §3.

**The conclusion is unchanged:** there is no persistent file to pre-seed and no
diagnostic path to write those RAM words, so a modified SWE is not marked valid.

---

## 6. Linux-side network services

**Everything here is firewalled off.** `/etc/sysconfig/iptables.rules` opens:

```
lo, icmp, ESTABLISHED/RELATED
vbr0    : tcp 6801
vbr0.73 : tcp/udp 30490-30491, 30501-30502, 30567, 49152-65535   (SOME/IP)
vbr0.80 : tcp/udp 5060-5061                                      (SIP)
```

Everything else is `DROP`. That kills, as remote entry points:

| Service | Port | Verdict |
| --- | --- | --- |
| `lighttpd` (BMW AppKit IPCE) | 80 | binds `0.0.0.0`, but dropped |
| `browserd` WebSocket | 8082 | dropped |
| `mdnsd` | 5353 | dropped |
| `sshd.socket` | 22 | gated by `/run/backdoor` |
| `HDRadio` | 3125 | gated by `/run/backdoor` |

Note the lighttpd config is genuinely interesting —
`$HTTP["url"] =~ "^/(trace|core)" { server.document-root = "/mnt/quota/sys/";
dir-listing.activate = "enable"; webdav.activate = "enable" }` plus
`$HTTP["url"] =~ "^/cgi-bin/" { cgi.assign = ( "" => "" ) }` would be a file-write
and code-exec surface **if it were reachable**. It is not.

The one interface we never tested is **VLAN 73**. Ports
`49152–65535` are open there. `tools/en2_vlan73.py` exists but was never run
because the ENET adapter used could not transmit 802.1Q tags.

---

## 7. DLT (port 3490)

**How it opens:** coding block `0x3004` byte 11 (`TRACE`) set to `0x01`
(`ext_tracing`), or the supplier menu's *DLT Setting → External*.
`a15_dlt_manager` then calls `control-dlt-firewall.sh open [debug]`, which adds
`iptables -A INPUT -i vbr0 -p tcp --dport 3490 -j ACCEPT`.

**Why it is not a root path:** `/etc/dlt-system.conf` has `ShellEnable = 0`, and
its file-transfer feature is *push* (apps hand files to the client), not *pull*.
`a15_dlt_manager` registers its own injection callback, but its only `system()`
call is a fixed `rm /tmp/logdata/InternalTrace/dlt_offlinetrace_*`.

Worth retrying only if you can set the coding block (see
`tools/en2_coding_trace.py`) **and** find something useful in the logs.

---

## 8. Feature Installer

Reverse-engineered: it validates the code against
`remotecloudinstaller.azurewebsites.net`, receives a `FeatureList` **plus an
`Endpoint`**, then connects to that endpoint. The unlock is **server-driven**.
Without a valid code there is no endpoint, and the local binary contains no
unlock logic to replay.

---

## 9. Things that are *not* dead ends (for the next person)

- **`0x23` / `0x3D` / `0xBA` / `0xBB`** — raw memory read/write services. Never
  scanned. `tools/en2_sids.py` exists precisely for this.
- **`27 13` / `27 09` / `27 1D`** — SecurityAccess levels above 3.
- **VLAN 73 / SOME/IP** — untested reachability, and `sd-daemon` has a
  suspicious `StaticArray::push is full for push.` path.
