# 09 — Car test plan

> **Status 2026-12-01: rounds 1 and 2 have been run on a live unit.**
> Results are in `06_SECURITY_LEVELS.md` §5 and `04_DEAD_ENDS.md` §4b.
> Summary: no memory services, `27 15` exists but is unreachable, and L3
> does not help. What is left below is still worth running on *another*
> unit — EE0002 builds differ — but on VIN `WBA1A3102CE928348` the free
> path is closed.


Everything that is still unverified, in the order it should be tried, with the
interpretation table for each result. This is the document to take to the car.

Nothing here has been run on a live unit yet. Everything marked ✅ elsewhere in
this repo has been.

---

## Before you start

| Item | Why |
| --- | --- |
| Head unit **fitted in the car** | The ENET socket on the bench is not the diagnostic gateway |
| ENET cable, PC on the same link | |
| Ignition in diagnostic mode | **Do not press the brake.** Press start three times quickly |
| `en2tool.py` and friends | See `tools/` |
| **A backup of the current coding** | Required before §4 |

### Preview what success looks like, without a car

`tools/mock_en2.py` simulates the diagnostic endpoint on
`127.0.0.1:6801`. It has three modes:

| flag | simulates |
| --- | --- |
| *(none)* | an ordinary locked unit: no `0x23`, no `0x27` levels, `A0B0` -> `NRC 31` |
| `--flashable` | a unit that will enter the bootloader and accept L3 |
| **`--win`** | **a unit where the path succeeded** |

`--win` is the useful one before you go to the car. It implements `0x23`,
`0x3D`, `0xBA`, `0xBB`, hands out seeds for levels 10 / 11 / 15, accepts the
L3 signature, and lets `31 01 A0 B0` return a positive response.

```bash
# terminal 1
python tools/mock_en2.py --win
# terminal 2
python tools/en2_quicktest.py --ip 127.0.0.1
```

You get, in order:

```
level 11  seed: 67 15 a1 b2 c3 d4 e5 f6 07 18
          key : 67 16   <- unlocked
31 01 A0 B0  -> 71 01 A0 B0
31 03 A0 F6  -> 71 03 A0 F6 01
31 01 A0 FD  -> 71 01 A0 FD 01
hot SIDs: 0x23 0x3D 0xBA 0xBB all present
```

**That is the shape of a win.** When you run the same command against the
real unit, anything less than this is a no. Comparing against this output is
faster and less ambiguous than interpreting raw hex in the car.

### One command does all of rounds 1 and 2

```bash
python tools/en2_quicktest.py
```

It runs the connectivity check, the full UDS service scan, the
SecurityAccess probe and the port snapshot, then writes
`en2_quicktest_<time>.txt` plus a matching `.json`. The last section of the
report is a plain-language verdict you can paste into the issue. Use
`--only a|b|c|d|e` to run one stage.

If it cannot reach `6801` it prints the five things to check, in order,
instead of throwing.

Sanity check:

```bash
python tools/en2tool.py id
```

Expect the VIN and `session 0x01`. Cross-check the HWEL against the label
(`00005D1E 002.001.005`).

---

## Round 1 — read-only recon (zero risk)

### 1.1 Scan every UDS service ID

```bash
python tools/en2_sids.py
```

**This is the single most valuable test in the whole plan.** It answers whether
`0x23` (ReadMemoryByAddress), `0x3D` (WriteMemoryByAddress), `0xBA` or `0xBB`
exist on this unit.

| Result | Meaning | Next |
| --- | --- | --- |
| **`0x3D` or `0xBB` present** | **game over — write `0xBD4AC3A6` to `0x01147C`** | §4 |
| `0x23` only | can read memory, cannot write | dump `0x01147C` to learn the current state |
| none | dead end | Round 2 |

Interpretation: `7F xx 11` means the service does not exist; any other NRC means
it does.

### 1.2 Session scan

```bash
python tools/en2_surface.py sessions
```

Watch for any session outside `01 / 02 / 03 / 41`. A hidden engineering session
would be interesting.

### 1.3 Routine sweep

```bash
python tools/en2_surface.py routines
```

Look for positive responses in ranges we never covered: `0x0100-0x01FF`,
`0x0300-0x03FF`, `0x1100-0x17FF`, `0x2000-0x23FF`, `0x4100-0x4FFF`,
`0x7100-0x7FFF`, `0xFE00-0xFFFF`.

---

## Round 2 — SecurityAccess levels (zero risk)

**This is the only place a free breakthrough is still possible.** If any level
accepts the L3 key, the SSH gate is open without a vendor code.

```bash
python tools/en2_sa_probe.py --levels 9,10,11,15 --test-a0b0
```

The tool requests a seed for each level, signs it with the **L3 key** we already
have (`tools/../nbtkit/l3_en2.json`), and reports the outcome.

### Interpretation

| Response to `27 <2N-1>` | Meaning |
| --- | --- |
| `67 xx <8 non-zero bytes>` | level exists, seed returned |
| `67 xx 00 00 00 00 00 00 00 00` | **level already unlocked in this session** |
| `7F 27 12` | sub-function does not exist |
| `7F 27 7F` | wrong session — retry in `10 02` or `10 41` |
| `7F 27 33` | refused (a prerequisite routine may be missing) |
| `7F 27 22` | conditions not correct |

| Response to `27 <2N>` | Meaning |
| --- | --- |
| `67 <2N>` | **★★★ the L3 key works for this level** |
| `7F 27 35` | invalid key — this level uses a **different** (VIN-bound) key |
| `7F 27 36` | attempt limit — stop testing this level, wait |

If level 11 unlocks, immediately:

```bash
python tools/en2tool.py raw "31 01 A0 B0"
python tools/en2tool.py raw "31 03 A0 F6"
```

then check `tcp/22` on both `169.254.1.0` and the gateway address.

---

## Round 3 — the supplier menu (zero risk)

`SERVICE_MENUE` is coded ON on this car, so the menu exists. It is the only
surface that drives `a15_dlt_manager` and `PersistencyManager` directly. See
`08_SUPPLIER_MENU.md`.

### 3.1 Find the entry

Try, in order:

1. iDrive controller: hold **OPTION** for ~3 s
2. Settings → About/version → tap the version text 5–7 times
3. Main menu → vehicle info → long press

**Photograph the entire menu tree once you find it.** Nobody has published it for
EntryEvo.

### 3.2 `DLT Setting` — the one worth trying

Select `External` or `Both`, then immediately:

```powershell
Test-NetConnection <HU-IP> -Port 3490
```

| Result | Meaning | Next |
| --- | --- | --- |
| **True** | DLT port opened on the ENET interface | capture a full DLT log |
| False | only `vbr0.73` was opened | needs VLAN 73 (§5) |

`/etc/dlt-system.conf` sets `ShellEnable = 0`, so expect **logs only, no shell**.
Logs may still leak persistence keys or memory addresses.

### 3.3 `UART Tool Setting`

Open it, screenshot every option. If it can route a console onto an existing
connector, that is a direct root path — but it needs physical access.

### 3.4 `Debug Menu`

`DSP_DEBUG_MENU`, `DSP_SPEED_LOCK_SWITCH`, `DSP_NAVI_DB_UPDATE`, `Survey mode`.
Almost certainly radio-DSP only, but it is free to try.

---

## Round 4 — coding write (risky)

**Only after a successful read and a backup.**

```bash
python tools/en2_coding_trace.py read      # must succeed
python tools/en2_coding_trace.py probe     # find the length 2E 3004 accepts
python tools/en2_coding_trace.py write --trace ext --commit
```

This only opens DLT. It does **not** open SSH.

---

## Round 5 — VLAN 73 (only if 3.2 fails)

`tools/en2_vlan73.py` needs Npcap. Uncertain whether the ZGW even forwards
tagged frames to the diagnostic port.

---

## Round 6 — the vendor code (when it arrives)

### Capture first

1. Install Npcap / Wireshark
2. Filter `tcp port 6801`, start capture on the **ENET** adapter
3. Run Feature Installer with the code
4. Stop, **save as pcap** (not pcapng)
5. Decode:

```bash
python tools/hsfz_pcap_decode.py capture.pcap --full --out fi_session.txt
```

This prints the `27 15` **seed** and the `27 16` **key** the vendor server sent.
If the seed turns out to be fixed, that capture is reusable forever.

### And race the window

Feature Installer opens SSH only for the duration of its own run. Prepare a
second terminal with:

```bash
python tools/en2tool.py raw "31 01 A0 B0"
```

and be ready to hit it the moment the installer reports success.

### After it succeeds

```powershell
Test-NetConnection <HU-IP> -Port 22
```

Known pitfall: **port 22 can still be closed by the firewall even after a
successful unlock.** If so, the fix is through the shell you now have:

```sh
iptables -P INPUT ACCEPT
iptables -F
```

---

## Recovery

If the unit ends up in a strange state:

```bash
python tools/en2tool.py raw "10 03"
python tools/en2tool.py raw "31 01 0F0C 00"
python tools/en2tool.py raw "31 01 1003 00"
python tools/en2tool.py raw "28 00 01"
python tools/en2tool.py raw "85 01"
python tools/en2tool.py raw "10 01"
```

`31 01 0F0C 00` (EnergyMode off) is the single most effective line.

If `6801` stops answering: wait 30 s, reseat the ENET cable, then reboot the head
unit by holding the volume knob for ~30 s.

---

## What is still missing

| Gap | Blocks | How to close it |
| --- | --- | --- |
| The `27 15` algorithm | free SSH | capture a Feature Installer run (§6) |
| Whether `0x3D` / `0xBB` exist | a one-shot win | §1.1 |
| The supplier-menu tree | an untested surface | §3.1 |
| The ALPS WiFi+BT module part number | CarPlay upgrade | photograph a WiFi-equipped board |
| What `A0B0` does inside the M4 | understanding | disassembly, ongoing |
| The exact meaning of `swe_validflag` | signature bypass | disassembly, ongoing |
