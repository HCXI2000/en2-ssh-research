# 06 — SecurityAccess levels, and the real SSH sequence

This is the document that changed everything. Read it before attempting anything
else.

---

## 1. What the community published (and we confirmed)

A comment on
`Sq00ky/Supra-iDrive6-Android-Auto#86`
(2026-11-29) recorded the **exact UDS sequence** that Feature Installer sends to
enable SSH on an EntryNav2. Reproduced here because it is the single most useful
artefact in this whole investigation.

### The sequence

```
27 13 / 27 14        SecurityAccess — level 7
2E F1 90             WriteDataByIdentifier — VIN (unchanged value)
11 01                ECUReset → 51 01
27 15 / 27 16        SecurityAccess — level 8          ← THE GATE
31 01 A0 B0          RoutineControl — "enable SSH"      ← THE ACTION
31 03 A0 F6          RoutineControl results — read status
11 01                ECUReset → 51 01
```

After this, DTC **`B7F8E5 = 2F`** appears, described as *"Telnet/SSH mode
active"*.

### Why this matters

`31 01 A0 B0` **works** — it is not a dead end. What it needs is
`27 15`/`27 16` first.

Direct quote from that comment:

> *"Our **manual A0B0 without 27 15/16 was denied `7F 31 33`**; FI's A0B0
> **after 27 15/16 was accepted**. So the difference is the **VIN-bound security
> access**, not the routine itself."*

We independently hit `7F 31 33` on `A0B0` in every session we tried
(`01`, `02`, `03`, `41`). That is consistent.

### What blocks a free implementation

`27 15`/`27 16` is a **VIN-bound dynamic response**. The key is not derived on
the device from public data — it comes from the vendor backend, which is what
Feature Installer brokers.

So the chain is:

```
VIN ──(vendor backend)──> key for 27 16 ──> A0B0 accepted ──> SSH
```

There is no way around the middle step with the firmware alone.

---

## 2. SecurityAccess level map

Sub-function convention: level *N* uses `2N-1` (request seed) and `2N` (send key).

| Sub-fn pair | Level | Purpose | Public key? |
| --- | --- | --- | --- |
| `27 01` / `27 02` | 1 | generic | ❌ |
| **`27 11` / `27 12`** | **9** (called "L3") | **flash / SWDL** | ✅ **cracked, and it is not VIN-bound** |
| `27 13` / `27 14` | 10 | first step of the SSH sequence | ❌ |
| **`27 15` / `27 16`** | **11** | **SSH enable gate** | ❌ **VIN-bound** |
| `27 1D` / `27 1E` | 15 | exists in M4 as `[DebugMode]SecurityAccess_UNLOCKED_LVL_15_CompareKey` | ❌ untested |

### The odd-numbered "L3" vs "level 9"

The community calls `27 11`/`27 12` "**L3**". By the 2N-1 convention that is
level 9. The naming is historical (BMW ODX uses L1…L5 for something else). Do not
let the label confuse you — `27 11` is the flash-unlock pair, and it is the only
publicly broken one.

### `27 11` algorithm (public, works)

```
Tester sends:      27 11 <tester-id:4>          → 67 11 <seed:8>
MD5 input:         [tester-id:4][000034AC:4][seed:8]
D  = int.from_bytes(md5(input).digest(), "little")
s  = pow(D, d, n)                                # RSA-1024, e = 3
sig = s.to_bytes(128, "little")
wire = 00 00 00 20 + each 32-bit word of sig byte-reversed   (134 bytes)
Tester sends:      27 12 <wire>                  → 67 12
```

`000034AC` is the **EntryEvo BTLD SWID** — it is the "controller" field, and it
differs per platform (NBT-Evo uses `00001FFD`).

This key is published by `vandelayautollc/nbt-evo-reversing` for NBT and
independently held for EntryEvo. It is **not** VIN-bound, which is why it can be
shared openly.

---

## 3. Why `27 15`/`27 16` cannot be faked

Three independent observations:

1. **The response is VIN-bound.** FI sends the VIN over the tunnel before the
   vendor server computes the key. Two different VINs produce different keys for
   the same seed (claimed by FI users; consistent with the design).
2. **Nothing in the firmware can derive it.** A full string and code sweep of
   the application rootfs, the bootloader rootfs and `m4.bin` shows no RSA
   private key other than the L3 one, and no table indexed by VIN.
3. **`A0B0` is gated on an authorisation bit that L3 does not set.** Even with
   `67 12` granted, `A0B0` returns `7F 31 33`.

---

## 4. What to try if you cannot get a code

Ordered by cost. Only the first is free.

1. **`27 1D`** — ask for a level-15 seed. If the unit answers `67 1D <seed>`,
   the M4's `[DebugMode]SecurityAccess_UNLOCKED_LVL_15_CompareKey` path exists.
   We never tested it. Cost: one UDS request.
2. **`27 13`** — if this returns `67 13 <seed>` and the **L3 key** signs it
   successfully (`67 14`), then the key is level-agnostic and level 11 might be
   reachable too. That would be the breakthrough. Untested.
3. **`27 09`** — level 5. Mentioned by commercial tools as *"real L5 key"*.
   Untested.

Test them with:

```bash
python tools/en2tool.py raw "10 03"
python tools/en2tool.py raw "27 13"
python tools/en2tool.py raw "27 15"
python tools/en2tool.py raw "27 1D"
```

Interpretation:

| Response | Meaning |
| --- | --- |
| `67 1x <8 bytes>` | level exists, seed returned |
| `67 1x 00 00 …` | level exists but **already unlocked** (zero seed) |
| `7F 27 12` | that sub-function does not exist |
| `7F 27 7F` | wrong session — try `10 02` / `10 41` |
| `7F 27 33` | too many attempts, wait |

**A zero-length seed means someone already unlocked it in this session** — that
is itself worth knowing.

---

## 5. Measured on the unit, 2026-12-01

Everything above was reasoning and second-hand reports. This section is what a
live EE0002 actually answered, run with `tools/en2_quicktest.py` and a series of
targeted probes. Unit: VIN `WBA1A3102CE928348`, session `0x01` at rest,
`169.254.121.54:6801` reachable.

### 5.1 No memory services exist

A full SID sweep (`0x00`–`0xFF`, minimal payload) found **15** services:

```
0x10 0x11 0x14 0x19 0x22 0x27 0x28 0x2E 0x31 0x34 0x35 0x36 0x37 0x85 0x86
```

**`0x23`, `0x3D`, `0xBA` and `0xBB` are absent.** `en2_sids.py`'s hoped-for
one-shot — a direct memory write to `0x01147C` — is **not available on this
unit**. That avenue is closed with evidence, not inference.

### 5.2 `27 11` works, but only in programming session, with a 4-byte tester id

In sessions `0x01` and `0x03`, *every* `27` sub-function returns `0x7F`
(serviceNotSupportedInActiveSession). The service is not offered there at all.

The programming session requires the full EnergyMode preparation sequence, and
with it `10 02` succeeds:

```
10 03                 -> 50 03 00 32 01 f4
31 01 0F0C 03         -> 71 01 0f 0c      EnergyMode = Flash
22 100A               -> 62 10 0a 03      confirmed
85 02                 -> c5 02
28 01 01              -> 68 01
31 01 1003 01         -> 71 01 10 03
22 100E               -> 62 10 0e 01      ExtendedMode = 01
10 03                 -> 50 03 00 32 01 f4
10 02                 -> 50 02 00 32 01 f4   ★ programming session
22 F1 86              -> 62 f1 86 02          confirmed
```

**Payload length matters, and only one length is accepted.** Sweeping it:

| payload | `27 11` result |
| --- | --- |
| `27 11` (2 B) | `NRC 0x13` incorrectLength |
| `27 11 0000` (4 B) | `NRC 0x13` |
| **`27 11 00000000` (6 B)** | **`67 11 <seed:8>`** ✅ |
| `27 11` + 6 B (8 B) | `NRC 0x13` |
| `27 11` + 8 B (10 B) | `NRC 0x13` |

and the L3 signature is accepted:

```
27 11 00000000  -> 67 11 64 b7 03 a4 0c f9 28 fc
27 12 <134 B>   -> 67 12
```

**So the documented L3 algorithm is confirmed correct against this exact unit.**
That is the one thing in this repository that is now verified end-to-end.

### 5.3 `27 15` exists but is unreachable

The interesting result. In the programming session, with the correct 6-byte
length:

| sub-function | response | meaning |
| --- | --- | --- |
| `27 11` (level 9) | `67 11 <seed>` | available |
| **`27 15` (level 11)** | **`NRC 0x7E`** | **exists, but this sub-function is not supported in this session** |
| `27 13` (level 10) | `NRC 0x12` | does not exist |
| `27 1D` (level 15) | `NRC 0x12` | does not exist |
| `27 01`, `27 03`, `27 09` | `NRC 0x12` | do not exist |

`0x13` vs `0x7E` is the useful distinction: `0x13` means the length was wrong,
`0x7E` means the length was right and the sub-function is still refused. So
**`27 15` is a real, implemented sub-function** — it is simply never unlocked in
any session a tester can reach.

### 5.4 Unlocking L3 does not unlock level 11

Sequence run: enter programming, `27 11`/`27 12` (L3 unlocked, `67 12`
returned), then immediately:

```
27 15 00000000      -> NRC 0x7E      still refused
31 01 A0 B0         -> NRC 0x33      still securityDenied
31 03 A0 F6         -> NRC 0x31      requestOutOfRange
31 01 A0 FD         -> NRC 0x22      conditionsNotCorrect
```

**So level 11 is not a successor level to L3.** Holding the flash authorisation
buys nothing for the SSH routine. This kills the "maybe L3 is a prerequisite"
hypothesis with a direct measurement.

### 5.5 No other session accepts it

Each of these was attempted from the extended session, after EnergyMode
preparation where applicable:

```
10 41  -> NRC 0x22     10 40  -> NRC 0x22     10 42  -> NRC 0x22
10 60  -> NRC 0x22     10 61  -> NRC 0x22
```

None can be entered. In session `0x03` with EnergyMode=Flash both `27 11` and
`27 15` answer `NRC 0x22` (conditionsNotCorrect) rather than `0x7F`, i.e. the
service is recognised but the state is wrong — and there is no further state we
can reach.

### 5.6 A note on `22 F1 86`

On this unit `22 F1 86` answers **`62 F1 86 <session>` — four bytes**, no SVK.
The mock and an earlier version of `en2_quicktest.py` both assumed seven bytes
(`<svk:3><session>`). Read `22 F101` for SVK; read `22 F186` for the session
byte only.

### 5.7 What this settles

| Question | Answer, measured |
| --- | --- |
| Do `0x23`/`0x3D`/`0xBA`/`0xBB` exist? | **No** |
| Is `27 11` (L3) as documented? | **Yes, fully verified** |
| Does `27 13` / `27 1D` exist? | **No** |
| Does `27 15` exist? | **Yes — but unreachable in every session** |
| Does L3 unlock level 11? | **No** |
| Does `A0B0` work with L3 held? | **No — still NRC 0x33** |

**The free path is closed on this unit, and it is closed by measurement rather
than by reasoning. What remains is the vendor code.**

---

## 6. What the M4 firmware reveals about level 15

Static analysis of `m4.bin` (the Cortex-M4 IPE image) found **two parallel
SecurityAccess code paths**, distinguished only by their log strings.

Both strings live in `.text` (VAs `0x189C0` and `0x189F9`), and a pointer to the
first one sits in the constant table at file offset `0x165D5B`:

```
file 0x16133  va 0x189C0   "[DebugMode]SecurityAccess_UNLOCKED_LVL_15_GetSeed\n"
file 0x1616C  va 0x189F9   "[DebugMode]SecurityAccess_UNLOCKED_LVL_15_CompareKey\n"
file 0x161A0  va 0x18A2D   "[diag]Secur Get Seed[result:%d]\n"
file 0x161CE  va 0x18A51   "[diag]Secur Compare Key[result:%d]\n"
```

### What this means

The `[DebugMode]` strings are a **separate logging branch** that only executes
when debug mode is set, and their name says the level 15 security access is
**`UNLOCKED`** on that branch — i.e. no key comparison is needed.

This corroborates the commercial-tool behaviour rumoured in the community: the
"L5 key" is not a magic constant you can extract. **In debug mode, level 15 is
simply not locked.**

It does **not** give a shortcut, because it is circular:

```
debug mode ──> level 15 unlocked ──> A0B0
    ^
    └── requires m4/DebugModeFlag == 0xBD4AC3A6 (see 03_THE_SSH_GATE.md)
        and there is no UDS path to write that
```

So the M4 analysis **confirms the gate**, and confirms that the vendor server is
not doing anything clever on the device — it is flipping the debug flag.

### Reproducing the analysis

The image is `usr/local/bin/m4.bin` from the bootloader rootfs: a TAR whose first
member is `dra7-ipu1-fw.xem4`, an ARM ELF at offset `0x200`.

```
.text      vaddr 0x00004000  file 0x001778  size 0x121054
.cinit     vaddr 0x00165E18  file 0x163590
.const     vaddr 0x00125058  file 0x1227D0
```

Disassemble `.text` as **Thumb** (`CS_MODE_THUMB`); it is 501 133 instructions.

---

## 7. The vendor path, for reference

Feature Installer flow, from static analysis of `Feature_Installer.exe`
(120 MB .NET single-file bundle):

```
1. User enters code  XXXXX-XXXXX
2. POST https://remotecloudinstaller.azurewebsites.net/.../ValidateFeatureCode2
      ?code=<base64 of the code>
3. Response JSON: { Success, Message, FeatureList, Endpoint }
4. Tool connects to <Endpoint>  (a vendor-controlled TCP relay)
5. Through that relay the vendor server drives UDS on the head unit
6. The feature list includes entries like "EntryNav2; Enable SSH"
```

The `Endpoint` is only returned for a valid code. Without one, there is nothing
local to replay — the unlock logic is **server-side**.

Known failure modes, from the issue thread:

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Failed to ping HU` | FI hard-codes `169.254.1.0`; the real HU IP differs | add a `169.254.1.0/32` loopback alias pointing at the real IP |
| Code reports Success but 22 still closed | the run skipped `27 15/16` + `A0B0` (no-op) | look for `27 15/16` and `31 01 A0 B0` in the FI log |
| Temporary SSH, dies on reboot | FI closes the window itself | connect while it is open, then persist it yourself |
