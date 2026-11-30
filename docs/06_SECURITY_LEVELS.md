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
python tools/en2tool.py raw --uds "10 03"
python tools/en2tool.py raw --uds "27 13"
python tools/en2tool.py raw --uds "27 15"
python tools/en2tool.py raw --uds "27 1D"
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

## 5. What the M4 firmware reveals about level 15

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

## 6. The vendor path, for reference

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
