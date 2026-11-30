# 01 — The UDS surface actually observed

Everything below was confirmed on the wire against a real unit, unless marked
otherwise. "NRC" values are the negative response code from byte 3 of a
`7F <sid> <nrc>` reply.

---

## Transport

BMW **HSFZ** over TCP.

| Item | Value |
| --- | --- |
| Diagnostic gateway | `169.254.x.y:6801` — link-local, find yours with the 6811 broadcast |
| Typical HU address | `169.254.1.0:6801` (what FI hard-codes) — **may differ per car** |
| Discovery | UDP broadcast to `169.254.255.255:6811`, reply carries `BMWVIN` + VIN |
| Frame | `[len:4 BE][ctrl:2][SA][TA][UDS…]`, `len` = 2 + len(UDS) |
| `ctrl` | `0x0001` = data, `0x0002` = ack |
| Tester SA | `0xF4` |
| HU TA | `0x63` |
| Functional address | `0xDF` (use for `3E 80` TesterPresent keepalive) |

`P2` window ~2 s, `P2*` ~6.5 s. A long routine emits `7F xx 78`
(responsePending) and resets the window.

---

## Sessions

| Sub-fn | Session | Notes |
| --- | --- | --- |
| `10 01` | default | |
| `10 02` | programming | the HU may reboot into the bootloader; behaviour is non-deterministic |
| `10 03` | extended | |
| `10 41` | coding | reachable **only** as `10 03` → `10 41`; from `0x02` it returns `NRC 12` |

`22 F186` returns the current session (`62 F1 86 <svk:3> <session:1>`), so it is
the cheapest session probe.

**`10 02` and `10 41` are mutually exclusive.** Once you are in `0x41`, the only
way back is a reset.

---

## Readable DIDs (confirmed)

| DID | Content |
| --- | --- |
| `F190` | VIN (17 ASCII) |
| `F101` | SVK (3 bytes) — changes with mode, see below |
| `F100` | sub-state / RASS |
| `F186` | SVK + current session |
| `2504` | flash timing |
| `100A` | EnergyMode (`00` = off, `03` = flash) |
| `100E` | ExtendedMode |
| `1045` | EthIpConfig (needs a 2-byte parameter) → 60-byte IP config |
| `1047` | 1-byte parameter → `00 00 1b e9 0c 02` |
| `37FE` | something coding-related |

### A note on SVK

`22 F101` / `22 F186` return a 3-byte software version key. Seeing a different
SVK in `10 02` does **not** mean you are on a different system — it is the same
firmware reporting its flash-mode state. (We spent hours on this; do not repeat
it.)

---

## Routines (`31 01 <rid>`)

Confirmed positive:

| RID | Meaning |
| --- | --- |
| `0202` | `CheckMemory` — takes `12 44 <lbn:4> 00 00` |
| `0203` | works in every session, returns `71 01 02 03` |
| `0205` | **needs exactly 8 parameter bytes** → returns the VIN |
| `0F0C` | EnergyMode: `31 01 0F0C 03` = flash on, `… 00` = off |
| `1003` | SetExtendedMode: `… 01` / `… 00` |
| `100B` `100F` `1011` `101A` `1040` `1043` `104A` `104E` | positive, purpose partly unknown |
| `A000` | +1 byte, `00`/`01`/`02` OK, `03` → busy → restart |
| `A002` `A003` `A004` | positive |
| `A00A` | 16-byte status: `03` = idle, becomes `01` after `31 01 A00A` |
| `A0FD` | result read → `71 03 a0 fd 00` |
| **`A0B0`** | **SSH enable — exists, always `NRC 33` without `27 15/16`** (see doc 06) |
| `FF00` | eraseMemory — `02 44 <lbn:4> 06` |

Confirmed negative:

| RID | Result |
| --- | --- |
| `A006` `A007` | `NRC 10` |
| `A00B` `A00E` | `NRC 31` |
| `1002` (IDR) | `NRC 13` / `NRC 31` depending on length |
| `0F1F` (SWT/FSC write) | `NRC 7E` in sessions 01/02/03/41 |

---

## Writable DIDs (`2E`)

| DID | Result |
| --- | --- |
| `3000` `3001` `3002` | `NRC 13` (length) — never tried with the exact block length |
| `3004` | **never tested** — this is the interesting one, see below |
| `3100` `3101` | `NRC 33` (security) |
| `F1xx`, `100A` | `NRC 13` / `NRC 31` |

### Coding block `0x3004`

From the NCD data (`syset_table.txt`, 3830 parameter lines), block `0x3004`
holds 285 parameters across bytes 0…32 (so the block is **33 bytes**).

Two entries worth knowing:

```
0x3004  byte 11  mask 0xFF   TRACE
    0x00 = nicht_aktiv
    0x01 = ext_tracing     ← opens DLT on vbr0:3490
    0x02 = int_tracing

0x3004  byte 10  mask 0x40   HTTP_ILEVEL_UPDATE
    0x00 = nicht_aktiv
    0x40 = aktiv
```

**`2E 3004` with a 33-byte payload was never tested.** If it works, `TRACE =
ext_tracing` plus the supplier menu / `a15_dlt_manager` would open the DLT port.
See `04_DEAD_ENDS.md` §7 for why DLT alone probably is not enough.

---

## Negative responses seen, with meaning

| NRC | Name | Where we hit it |
| --- | --- | --- |
| `10` | generalReject | `A006`, `A007`, PIA routine dispatch default |
| `11` | serviceNotSupported | — |
| `12` | subFunctionNotSupported | `10 41` from programming session |
| `13` | incorrectMessageLength | every `2E 30xx` with the wrong size |
| `22` | conditionsNotCorrect | `31 01 FF00` erase before the prep sequence |
| `31` | requestOutOfRange | various unknown RIDs |
| `33` | securityAccessDenied | **everything interesting**: `A0B0`, `27 15` |
| `70` | uploadDownloadNotAccepted | `34` requestDownload |
| `7E` | subFuncNotSupportedInActiveSession | `0F1F` FSC write |
| `7F` | serviceNotSupportedInActiveSession | — |
| `78` | responsePending | long erases |

---

## The services we never scanned

`tools/en2_sids.py` walks **every** service ID `0x00`–`0xFF` and classifies the
reply, which finds services we never thought to try:

- `0x23` **ReadMemoryByAddress**
- `0x3D` **WriteMemoryByAddress**
- `0xBA` / `0xBB` BMW private memory read/write
- `0x2F` InputOutputControlByIdentifier
- `0x2A` / `0x2C` periodic / dynamic DIDs
- `0x38` RequestFileTransfer

**A working `0x3D` or `0xBB` would end this entire problem** — you could write the
magic value straight into `0x01147C`. That is why the scan is the highest-value
single action left.
