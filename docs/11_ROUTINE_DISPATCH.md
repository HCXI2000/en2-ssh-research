# 11 — Where `31 01 A0 B0` is actually dispatched

This document records a negative result that is worth having: we went looking for
the code that implements the SSH routine and could not find it in either
processor's firmware.

That is not a "we did not look hard enough" note. It changes what an attacker
would have to do, so it belongs in the record.

---

## 1. `A0B0` is not in the M4 firmware

`m4.bin` → `dra7-ipu1-fw.xem4`, `.text` 0x121054 bytes at vaddr `0x4000`.
Disassembled in Thumb mode: **501 133 instructions**.

Searches run over the whole image:

| Pattern | Result |
| --- | --- |
| `31 01 A0 B0` (whole UDS command) | **0 occurrences** |
| `movw rX, #0xA0B0` / `movt` pair | **0 occurrences** |
| `A0 B0` as a 16-bit little-endian immediate | 14 occurrences — all coincidental, none in a dispatch context |
| `00 A0 02 A0` (the A000/A002 pair, if there were a table) | 0 occurrences |

Compare with routines that definitely are handled: `0F0C` (EnergyMode) and
`1003` (SetExtendedMode) appear as constants in `a15_dlt_manager`. `A0B0` does
not appear anywhere comparable.

**Conclusion: the M4 does not recognise `A0B0` as a literal.** It may still reach a
handler through a computed index, but it is not a `switch` on the routine id.

## 2. `A0B0` is not in the A15 userspace either

A full-tree scan of the application rootfs (2 596 files in the size window) for
the 32-bit little-endian value `0xA0B0` returns 35 files. Every hit is
coincidence:

- `wqy-microhei.ttc`, `Arial.ttf`, `LinLibertine_Rah.ttf` — CJK font tables
- `libicudata.so.55.1` — Unicode data
- `dic_HongKong.dic` — dictionary
- `libip6t_rt.so`, `bridge.ko`, `snd-usb-audio.ko` — unrelated blobs
- **`/usr/local/bin/DiagProxyIC`** — the one that looked promising

`DiagProxyIC` has exactly one hit, at file offset `0xD84`. That offset is inside
`.dynsym` (off `0x830`..`0x1080`), not `.text` (off `0x2320`..`0xADCC`), and it is
not on a 16-byte symbol boundary. **It is a false positive.**

There is also no ODX/SGBD database on this unit: `/opt/.ids/db/` contains only

```
swfl_00003bb8.la
swfl_00003bb8.sal
```

so the routine table is not sitting in a file we could read.

## 3. What that implies

`A0B0` returns `7F 31 33` (securityAccessDenied), not `7F 31 31`
(requestOutOfRange). So the unit **knows the routine exists** — it is the
authorisation check that fails, and it fails before any handler is reached.

Three readings are consistent with the evidence:

1. **The handler is behind the `27 15` unlock**, and its code is only reachable
   after the security state advances. A routine that is never dispatched from an
   unauthorised state may simply not be findable by constant search if its id is
   carried as data rather than compared.
2. **`A0B0` is a "virtual" routine**: the request is accepted by the diagnostic
   layer and translated into a persistence or MOST operation, so the id never
   appears in the code that does the work.
3. **It is implemented in the bootloader rootfs**, which is a second, separate
   rootfs that has not been disassembled for this string.

Of these, (1) is the most likely.

## 4. The persistence save path is MOST, not UDS

`PersistencyManager` was analysed as the other candidate — it owns
`/Data/mnt-c/shared/public/pcl_custom_key_value_file.{dat,bak,cache}` and logs
`key value file save Success` / `failed`.

It imports `pclKeyReadData` but **not** `pclKeyWriteData`, i.e. it does not use the
persistence client API at all. It is the thing behind the API.

Its fblock handlers are:

```
CheckHeader_CSM4_UpdatePersistency
CheckHeader_WriteLinux_DevClear
CheckHeader_SUP_System
CheckHeader_Diag_System
```

and the surrounding log strings describe the flow:

```
vMOST header check start
Not Fkid:            Not OPType:          Report OPType:
Error Length:        Not supported Function:
Not supported FBlock:
partitionNo:
A15 persistency area save Success / failed
key value file save Success / failed
```

Note `partitionNo:` and the absence of any key name. **The save is triggered by a
MOST message carrying a partition number, and it persists what is already in the
shared in-memory database.** It is not a "write this key" API. That is consistent
with what we already concluded in `04_DEAD_ENDS.md`: no HU-side component exposes
a controllable key-write.

And `m4/DebugModeFlag` is written by the **diagnostic tester over UDS**, not by
any process on the head unit. A full-tree search finds ten binaries that mention
the key and **all ten only read it** (`10_BACKDOOR_CONSUMERS.md`).

## 5. So what is left

The offline search for a way to set `m4/DebugModeFlag` is now genuinely
exhausted. Every path has been checked:

| Path | Verdict |
| --- | --- |
| Find `31 01 A0 B0` in M4 or A15 code | **not present** |
| Find an ODX table that could be edited | **no ODX on the unit** |
| Find a process that writes the key | **all ten are readers** |
| Find a routine that writes arbitrary keys | the one writer is MOST-fed, partition-number only |
| Overwrite the NOR | integrity check fails |
| Overwrite the SWE | needs a valid `.sal` |
| UART console | no pad on the PCB |
| `0x23` / `0x3D` / `0xBA` / `0xBB` | **untested — needs the car** |
| `27 13` / `27 15` / `27 1D` with the L3 key | **untested — needs the car** |

The two untested rows are the only remaining ways this ends without the vendor
code. Both need the head unit in the car, and both are a few minutes of work.
`09_CAR_TEST_PLAN.md` has the exact commands.
