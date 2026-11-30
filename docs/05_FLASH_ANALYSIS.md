# 05 — SWDL, the bootloader, and why the NBT trick does not transfer

---

## 1. Two root filesystems, several partitions

From `mkemmc.sh` (the factory eMMC creation script, in the bootloader rootfs):

```
/dev/mmcblk0p1   → /mnt/entryevo_rootfs_flashing    bootloader rootfs
/dev/mmcblk0p3   → /mnt/entryevo_rootfs_normal      application rootfs   ← /usr/bin/earlystarter
/dev/mmcblk0p7   → navi_db
/dev/mmcblk0p8   → iba_data
/dev/mmcblk0p9   → voicein_data
/dev/mmcblk0p10  → navi_app
/dev/mmcblk0p11  → navi_db
```

Both root filesystems are plain **ext4** populated by untarring an archive, so
they are writable in principle (`mount -o remount,rw /` is used by the factory
script and by the entry-aad installer).

`mkemmc.sh` also kills the HMI/PAL/navi processes before touching the eMMC — the
unit can rebuild itself from a serial console, which is the ultimate recovery
path.

---

## 2. The flasher runs on the Cortex-M4, not the A15

`m4.bin` is a **TAR archive** whose first entry is `dra7-ipu1-fw.xem4`, which is
a **32-bit ARM ELF** (`e_machine = 0x28`, Thumb entry, 55 program headers,
88 sections).

Strings from that ELF describe the entire flash stack:

```
[FLS] 1st Erase Req  /  [FLS]not 1st Erase Req
Hw_EraseFlash[Addr:%x][SWEID:%d]
Hw_WriteFlash[Addr:%x][Len:%d]
PDsp_EraseMemoryStart, Method: %d, FormatIdentifier: %d
PDsp_EraseMemoryResult, Handle: %lu, SweId: %d, Result: %d
DlogHU_UnsetSweValidFlagStart
DlogHU_UnsetGlobalValidFlagStart
DlogHU_EraseSweDescrTableEntryStart
[FLS]AllvalidFlag[0x%x][0x%x]
[FLS]Dependency Check[Can Active]
CheckMemory SetValidFlag
[SweID:%d]ValFlag OK(Valid)  /  NOTOK(InValid)
[KISU]Verify OK[%04x]  /  Verify NG[%04x]
[FLS]Signature NULL pointer. Invalid Sig Send
DlogHU_GetPtr2Signature, sweid %d
```

So the chain is:

```
erase (clears flags)  →  write  →  CheckMemory  →  SetValidFlag
```

and a missing signature is an explicit error, not a skip.

### Memory map from the ELF section headers

| Section | Address | Meaning |
| --- | --- | --- |
| `.text` | `0x00004000`, 1.2 MB | code |
| `.const` | `0x00125058` | strings |
| `swe_validflag` | `0x827E0000`, 16 B | valid flags; file content `5A 5A …` |
| `dlog_Hwel` | `0x827E0080` | HWEL descriptor |
| `dlog_boot` | `0x827E0100` | `00 00 34 AC` = BTLD SWID |
| `dlog_swe1…21` | `0x827E0300 + n*0x200` | one 331-byte descriptor per SWE |
| `hash_Data0…21` | `0x827E0290 + n*0x200`, 32 B each | per-SWE SHA-256 |
| `supp_menu` | `0x827E5000` | supplier menu data |

`dlog_swe1` contains `00 00 3B B8`, the SWFL SWID.

### The killer detail

`hash_DataN` and `swe_validflag` are `.bss` — **zero in the image and filled at
runtime**. The M4 hashes each SWE on boot and compares. There is no persistent
file to pre-seed, so a modified SWE image cannot be made valid.

---

## 3. The SWFL package format

Each SWEF has two sidecar files under `/opt/.ids/db/swfl_<id>/`:

### `<id>.la` — manifest

Header: `[total_size:4 LE][path_len:2]["path"]…`
Entries: `[name_len:2]["name"][type:2][size:4][?:9][hash_len:2=0x20][SHA-256:32]`

Names are **relative to the root**: `./bin/bash`, `./etc/dlt.conf`, …

### `<id>.sal` — signature

```
00 00 00 40   +   256 bytes (RSA-2048 signature)
```

### The firmware tarball

The real update payload we had (`tail.bin`, 191 MB) is a **plain uncompressed
TAR**:

```
./                      (dir, mode 0000755)
./dra7-entryevo.dtb     81 KB
./zImage                3.6 MB
…
/tmp/rootfs/opt/.ids/db/swfl_00003bb8/swfl_00003bb8.sal
```

Permissions are preserved in the TAR header (`0000755`), so a repacked archive
would keep `earlystarter` executable — **if** it got past verification.

---

## 4. Why the NBT-Evo method does not transfer

The NBT-Evo trick (`vandelayautollc/nbt-evo-reversing`,
`Xayanix/nbt-evo-ssh-unlocker`) is:

> craft a **WOODOO container** with `TargetPath=…;Name=…` and **no signature
> record**; `SwdlMaster` accepts it and copies the file onto the live partition.

That relies on a **path-based file-copy job** in the NBT bootloader. EntryEvo has
none:

- Sweeping `m4.bin`, the bootloader rootfs and the application rootfs for
  `TargetPath`, `FileCopy`, `CHB`, `Woodoo` returns only unrelated hits
  (`[HIS]` history copy, audio `Copy to shared`, glib `FileCopy` symbols).
- The EntryEvo erase takes a **SWEID**, not a path.
- The `.sal` is a **separate file**, and a missing signature is explicitly
  `Invalid Sig Send`.

### The WOODOO container format (for reference / NBT units)

Decoded from the container inlined in `nbt_optdebug_flash.py`
(216 327 bytes, `TargetPath=/fs/sda0/opt/sys/etc/;Name=starter.cfg;Tag=FIL;CPU=Omap;`):

```
block: [marker:1][b1:1][b2:1][len:4 LE][b7:1][b8:1][payload:len]

block 0:  01 01 00 | 01 00 00 00 | 01 00 | 01
block 1:  02 02 00 | len  | 01 00 | "TargetPath=…;Name=…;Tag=FIL;CPU=Omap;"
block 2:  04 02 00 | len  | 01 00 | <file bytes>
```

`tools/en2_patch_earlystarter.py` can build this format, but **it will not be
accepted by an EntryEvo bootloader**.

---

## 5. The correct programming-mode sequence

If you still want to reach the bootloader (for `27 11` or to observe), the
sequence that matters — and which we initially got wrong — is:

```
10 03                          extended session
22 2504                        read flash timing
31 01 0F0C 03                  EnergyMode = Flash
22 100A                        verify EnergyMode == 03
85 02                          DTC setting off
28 01 01                       CommunicationControl quiet
22 F100                        sub-state
31 01 1003 01                  SetExtendedMode
22 100E                        verify ExtendedMode
10 03                          extended session AGAIN  ← we used to miss this
22 2504
10 02                          programming session; the HU self-reboots
   [close the socket, poll 22 F186 until session byte == 0x02]
```

A session byte of `0x02` from `22 F186` **is** the bootloader. Do not
misinterpret it as "the app is still running".

Teardown (from `Xayanix`, worth copying):

```
31 01 100F          ActivateApplicationMode (consumes the EnergyMode window)
31 01 0F0C 00       EnergyMode off       (retry with 10 03 in between)
31 01 1003 00       ExtendedMode off
28 00 01            comms normal
85 01               DTC setting on
11 01               reset — only when both registers read back 00
```

**Do not reset while either register is non-zero.** That is how units end up in
a state that needs a serial console.

---

## 6. Signature — the summary

| Question | Answer |
| --- | --- |
| Does the bootloader check a signature? | Yes (`DlogHU_GetPtr2Signature`, `[FLS]Signature NULL pointer`) |
| Can the signature be omitted? | No — NULL is explicitly invalid |
| Can a file be dropped at a path without a signature? | No — there is no path-based job |
| Can a whole SWE be replaced? | Only with a valid signature; hashes for the running SWE live in RAM |
| Is there any bypass found? | No |
