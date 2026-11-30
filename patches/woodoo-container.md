# WOODOO file-copy container format (NBT-Evo class units)

Decoded from the container inlined in
[`vandelayautollc/nbt-evo-reversing`](https://github.com/vandelayautollc/nbt-evo-reversing)
`nbt_optdebug_flash.py`. It is reproduced here so the format is documented, not
because it works on EntryEvo — **it does not** (see `docs/05_FLASH_ANALYSIS.md`).

## Structure

```
block = [marker:1][b1:1][b2:1][len:4 LE][b7:1][b8:1][payload:len]
```

The sample container is 216 327 bytes:

| Offset | Block | Content |
| --- | --- | --- |
| `0x00000` | `01 01 00 \| 01 00 00 00 \| 01 00 \| 01` | version marker |
| `0x0000A` | `02 02 00 \| 43 00 00 00 \| 01 00 \| …` | metadata, 67 bytes |
| `0x00056` | `04 02 00 \| a8 4c 03 00 \| 01 00 \| …` | file data, 216 232 bytes |

Metadata payload is a semicolon-separated key=value string:

```
TargetPath=/fs/sda0/opt/sys/etc/;Name=starter.cfg;Tag=FIL;CPU=Omap;
```

The file data is the target file verbatim (in this case an XML `DynamicConfig`).

## Why it is accepted on NBT

The container carries **no signature record**. NBT's `SwdlMaster` treats
"signature absent" as acceptable and performs a **live file copy** to the path in
`TargetPath`.

## Why it is not accepted on EntryEvo

- No `TargetPath` / `FileCopy` / `CHB` job exists in `m4.bin` or the bootloader rootfs.
- EntryEvo erase takes a **SWEID**, not a path.
- A missing signature is an explicit error: `[FLS]Signature NULL pointer. Invalid Sig Send`.

## Building one anyway

`tools/en2_patch_earlystarter.py` can emit this format:

```bash
python tools/en2_patch_earlystarter.py all
# -> C:\BMW\en2-patch\earlystarter.patched
# -> C:\BMW\en2-patch\container.bin
```

Useful if you are working on an NBT-Evo unit, or if you want to confirm the
rejection empirically on an EntryEvo.
