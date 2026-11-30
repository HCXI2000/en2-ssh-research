# The `earlystarter` debug-flag patch

## Target

`/usr/bin/earlystarter`, 39 064 bytes, ARM EABI5 hard-float.

| Item | Value |
| --- | --- |
| Function | `Get_DebugModeFlag` |
| Virtual address | `0x0C478` |
| **File offset** | **`0x4478`** (`.text` vaddr `0x9E58` − 0x8000 bias) |
| Size | 16 bytes |

## Original

```asm
0x00C478  7c 32 01 e3    movw r3, #0x127c
0x00C47C  01 30 40 e3    movt r3, #1
0x00C480  00 02 93 e5    ldr  r0, [r3, #0x200]     ; r0 = *(u32*)0x01147C
0x00C484  1e ff 2f e1    bx   lr
```

## Patched

```asm
0x00C478  a6 03 0c e3    movw r0, #0xC3A6
0x00C47C  4a 0d 4b e3    movt r0, #0xBD4A           ; r0 = 0xBD4AC3A6
0x00C480  1e ff 2f e1    bx   lr
0x00C484  1e ff 2f e1    bx   lr                    ; original 4th word, unreachable
```

**10 bytes changed out of 39 064.**

## Why this constant

All three consumers compare against `0xBD4AC3A6`:

```asm
; 1) main branch
0x00A918  bl   #0xc478
0x00A91C  movw r3, #0xc3a6
0x00A920  movt r3, #0xbd4a
0x00A924  cmp  r0, r3
0x00A928  beq  #0xade0

; 2) report field
0x00AA9C  bl   #0xc478
0x00AAA0  movw r3, #0xc3a6
0x00AAAC  movt r3, #0xbd4a
0x00AAB0  mov  sl, r0
0x00AAB4  cmp  r0, r3
0x00AAC0  movne r3, #0xe        ; field mode
0x00AAC4  moveq r3, #6          ; debug mode

; 3) second branch
0x00AE70  movw r3, #0xc3a6
0x00AE74  movt r3, #0xbd4a
0x00AE78  cmp  sl, r3
0x00AE7C  beq  #0xb20c
```

## Build and verify

```bash
python tools/en2_patch_earlystarter.py patch
python tools/en2_patch_earlystarter.py verify
```

The script re-disassembles the result with capstone and prints the diff against
the original. Expected: 10 differing bytes, 99.9744% identical.

## BEFORE YOU FLASH THIS

`earlystarter` is the first userspace program the unit runs. If the replacement
loses mode `0755`, is truncated, or lands on the wrong path, **the unit will not
boot**.

- There is **no path-based file-copy job** on EntryEvo (see `docs/05_FLASH_ANALYSIS.md`).
- Whole-partition replacement is blocked by per-SWE SHA-256 verification.
- The only known way to write this file is to already have root.

So this patch is currently **a target, not a delivery mechanism**.

## Reverting

Keep a copy of the original 39 064-byte file. The patch changes exactly
`0x4478..0x4481`. A byte-exact restore of that range undoes it.
