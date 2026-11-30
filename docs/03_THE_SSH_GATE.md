# 03 — The SSH gate, in detail

This is the most important document in the repository. Everything the unit does
between "boot" and "port 22 answers" is described here, with file offsets so you
can verify each claim yourself.

---

## 1. The persistence key

The head unit keeps its settings in a **PCL** key-value database:

```
/Data/mnt-c/shared/public/pcl_custom_key_value_file.dat   ← live database
/Data/mnt-c/shared/public/pcl_custom_key_value_file.bak   ← previous version
/fezzzz/…                                                  (via mmap, see below)
```

`PersistencyManager` (75352 bytes, `/usr/local/bin/PersistencyManager`) owns it:

```
Key file open success
Key file mmap success
Key file read success
Key file read crc success
Key file crc success
KeyValue file size get:
A15 Pers Area size get:
```

Write path (used only by internal clients):

```
Key file write success
Key file write crc success
key file fsync success
key file rename success(.dat->.bak)      ← atomic replacement
Save key file
```

Key format string found in the PCL library: `0x%08X/%s/%s`.

There is also a **NOR** copy, referenced as `NORAddr:` / `SharedAddr:` and reached
through a device abbreviated `ndh` (`NOR device file open success`,
`NOR mapping success`, `ndh munmap failed when verifying`).

**The key we need is `m4/DebugModeFlag`.** The `m4/` prefix is a namespace
inside the same database — the M4 core's settings are not stored separately.

### The layer under `plugin_get_data`

`earlystarter` does not touch the database directly; it `dlopen`s
`/usr/local/lib/libhwinfoperscustom.so.7.0.0` (49 504 bytes) and calls
`plugin_get_data`. That plugin is the whole persistence backend, and its own
symbol table shows the stack:

```
pclKeyReadData / pclKeyWriteData          libpersistence_client_library.so.7
        ↓
plugin_get_data / plugin_set_data         plugin.c side of the .so
plugin_delete_data / plugin_clear_all_data
plugin_create_backup / plugin_get_backup / plugin_restore_backup
        ↓
wubSysConfigCore_GetData
wubSysConfigCore_GetData_Persistency_A15
wubSysConfigCore_GetData_Persistency_A15_Key        ← read one key
wubSysConfigCore_SetData_Persistency_A15_Key        ← write one key
wubSysConfigCore_KeyValueFileRead
wubSysConfigCore_KeyValueFileWrite
wubSysConfigCore_Persistency_A15_CRCchk
wubSysConfigCore_Persistency_A15_Areachk
wubSysConfigCore_KeyValueOffset
M4_Crc16_Calculation
        ↓
open / read / write / msync / shm_open / ftruncate / mmap
```

Two things matter here.

1. **`shm_open` is imported.** The key-value file write goes through a POSIX
   shared-memory segment, then `msync`/`ftruncate`/`write` to the file. So the live
   database is partly a shared-memory object, not only a file.
2. **A full key API exists** — `persComDbWriteKey`, `persComDbReadKey`,
   `persComDbDeleteKey`, `persComDbGetKeysList`,
   `persComDbGetSizeKeysList`. The functions to write an arbitrary key are present
   and exported. Nothing about the storage format is secret.

**What is missing is a caller.** The API is there; no reachable process passes it a
key we control. See `11_ROUTINE_DISPATCH.md`.

### The key namespaces

Key names are `domain/Name`. Confirmed from error strings and log format
specifiers in shipping binaries:

```
coding/HMI
coding/NAVIGATION
coding/AUDIO_TUNER_TRAFFIC
CSM4/OperationMode
APN/ModelVariant
LocalTimeOffset/valid
m4/DebugModeFlag          ← the one we need
```

The key format string in the client library is `0x%08X/%s/%s`, i.e. a 32-bit
handle, a domain, and a name.

**`CSM4/` is the same prefix as `CheckHeader_CSM4_UpdatePersistency`** — the MOST
function block `PersistencyManager` listens on (`10_BACKDOOR_CONSUMERS.md`). That
is the likely route by which M4-side settings reach the A15 database: the M4
sends `CSM4_UpdatePersistency` with a partition number, and `PersistencyManager`
persists whatever is in the shared database. **Not traced end-to-end; inferred
from the matching prefix and the `partitionNo:` log line.**

---

## 2. Who reads it

At boot, `/usr/bin/earlystarter` (39064 bytes) runs `coding_init()`:

```c
/* 0xC274, simplified */
h = dlopen("/usr/local/lib/libhwinfoperscustom.so", RTLD_LAZY);
plugin_init     = dlsym(h, "plugin_init");
plugin_get_data = dlsym(h, "plugin_get_data");

plugin_init();
plugin_get_data("coding/DISPLAY_PIP_CONFIG", buf,  0x100);
plugin_get_data("APN/ModelVariant",          buf2, 0x100);
plugin_get_data("m4/DebugModeFlag",          &val, 4);   /* ← 4 bytes */

/* bytes are assembled big-endian into r3 */
*(uint32_t *)0x01147C = be32(val);
```

Disassembly of the exact spot that writes the global:

```asm
0x00C300  ldr  r0, [pc, #0xf4]     ; "m4/DebugModeFlag"
0x00C304  mov  r2, #4              ; size = 4
0x00C308  blx  r4                  ; plugin_get_data(key, &val, 4)
0x00C30C  subs r1, r0, #0
0x00C310  blt  #0xc3b8             ; failure -> log and continue
0x00C314  ldrb r3, [sp, #6]
0x00C318  ldrb lr, [sp, #5]
0x00C31C  ldrb ip, [sp, #4]
0x00C320  ldrb r1, [sp, #7]
0x00C324  lsl  r3, r3, #8
0x00C328  ldr  r2, [pc, #0xbc]     ; 0x01127C
0x00C32C  ldr  r0, [pc, #0xcc]     ; "DebugModeFlag: %X"
0x00C330  orr  r3, r3, lr, lsl #16
0x00C334  orr  r3, r3, ip, lsl #24
0x00C338  orr  r3, r3, r1
0x00C33C  mov  r1, r3
0x00C340  str  r3, [r2, #0x200]    ; ← *(u32*)0x01147C = value
0x00C344  bl   #0xb858             ; log
```

So the global is at **`0x01147C`** (`.bss`, zero at start, magic value at runtime).

---

## 3. The magic value — not a boolean

`earlystarter` exports `Get_DebugModeFlag` at **`0x0C478`** (16 bytes):

```asm
0x00C478  movw r3, #0x127c
0x00C47C  movt r3, #1
0x00C480  ldr  r0, [r3, #0x200]    ; r0 = *(u32*)0x01147C
0x00C484  bx   lr
```

Its three consumers all compare against the same constant:

```asm
; 1) main decision, 0xA918
0x00A918  bl   #0xc478
0x00A91C  movw r3, #0xc3a6
0x00A920  movt r3, #0xbd4a         ; r3 = 0xBD4AC3A6
0x00A924  cmp  r0, r3
0x00A928  beq  #0xade0             ; → debug path

; 2) report/parameter, 0xAA9C
0x00AA9C  bl   #0xc478
0x00AAA0  movw r3, #0xc3a6
0x00AAAC  movt r3, #0xbd4a
0x00AAB0  mov  sl, r0              ; keeps the value
0x00AAB4  cmp  r0, r3
0x00AAC0  movne r3, #0xe           ; field mode
0x00AAC4  moveq r3, #6             ; debug mode

; 3) branch, 0xAE70
0x00AE70  movw r3, #0xc3a6
0x00AE74  movt r3, #0xbd4a
0x00AE78  cmp  sl, r3
0x00AE7C  beq  #0xb20c
```

**`m4/DebugModeFlag` must be `0xBD4AC3A6`, stored big-endian (bytes
`BD 4A C3 A6`).** Not `1`, not `true`, not any other value. This single fact
explains a lot of failed attempts by other people.

---

## 4. What the flag turns on

See also `10_BACKDOOR_CONSUMERS.md` for the firewall side. This section covers
the other thing `shadow-odp` does, which the name badly understates.

### `shadow-odp` writes a known root password

`/usr/local/bin/shadow-odp` is 13 824 bytes and is much more than a `mkdir`. Its
strings and its own usage text describe a small credential-overlay tool:

```
usage: shadow-odp [options]
  -h   Show this usage help
  -V   Show version message
  -e   Enable Bind
  -b <directory>      Bind path
  -u <username>       Target user
  -m <magic>          Magic code
  -p <base:offs:len>  ODP info
```

and the functions it calls itself:

```
odpfunc_setup_key
odpfunc_generate_salt
odpfunc_check_securemode
odpfunc_bind_shadow
odpfunc_crypt_key
odp_check_magic
odp_copy_binds
```

The resources it touches:

| String | Meaning |
| --- | --- |
| `m4/DebugModeFlag` | the persistence key it reads |
| `invalid magic(actual=%x, expect=%x)` | it compares a magic value |
| `/etc/shadow` | the real password file |
| `/etc/shadow-` | a backup taken first |
| `$1$` | the `crypt(3)` salt prefix it writes with |
| `/dev/urandom` | where the salt comes from |
| `/dev/mem` | it maps physical memory (the `-p base:offs:len` option) |
| `/run/backdoor` | the marker directory |
| `/run/shadow` | where it binds the overlay |
| `mount(%s, %s)` | how it overlays a read-only rootfs |

**Reading it as a whole:** when the debug flag carries the expected magic,
`shadow-odp`

1. backs up `/etc/shadow` to `/etc/shadow-`,
2. generates a salt, and writes a **known** `crypt()` hash for a target user,
3. bind- or loop-mounts that file over `/etc/shadow` so the read-only rootfs does
   not have to change,
4. creates `/run/backdoor`, which opens the firewall ports.

**This is where the well-known `root` / `Entry0?Evo!1` credential comes from.**
It is not a static entry in the shipped image — it is injected at boot, and only
on a unit in debug mode.

Two consequences worth stating plainly:

- **On a non-debug unit there is no backdoor password, because the hash is never
  written.** Trying `Entry0?Evo!1` on port 22 of a locked unit proves nothing.
- **The tool is self-contained and takes the magic on the command line**
  (`-m <magic>`). Anyone who can run it can create the backdoor without touching
  the persistence database at all. Running it requires root, which is the only
  reason this is not a shortcut.

### The firewall side

See `10_BACKDOOR_CONSUMERS.md`: `tcp/22`, `tcp/3125`, the USB HID module load,
and USB storage losing `noexec`.

Once `0x01147C == 0xBD4AC3A6`, the debug path in `earlystarter` runs. Downstream:

```
earlystarter                        (creates /tmp/.DebugModeFlag)
        │
        ▼
shadow-odp.service                  (oneshot)
        │  reads the flag
        ▼
mkdir /run/backdoor
        │
        ▼
/etc/firewall/*.rules  are shell fragments evaluated by iptables-firewall
        │
        ├── sshd.rules
        │     if [ -e /run/backdoor ]; then
        │         iptables -A INPUT -m state --state NEW -m tcp -p tcp --dport 22 -j ACCEPT
        │     fi
        │
        ├── HDRadio.rules
        │     if [ -e /run/backdoor ]; then
        │         iptables -A INPUT -p tcp -m tcp --dport 3125 -j ACCEPT
        │     fi
        │
        └── whitelist.rules
              if [ -e /run/backdoor ]; then
                  modprobe -a usbhid hid_generic evdev
              fi
```

`/etc/sysconfig/iptables.rules` even has a marker comment for where the rule is
injected:

```
#ssh in debug mode
#->sshenabler
COMMIT
```

`sshd.socket` + `sshd@.service` are socket activated, so as soon as the rule
exists, connecting to port 22 starts a root sshd.

**Credentials: `root` / `Entry0?Evo!1`.** Independently confirmed by several
community sources — and now explained: that hash is written into `/etc/shadow` by
`shadow-odp` at boot (see above), not shipped in the image.

---

## 5. The patch

Because all three decision points go through `Get_DebugModeFlag`, replacing that
function makes the unit permanently believe it is in debug mode.

File offset **`0x4478`** (`.text` vaddr `0x0C478` − section bias `0x8000`):

```
before:  7c 32 01 e3    movw r3, #0x127c
         01 30 40 e3    movt r3, #1
         00 02 93 e5    ldr  r0, [r3, #0x200]
         1e ff 2f e1    bx   lr

after:   a6 03 0c e3    movw r0, #0xC3A6
         4a 0d 4b e3    movt r0, #0xBD4A
         1e ff 2f e1    bx   lr
         (1e ff 2f e1)  bx lr   — the original 4th word is left in place
```

10 bytes changed out of 39064. `tools/en2_patch_earlystarter.py` produces and
verifies this (it re-disassembles the result with capstone and reports the diff
against the original).

**This is the part that makes the project dangerous.** `earlystarter` is the
first userspace program executed. If the replacement file loses its `0755` mode,
or if it is truncated, the unit will not boot.

---

## 6. Why we cannot just write the flag

See `04_DEAD_ENDS.md` §3. Short version: the only writer of the PCL database is
`pclKeyWriteData`, which no reachable UDS service calls with an arbitrary key.
`DiagProxyIC` imports it, but writes exactly four hard-coded keys.

## 7. The alternative: flash a patched binary

See `05_FLASH_ANALYSIS.md`. Short version: the bootloader's file-copy job does
not exist on this platform, and per-SWE SHA-256 verification against RAM-held
values blocks whole-partition substitution.
