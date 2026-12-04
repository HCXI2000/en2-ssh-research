# 13 — Where the activation lives, and how to back the unit up

The single most important file in this repository, practically speaking. If you
paid for an activation, **this is what you must not lose.**

---

## 1. The record

The activation is a 16-byte record in the SPI NOR, in the persistence partition
`/dev/mtdblock257`.

```
offset 0xA5100  (819200-byte partition, so this is inside the last 200 KB)

  bd 4a c3 a6    magic, big-endian, = 0xBD4AC3A6
  46 30 32 30    ASCII "F020"
  13 0b 02 1a    four bytes, likely a date / revision
  ff ff ff ff    erased tail (the partition is NOR flash, erased state is FF)
```

Hex dump, from the real unit:

```
0A5100  bd 4a c3 a6 46 30 32 30 13 0b 02 1a ff ff ff ff  .J..F020........
```

Everything before `0xA5080` and after `0xA5110` in that 4 KB block is erased
(`FF`), which tells you the record is written as a single small transaction and
nothing else shares that block.

---

## 2. How the unit uses it

```
 SPI NOR  mtdblock257  0xA5100  =  BD4AC3A6
        │
        │  at boot, read by the M4 (the persistence mirror)
        ▼
 A15  plugin_get_data("m4/DebugModeFlag")
        │
        │  /usr/bin/earlystarter, coding_init()
        ▼
 dmesg:  EA(1):DebugModeFlag: BD4AC3A6
         EA(1):create Debug Mode file
        │
        ▼
 /tmp/.DebugModeFlag   (0 bytes, mode ------xr-x, existence is the signal)
        │
        ▼
 shadow-odp (oneshot)  ->  mkdir /run/backdoor
        │
        ▼
 firewall  ->  ACCEPT tcp dpt:22
 sshd.socket  ->  port 22
```

**The flag is not a boolean.** Three comparison sites in `earlystarter`
(`0xA918`, `0xAA9C`, `0xAE70`) hash the value, so any other number is not "off",
it is "wrong". See [`03_THE_SSH_GATE.md`](03_THE_SSH_GATE.md).

---

## 3. What else is in that 800 KB

Useful to know before you start writing to it.

| Offset | Content |
| --- | --- |
| `0x000278` | VIN (`WBA...`) |
| `0x0010AD` | `HWEL` / `HWAP` / `DEVINFO` block, includes the unit serial (`MM07DBK0503225` on ours) |
| `0x053C08` | `swe_validflag` = `5A5A` |
| `0x0A5100` | **the debug flag record** |
| `0x0A8000` | `swe_validflag` again + `"apn#$%&@"` |
| `0x0A8080` | `HWEL 00005D1E`, `"HWEL" "HWEDEVINFO"`, `"HWAP" "HWEDEVINFO"`, serial |
| `0x0A8127` and every `+0x200` | per-SWE `dlog_swe` descriptors |

So the partition holds **identity + per-SWE validation state + the debug flag**.
The first two are why you should not go poking at it blindly: they are what the
bootloader's integrity check reads.

---

## 4. The three flash regions you should back up

| Region | Device | Size | Why |
| --- | --- | --- | --- |
| SPI NOR, whole chip | `/dev/mtdblock0` | 64 MB | Everything on the NOR, including the debug flag. **The one that matters** |
| NOR persistence | `/dev/mtdblock257` | 800 KB | Just the interesting part; small enough to keep several copies |
| NOR other | `/dev/mtdblock256` | 6.5 MB | Boot-related NOR region |
| eMMC bootloader rootfs | `/dev/mmcblk0p1` | 92 MB | The recovery target if you break the main rootfs |
| eMMC FAT32 | `/dev/mmcblk0p5` | 48 MB | Small, cheap to keep |
| eMMC `/var/local` | `/dev/mmcblk0p2` (mounted) | 1.8 GB, ~153 MB used | The PCL persistence database lives here |
| eMMC rootfs | `/dev/mmcblk0p3` (mounted `ro`) | 6.5 GB, 5.1 GB used | The system itself; tar it, do not raw-image it |
| eMMC `/opt/navd` | `/dev/mmcblk0p7` | 20 GB | Map data. Skip unless you care |

**Minimum viable backup:** `mtdblock0` (64 MB) + `var_local` (tar, ~67 MB).
That is under 150 MB and contains the activation plus the persistent config.

**Full backup:** everything above except `/opt/navd`. About 7.5 GB, roughly
12 minutes over 100 Mbps ENET.

---

## 5. Doing it

```bash
pip install paramiko
python tools/en2_backup.py --only nor          # NOR + bootloader + FAT32 first
python tools/en2_backup.py --only fs           # /var/local, /opt/app/cisu, rootfs
python tools/en2_backup.py                     # everything except /opt/navd
python tools/en2_backup.py --include-navd      # adds the 21 GB map partition
```

Output goes to `C:\BMW\backup` by default, with a `MANIFEST.txt` carrying a
SHA-256 for every file.

Raw regions are copied byte for byte; filesystems are `tar czf - | …` streamed
over the SSH channel, so nothing is written to the unit's small `/tmp`.

---

## 6. Verify the backup actually contains the flag

Do not skip this. A backup you have not checked is not a backup.

```bash
python - <<'EOF'
d = open(r"C:\BMW\backup\nor_mtd257.bin", "rb").read()
i = d.find(bytes.fromhex("bd4ac3a6"))
print("magic at 0x%X" % i if i >= 0 else "MAGIC NOT FOUND")
print(d[i:i+16].hex(" "))
EOF
```

Expected:

```
magic at 0xA5100
bd 4a c3 a6 46 30 32 30 13 0b 02 1a ff ff ff ff
```

If the magic is not there, your backup is of a pre-activation state and will not
restore SSH.

---

## 7. Restoring the flag, if you ever have to

**Only after a full NOR backup exists, and only if you know the layout has not
changed.** Writing the wrong thing here bricks the unit.

The safe sequence is:

1. Dump the current `mtdblock257` again and diff it against your backup. If the
   only difference is the record at `0xA5100`, you can restore just those bytes.
2. If the layout differs, do not restore. Re-run Feature Installer with the same
   code instead — it is reusable, and it will write a correct record for whatever
   software is on the unit now.

**In almost every real case, re-running Feature Installer is the better answer**,
because the NOR content is tied to the software build that wrote it.

---

## 8. Does the activation survive…

| Event | Survives? | Why |
| --- | --- | --- |
| Normal reboot / ignition cycle | ✅ | NOR is persistent |
| iDrive reset (long volume press) | ✅ | only restarts the HMI |
| `systemctl reboot` | n/a | it does not even work on this unit |
| sysrq hard reboot | ✅ | still just a reboot |
| Reflashing the application rootfs | ✅ probably | rootfs is `mmcblk0p3`; the flag is on the NOR |
| Reflashing the whole eMMC | ✅ probably | same reason |
| An OTA that rewrites the persistence partition | ❓ | would be the case where you need the code again |
| Replacing the NOR chip | ❌ | new chip, no record — re-run FI |
| Replacing the head unit | ❌ | different VIN relationship — **buy a new code** |

---

## 9. A one-page recovery card

Print this, or keep it in your phone notes.

```
Head unit   EE0002 / P/N 9875929 / HWEL 00005D1E
Address     169.254.1.0:22            (gateway is 169.254.121.54, do not confuse)
Login       root / Entry0?Evo!1
Recovery    re-run Feature Installer with the same code
Backup      nor_full_mtd0.bin  (64 MB, contains the flag)
Magic       NOR mtdblock257 offset 0xA5100 = BD4AC3A6
Screenshot  XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl dump screen 0 to /tmp/s.png
Reboot      echo 1 > /proc/sys/kernel/sysrq; sync; echo b > /proc/sysrq-trigger
```
