# 14 — iDriveDeck on an EntryNav2 firmware that is not on the supported list

[iDriveDeck](https://github.com/inotbarnacle/iDriveDeck) installs an extra menu
set under **My Vehicle** on NBT Evo and EntryNav2. It is by far the most useful
thing to do with root once you have it.

This document covers the part that is not in its own documentation: **what to do
when your firmware is not one of the three it names**, which is exactly the
situation on `R2144B1R`.

---

## 1. What it needs

- Root SSH on the head unit (that is what [`12_FI_ACTIVATION.md`](12_FI_ACTIVATION.md) is for)
- The desktop installer: `ID6Apps-Installer-v0.7.19-Windows.zip` (or macOS)
- Wired ENET between PC and car
- The head unit awake

The installer runs a small web UI on `127.0.0.1`, and prints a tokenised URL to
stdout:

```
http://127.0.0.1:56003/aa9d94bf…/ 
```

If your browser does not open automatically, launch the installer with output
redirected and read that line. Do not guess the port — the token path is required
and every other path returns 404.

---

## 2. The supported list, and where we fell outside it

For EntryNav2 the installer knows these framework pairs:

```
W2408C1R
Q2051B1R
C1643D1R
```

Our unit reports:

```
/tmp/logdata/sw_version.txt  ->  R2144B1R
/etc/version                 ->  202111011321
```

Not on the list. The installer says:

```
info  Early beta: unverified framework pair; checking loader dependencies
ok    space: …
```

and, separately, this check fails:

```
STOP  /opt/hmi/data/ro/Plugins is missing: not an EntryNav2
1 check(s) failed: install would stop.
```

**That single check is the only thing standing in the way.** Everything else
passes — the MD5SUMS check, the read-only-rootfs check, the ext4 check, the
firewall-rules check, the data-partition check, and the loader dependencies.

---

## 3. Why the check fails, and why it is wrong

On newer EntryNav2 builds the HMI loads plugins from:

```
/opt/hmi/data/ro/Plugins
```

On `R2144B1R` the directory is called:

```
/opt/hmi/data/ro/hmiplugins          (lower case, no capital P)
```

which is a symlink into the real location:

```
/opt/hmi/data/ro/hmiplugins -> ../../../app/usr/hmi/data/ro/hmiplugins
```

And the HMI binary accepts **both** names. `HmiMain3D` contains all of these
strings:

```
hidden/Plugins strings in the binary:
  /Plugins
  /Plugins/
  /PluginsCoded
  /opt/hmi/data
  /var/opt/hmi/data/rw/
  hmiplugins
```

So the "not an EntryNav2" verdict is an assumption about the directory name, not
a statement about the platform. Our unit is very much an EntryNav2 — it is
literally named `xse-j6-apn-entryevo`.

---

## 4. The fix

Create the directory name the installer expects, pointing at the one the unit
actually uses.

```bash
ssh root@169.254.1.0     # Entry0?Evo!1

mount -o remount,rw /
ln -sfn hmiplugins /opt/hmi/data/ro/Plugins
sync
mount -o remount,ro /

ls -la /opt/hmi/data/ro/Plugins
# lrwxrwxrwx ... Plugins -> hmiplugins
```

That is the whole trick. The root filesystem is read-only, hence the remount;
**put it back to `ro` afterwards**, which is how BMW ships it.

Re-run **Check compatibility** in the installer. It now passes:

```
EntryNav2 checks passed for BoostDeck, ShiftDeck, EngineCodes, WarmDeck.
Layout: 800 × 480.
Early beta fallback payload. Menu loading and vehicle functions need validation.
```

---

## 5. Why the symlink is actually the *right* fix, not a hack

When the installer stages files it writes into `/opt/hmi/data/ro/Plugins/<App>/`.
Because `Plugins` is a symlink to `hmiplugins`, the files land in
`/opt/hmi/data/ro/hmiplugins/<App>/` — **which is exactly where `HmiMain3D`
looks.** The payload ends up in the correct place for this firmware.

Verified after install:

```
/opt/app/usr/hmi/data/ro/hmiplugins/
  BoostDeck/    libBoostDeck.so, BoostDeck.xml, BoostDeck.manifest, boostdeck-collector, …
  ShiftDeck/    libShiftDeck.so, …
  EngineCodes/  libEngineCodes.so, …
  WarmDeck/     libWarmDeck.so, warmdeck-collector, …
  MhdMaps/      libMhdMaps.so, mhd-maps, …
```

and the firewalls in `/etc/firewall/entrynav-*.rules`.

---

## 6. Display size

The installer offers two layouts for EntryNav2:

| Option | For |
| --- | --- |
| `1280 × 480` | the wider 8.8-inch panel |
| `800 × 480 (6.5-inch)` | the 6.5-inch panel |

Read it from the unit rather than guessing:

```bash
cat /sys/class/graphics/fb0/virtual_size    # 800,480
cat /sys/class/graphics/fb0/bits_per_pixel  # 32
cat /sys/class/graphics/fb0/stride          # 4096  (!)
```

Note the stride is `4096`, not `800 × 4 = 3200`. That padding matters if you
ever try to read the framebuffer directly — and you cannot anyway, see
[`15_SCREENSHOT_AND_REBOOT.md`](15_SCREENSHOT_AND_REBOOT.md).

---

## 7. Selecting menus

The EntryNav2 page offers: BoostDeck, ShiftDeck, EngineCodes, MHD+ Suite,
Bootmod3 Suite, WarmDeck, LaunchDeck, HybridDeck, Road Jet, BEAMer,
xDrive Control, MG Flasher.

Three notes:

1. **`Install` replaces the previous set.** Select every menu you want to keep,
   not just the new one. Adding MHD+ later means re-selecting the other four.
2. **MHD+ Suite / Bootmod3 Suite / MG Flasher are front-ends for a tune.** They
   install and display fine, but the actual functions need the corresponding ECU
   tune present. On a stock car the menu opens and does nothing useful.
3. **MHD+ Suite's own metadata expects a newer firmware** —
   `MhdMaps/plugin.json` says `"firmware": ["202402191339"]` while ours is
   `202111011321`. It still loads and renders. Treat the functions as untested.

---

## 8. Loading it

The HMI has to restart for the new plugins to be picked up, and **restarting the
HMI on this unit is harder than it looks** — that is its own document:
[`15_SCREENSHOT_AND_REBOOT.md`](15_SCREENSHOT_AND_REBOOT.md).

Short version: do a full unit reboot.

```bash
echo 1 > /proc/sys/kernel/sysrq
sync; sync
echo b > /proc/sysrq-trigger
```

After the reboot, verify from SSH before looking at the screen:

```bash
P=$(pidof HmiMain3D | awk '{print $1}')
grep -o 'hmiplugins/[A-Za-z0-9_]*' /proc/$P/maps | sort -u
```

Expected:

```
hmiplugins/BoostDeck
hmiplugins/EngineCodes
hmiplugins/MhdMaps
hmiplugins/ShiftDeck
hmiplugins/WarmDeck
hmiplugins/libhmia4a
hmiplugins/libhmiremoting
```

If all five are there, the menus are in **My Vehicle**.

---

## 9. Does it actually work on `R2144B1R`?

Yes, with one caveat.

| Item | Result |
| --- | --- |
| Menus appear under My Vehicle | ✅ |
| BoostDeck gauges read live data | ✅ |
| WarmDeck oil / coolant / transmission temperatures | ✅ |
| ShiftDeck | ✅ |
| Engine Fault Codes | ✅ |
| MHD+ Suite | displays; functions need an ECU tune |
| HMI stability over several days | ✅ |

The telemetry is read over HSFZ from the diagnostic gateway
`169.254.121.54:6801`, which you can watch from SSH:

```bash
netstat -an | grep 169.254.121.54
# a stream of TIME_WAIT entries = the collector polling
```

**Caveat:** the collectors talk to the gateway, so **the ENET cable must stay
connected while you use the apps.** Disconnect it and the gauges stop updating.
This is not specific to our firmware — it is how the apps are built.

---

## 10. Uninstalling

Set **Operation** to `Uninstall`, select the menus to remove, and run it. The
installer backs up what it removes; it shows you the path, e.g.

```
Backup on head unit: /var/local/data/EntryNavApps/install-ef8e515c92819484c70d7871
```

Manual fallback, if the installer refuses because the plugin XMLs were edited
(see [`16_I18N.md`](16_I18N.md) — that is exactly what `MD5SUMS` will complain
about):

```bash
mount -o remount,rw /
rm -rf /opt/app/usr/hmi/data/ro/hmiplugins/{BoostDeck,ShiftDeck,WarmDeck,EngineCodes,MhdMaps}
rm -f /etc/firewall/entrynav-*.rules
sync; mount -o remount,ro /
# then reboot
```

---

## 11. Summary of the workaround

```bash
# one line, on the unit, once
mount -o remount,rw / && \
  ln -sfn hmiplugins /opt/hmi/data/ro/Plugins && \
  sync && mount -o remount,ro /
```

That is the difference between "your firmware is not supported" and five working
apps on a car BMW never intended to run them on.
