# 15 — Screenshots, reboots, and why the obvious HMI restart fails

Three things that cost us the most time after SSH was open. All three are
counter-intuitive, all three are solved.

---

# Part 1 — Screenshot the iDrive screen from your PC

## 1.1 What does not work

| Attempt | Result |
| --- | --- |
| `cat /dev/fb0` | **All zeros.** The framebuffer device exists but nothing writes to it |
| Reading `/dev/fb0` and reinterpreting with the wrong stride | A black image, even if there were pixels — see the stride note below |
| `grim`, `scrot`, `weston-screenshooter`, `fbgrab` | none installed |
| `ffmpeg` / `gst-launch` | not installed |
| Any of the above compiled on the unit | no compiler, no Python, no Perl |

The reason is the display stack: the UI is **Wayland**, rendered by the
compositor `winston` straight into DRM planes.

```bash
ps | grep winston
#   62 ?  00:00:00 winston

ls -l /proc/62/fd | head
#   ... /dev/dri/card0        (four of them)

ls -l /run/system/0/
#   srwxrwxr-x  wayland-0
```

`/dev/fb0` reports `800,480`, 32 bpp, **stride 4096** — but every byte reads
back as zero. It is a leftover framebuffer the compositor never touches.

## 1.2 What does work

BMW ships a Layer Manager control tool that can dump the composed screen:

```bash
XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl dump screen 0 to /tmp/shot
```

Result: a **PNG**, 800×480, about 200 KB. `XDG_RUNTIME_DIR` matters — without it
the tool cannot find the wayland socket.

Pull it back:

```bash
python tools/en2_screen.py -o screen.png
```

or by hand:

```bash
scp root@169.254.1.0:/tmp/shot screen.png
```

## 1.3 Why it works

`LayerManagerControl` is the GenIVI Layer Manager client. Its help lists:

```
dump screen|layer|surface <id> to <file>
```

and the binary contains the real implementation:

```
ilm_takeScreenshot
ilm_takeLayerScreenshot
ilm_takeSurfaceScreenshot
captureSceneDataHelper
```

The compositor renders into **ILM layers**, and this tool reads the layer back.

## 1.4 Reading the scene

Before dumping, it helps to see what is composed:

```bash
XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl get scene
```

```
screen 0 (0x0)
  resolution: x=800, y=480
  layer 2147483648 (0x80000000)
    surface 0 (0x0)
      created by pid: 239        <- the HMI
      original size: 800x480
      accepts input from: keyboard mouse touch
```

That tells you the HMI's PID without running `ps`, which is handy after a restart.

## 1.5 What does not work even here

```
LayerManagerControl dump layer  0x80000000 to /tmp/x    -> no file produced
LayerManagerControl dump surface 0x0       to /tmp/x    -> no file produced
```

Both return `rc=0` and write nothing. Only **screen** level works. Do not waste
time on the other two.

## 1.6 Other things in the same family

BMW also ships `/usr/local/bin/_dlt_screenshot_script.sh`. Despite the name it
does **not** take a screen picture — it is a logging snapshot:

```
LayerManagerControl get scene   -> /tmp/logdata/scene_<ts>.txt
ps -w -L -eLo ... (10 samples)  -> /tmp/logdata/dlt_screenshot_script_<ts>.txt
```

Do not be misled by the filename.

---

# Part 2 — Rebooting the unit from software

## 2.1 What does not work

| Command | Result |
| --- | --- |
| `systemctl reboot` | **Nothing.** Waited 5 minutes, uptime kept climbing |
| `reboot` (symlink to systemctl) | Same |
| `shutdown -r now` (symlink to systemctl) | Same |

Why:

```
systemctl show reboot.target -p UnitFileState
#   disabled

ls -l /usr/bin/systemctl
#   No such file or directory
ls -l /sbin/reboot
#   reboot -> /bin/systemctl
```

`reboot.target` is deliberately disabled, and the kernel command line contains
`reboot=c` — this platform does not want userspace rebooting it.

## 2.2 What does work

The kernel sysrq interface. **Two steps, and the first one is easy to miss:**

```bash
# 1. enable sysrq. The default on this unit is 16, which does NOT include
#    the reboot bit, so the write below silently does nothing.
echo 1 > /proc/sys/kernel/sysrq

# 2. make sure everything is on disk. This is a hard reboot.
sync; sync

# 3. go
echo b > /proc/sysrq-trigger
```

Measured behaviour: SSH drops after about **14 seconds**, comes back after about
**24 seconds**, system is usable at about **50 seconds** uptime.

Verify the sysrq value first:

```bash
cat /proc/sys/kernel/sysrq
#   16  -> reboot bit NOT enabled
#    1  -> all enabled
```

**This is the single most useful command in this repository after `ssh` itself.**

## 2.3 The other reboot path that exists but is unpleasant

Kill the HMI and let the hardware watchdog reset the board:

```
/proc/cmdline:  omap_wdt.kernelpet=3    (watchdog fed every 3 s)
```

If the HMI stops feeding it, the SoC resets. We hit this by accident and it does
work — but it is a hard reset with no warning, and the reset was not immediate
in our case (several minutes). **Prefer sysrq.**

---

# Part 3 — Why restarting the HMI alone fails

This one cost us three black screens. Read it before you try to reload plugins.

## 3.1 The service is designed not to be stoppable

```ini
# /etc/systemd/system/HmiMain3D.service
[Service]
ExecStart=/opt/hmi/bin/HmiMain3D -ro=/opt/hmi/data/ro -rw=/var/local/data/HMI -ibabfroot=/opt/iba -resprof
WatchdogSec=75
KillMode=none
```

`KillMode=none` means **systemd never kills the process**. So:

```bash
systemctl restart HmiMain3D
```

does not restart anything. It **starts a second one**. Observed:

```
243  HmiMain3D        <- original, never died
3107 HmiMain3D        <- from restart #1
3219 HmiMain3D        <- from restart #2
```

Each new instance fights the previous ones for the display.

## 3.2 The HMI does not handle SIGTERM

```
cat /proc/243/status | grep SigCgt
#   SigCgt: 0001000180002000
```

Decoding: SIGHUP, SIGALRM, SIGCHLD and a realtime signal are caught.
**SIGTERM(15) and SIGINT(2) are not.** So `kill -TERM` behaves exactly like
`kill -9` — it dies immediately without releasing anything.

## 3.3 The visible result: black screen

After a hard kill, the new instance fails:

```
dmesg:
[3796.275400] wlxs-ivi warning view with id 'BMW HMI' already exists
[3796.276563] iviapplication error 7262 create asurface 0 id already in use
```

The compositor (`winston`) still holds the `BMW HMI` view, so the replacement
cannot create its surface. The HMI process is healthy, the service is `active`,
and **the screen is black**.

That error looks like a crash but is not one. That is why our first Chinese-text
test produced a black screen: nothing to do with the text.

## 3.4 What actually works

**A full unit reboot.** Nothing else reliably clears the leaked view.

```bash
echo 1 > /proc/sys/kernel/sysrq
sync; sync
echo b > /proc/sysrq-trigger
```

After it comes back, one HMI, five plugins, correct display:

```bash
ps | grep HmiMain3D | grep -v grep
#   239 ?  00:00:18 HmiMain3D          <- single instance

P=$(pidof HmiMain3D | awk '{print $1}')
grep -o 'hmiplugins/[A-Za-z0-9_]*' /proc/$P/maps | sort -u
```

## 3.5 If you really cannot reboot

There is no clean alternative. The least-bad option, if the screen is already
black and you cannot power-cycle, is to kill the HMI and let the watchdog take
the board down. But if the screen is currently fine, **do not touch the HMI** —
change your files, then reboot once, at a moment you choose.

## 3.6 Cheat sheet

| Goal | Command |
| --- | --- |
| Reload plugins | change files, then **full reboot** |
| Restart HMI only | **do not.** It leaves a second instance and possibly a black screen |
| Recover from black screen | full reboot |
| Verify after boot | `grep hmiplugins /proc/$(pidof HmiMain3D)/maps` |

---

# Appendix — the display stack, as observed

```
TI DRA72x
  └─ DRM (omapdrm)                      /dev/dri/card0
       └─ wlxs / winston                compositor, PID 62
            │  /usr/lib/libwlxs-drm-output.so
            │  /usr/lib/libwlxs-ivi.so
            │  /usr/lib/libwlxs-genivi.so
            │  /usr/lib/libwlxs-notify.so
            │  /usr/lib/libwlxs-screenshooter.so
            │  /usr/lib/libwlxs-xkb.so
            │  /usr/lib/libwlxs-input-device.so
            │
            ├─ wayland-0 socket         /run/system/0/wayland-0
            ├─ HmiMain3D                Wayland client
            ├─ ILM layers               what LayerManagerControl reads
            └─ /dev/fb0                 800x480 stride 4096 - ALL ZEROS, unused
```

The `wlxs-screenshooter.so` plugin is loaded and implements the Weston
`screenshooter` protocol (`screenshooter_interface`, `shoot`, `done`), but the
easier route is the LayerManager tool, which needs no Wayland client of your own.
