# 10 — Everything gated by `/run/backdoor`

`03_THE_SSH_GATE.md` covers the chain that *creates* `/run/backdoor`. This
document covers what that one file **unlocks once it exists**, because the answer
is broader than "port 22".

It also records two facts about the filesystem that matter for any plan that
assumes root.

---

## 1. The consumers of `m4/DebugModeFlag`

A full-tree string search of the application rootfs finds exactly ten binaries
that mention the persistence key `m4/DebugModeFlag`, plus three shell scripts
that mention the derived file `/tmp/.DebugModeFlag`:

| Path | Role |
| --- | --- |
| `/usr/bin/earlystarter` | **reads the key**, decides, writes `/tmp/.DebugModeFlag` |
| `/usr/local/lib/libhwinfoperscustom.so.7.0.0` | the `plugin_get_data` shim earlystarter loads |
| `/usr/local/bin/shadow-odp` | systemd oneshot; **`mkdir /run/backdoor`** |
| `/usr/local/bin/ResetManager` | reads the flag, switches RSTM blacklists |
| `/usr/local/bin/RstMgrHelper` | helper used by ResetManager |
| `/usr/local/bin/a15_dlt_manager` | reads the flag to decide whether the DLT firewall rule is opened with the debug argument |
| `.../MediaPlayer/bin/DDPServer` | mentions the key |
| `.../MediaPlayer/bin/MediaManagementServer` | mentions the key |
| `.../MediaPlayer/lib/libauxin-generic.so.0.0.1` | mentions the key |
| `.../BTMedia/application/btmbt` | mentions the key |

**All ten are readers.** None of them is a writer with a controllable input; the
key is written by the diagnostic tester over UDS, which is the whole problem.

The unit that does the `mkdir` is worth reading in full, because its ordering is
informative:

```ini
[Unit]
Description=Shadow ODP service
Wants=dev-mtdblock257.device
After=dev-mtdblock257.device
Before=systemd-logind.service iptables-firewall.service

[Service]
ExecStart=/usr/local/bin/shadow-odp
Type=oneshot
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

**The service always runs at boot.** There is no `ConditionPathExists`, no
trigger, nothing to satisfy — it starts unconditionally and then decides
internally whether to create `/run/backdoor`. It waits for the NOR device to
appear and finishes **before `iptables-firewall.service`**, which is why a single
`mkdir` is enough to change the firewall policy for that boot.

That ordering is also why there is no race to exploit: by the time the firewall
evaluates its rules, the decision has already been made.

## 2. The shell scripts

| Script | Uses |
| --- | --- |
| `/usr/local/bin/PerspartitionMount.sh` | `/tmp/.DebugModeFlag` |
| `/usr/local/bin/MakeCoreGz` | `/tmp/.DebugModeFlag` |
| `/usr/bin/my-mount.sh` | **`/run/backdoor`** |

## 3. What `/run/backdoor` actually turns on

Four separate things. They are independent, and each is worth knowing.

### 3.1 SSH — `sshd.rules`

```sh
if [ -e /run/backdoor ]; then
    /usr/sbin/iptables -A INPUT -m state --state NEW -m tcp -p tcp --dport 22 -j ACCEPT
fi
```

### 3.2 HDRadio — `HDRadio.rules`

```sh
if [ -e /run/backdoor ]; then
    /usr/sbin/iptables -A INPUT -p tcp -m tcp --dport 3125 -j ACCEPT
fi
```

### 3.3 USB HID kernels modules — `whitelist.rules`

```sh
if [ -e /run/backdoor ]; then
    kmodules="usbhid hid_generic evdev"
    /sbin/modprobe -a ${kmodules}
fi
```

**This is the interesting one for a hardware-free attack:** with the flag set,
the unit loads a keyboard/mouse HID stack. An attached USB device then appears as
an input device.

### 3.4 USB mass storage becomes **executable** — `my-mount.sh`

```sh
FILESYSTEM="-t tfat,texfat,tntfs"
OPTIONS="gid=1004,umask=002"
OPTIONS="-o,${OPTIONS}"
if [ "$3" = "available" ]; then
    OPTIONS="${OPTIONS},readahead=0"
fi
if [ ! -e /run/backdoor ]; then
    OPTIONS="${OPTIONS},nosuid,nodev,noexec"     # ← normal: cannot execute from USB
fi
/bin/mount ${FILESYSTEM} ${OPTIONS} $1 $2
```

**Without the flag, USB storage is mounted `nosuid,nodev,noexec`.** With it, those
restrictions are dropped, so anything on the stick becomes executable.

That is a real escalation primitive — **but it is downstream of the flag, not a
way to set it**, so it does not help on its own. It matters for the order of
operations once `/run/backdoor` exists: drop a static aarch64/armv7 binary and a
script on a FAT stick, and it will run.

## 4. Two filesystem facts that affect any plan

### 4.1 The root filesystem is mounted **read-only**

```
rootfs   /   auto   ro   1 0
```

So even with root, writing `/usr/bin/earlystarter` requires
`mount -o remount,rw /` first. A drop-in replacement binary is not enough.

### 4.2 The NOR block device is group-writable by `disk`

From `PerspartitionMount.sh`:

```sh
chown root:disk /dev/mtdblock257
chmod g+rw /dev/mtdblock257
```

`/dev/mtdblock257` is the SPI NOR partition. Any process in group `disk` can write
it directly. That is a lower-level write path than the persistence API — but it
still does not solve the SSH problem, because the NOR holds the persistence
mirror, not the bootloader, and the M4 verifies per-SWE hashes from RAM
(`05_FLASH_ANALYSIS.md`).

### 4.3 `/var/local` is `/dev/mmcblk0p2`

A partition that does not appear in `fstab` and is not in the layout documented in
`05_FLASH_ANALYSIS.md`. `PerspartitionMount.sh` mounts it, and on a version change
it does:

```sh
rm /Data/mnt-c/shared/public/pcl_custom_key_value_file.*
```

**That is the persistence database being deleted by a boot script.** Worth knowing
before anyone treats the PCL DB as durable storage.

## 5. Summary

```
m4/DebugModeFlag  (UI32, must be 0xBD4AC3A6)
        │
        ▼
/tmp/.DebugModeFlag
        │
        ▼
/run/backdoor        ← one flag, four effects
        ├─ tcp/22        open     (sshd)
        ├─ tcp/3125      open     (HDRadio)
        ├─ usbhid, hid_generic, evdev  loaded
        └─ USB storage mounted WITHOUT noexec
```

**The flag is a debug switch with a coherent design: a service technician plugs in
a debug stick and gets a shell. Reproducing it without the vendor code is the
whole problem, and nothing in this document changes that.** What it does change is
the payoff: getting past the gate gets you more than one port.
