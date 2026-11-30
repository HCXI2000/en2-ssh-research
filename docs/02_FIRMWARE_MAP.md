# 02 — Firmware map

What is on the unit, where it lives, and which binary does what. Useful if you
are hunting for the next foothold.

---

## Identity

| Item | Value |
| --- | --- |
| Unit | Magneti Marelli **EE0002 / EE0002M** |
| BMW P/N | **9875929** (KO-Gr. 6512) |
| HWEL | `00005D1E` 002.001.005 |
| Platform | HU_ENTRYNAV2, "EntryEvo", entry-aad calls it `entry-a15` |
| Hostname | `xse-j6-apn-entryevo` |
| Kernel | `3.12.25-FR21.0` |
| Userspace | Yocto, systemd, BusyBox + bash |
| CAFD | `00001EF6` |
| BTLD | `000034AC` v002_162_001 |
| SWFL | `00003BB8` v002_162_001 |

## Silicon

Read off the board: see [`hardware/`](../hardware/) for the photographs and the
full component map.

| Part | Marking on the board | Notes |
| --- | --- | --- |
| SoC | *under a copper spreader* | TI **DRA72x** (A15 + 2× Cortex-M4 IPU) |
| PMIC | `TPS659039A2D…` | TI TPS659039 |
| Ethernet MAC | — | Micrel **KSZ8851** |
| Automotive PHY | — | ALINOVA **INAP375** |
| Radio DSP | `NXP SAF7751HV/205` `KSJ39112` `NXK27J.00` | NXP SAF775x |
| SPI NOR | `S25FL512SAGBHI…` `SPANSION` `90690104 A` | 64 MB, **SOIC-16** |
| eMMC | `TGBMHGCAL8ABAR` `U05283 JAPAN` `1910KEE` | Toshiba, BGA-153 |
| WiFi/BT | octagonal shielded module, **no antenna connector fitted** | see hardware notes |
| PCB silk | `84-37625201-D  MAIN L8` | board revision |

---

## Storage layout

```
/dev/mmcblk0p1   bootloader rootfs   (ext4)
/dev/mmcblk0p3   application rootfs  (ext4)   ← earlystarter, /etc, /usr
…p7…p11          navi_db / iba_data / voicein_data / navi_app
SPI NOR          persistence mirror + M4-side data      (ndh device, mmap)
```

## Persistence

```
/Data/mnt-c/shared/public/pcl_custom_key_value_file.dat    live DB
/Data/mnt-c/shared/public/pcl_custom_key_value_file.bak    previous
/Data/mnt-c/shared/public/pcl_custom_key_value_file_cache  cache
```

Writer: `PersistencyManager`. Reader: everybody, via
`libpersistence_client_library.so.7` (`pclKeyReadData`). Key format
`0x%08X/%s/%s`.

`m4/DebugModeFlag` is a key in this DB. See `03_THE_SSH_GATE.md`.

---

## Interesting binaries

| Path | Size | What it is |
| --- | --- | --- |
| `/usr/bin/earlystarter` | 39 KB | boot-time coding reader; **owns the debug gate** |
| `/usr/local/bin/pia-pom-manager` | 923 KB | PIA diagnostic server (profiles, IDR) |
| `/usr/local/lib/libpiapom.so` | 382 KB | PIA porting-master implementation |
| `/usr/local/bin/DiagProxyIC` | 59 KB | diagnostic HTTP/network proxy; imports `pclKeyWriteData` |
| `/usr/local/lib/libEthDiagMM.so` | 38 KB | AUTOSAR SoAd/PduR diagnostic transport |
| `/usr/local/bin/a15_dlt_manager` | 575 KB | DLT trace control, owns `control-dlt-firewall.sh` |
| `/usr/local/bin/PersistencyManager` | 75 KB | PCL owner, `.dat`/`.bak`/NOR |
| `/usr/local/bin/suppliermenu` | 1 MB | supplier menu (has **Debug Menu**, DLT/UART settings) |
| `/usr/local/bin/ResetManager` | 640 KB | reads the debug flag, switches RSTM blacklists |
| `/usr/local/bin/duumd` | 3.1 MB | Portal/telematics, NGTP keys |
| `/opt/app/usr/Browser/bin/browserd` | 3.0 MB | BMW AppKit browser host (LightTPD + IPCE) |
| `/usr/local/bin/mdnsd` | 288 KB | mDNS responder |
| `/usr/local/bin/sd-daemon` | 114 KB | SOME/IP service discovery |
| `/usr/local/bin/bavarian-ssh-client` | — | (not on the unit; community tool) |

## Services worth knowing

`sshd.socket` + `sshd@.service` (socket activated, gated by `/run/backdoor`),
`shadow-odp.service` (oneshot, creates `/run/backdoor`),
`iptables-firewall` (evaluates `/etc/firewall/*.rules`),
`browserd`, `mdnsd`, `sd-daemon`, `a15_dlt_manager`, `PIA`, `DiagProxyIC`,
`PersistencyManager`, `ResetManager`, `suppliermenu`.

---

## Network surface from the diagnostic Ethernet

`/etc/sysconfig/iptables.rules`:

```
:INPUT  DROP
:FORWARD DROP
:OUTPUT DROP

-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p icmp -j ACCEPT

-A INPUT -i vbr0.73 -p tcp -m tcp --dport 30490:30491 -j ACCEPT
-A INPUT -i vbr0.73 -p tcp -m tcp --dport 30501:30502 -j ACCEPT
-A INPUT -i vbr0.73 -p tcp -m tcp --dport 30567       -j ACCEPT
-A INPUT -i vbr0.73 -p tcp -m tcp --dport 49152:65535 -j ACCEPT
-A INPUT -i vbr0.80 -p tcp -m tcp --dport 5060:5061   -j ACCEPT

-A INPUT -i vbr0 -p tcp --dport 6801 -j ACCEPT
-A FORWARD -p tcp --dport 6801 -j ACCEPT

#ssh in debug mode
#->sshenabler
COMMIT
```

So from the ENET cable: **only TCP 6801** (plus ICMP). Everything else — port 80
(LightTPD), 8082 (browser WebSocket), 5353 (mDNS), 22 (sshd), 3125 (HDRadio) —
is dropped.

`vbr0.73` (VLAN 73) opens a large port range but is a separate VLAN and needs
802.1Q tagging; we never got to test reachability.

### Firewall rules that fire only with `/run/backdoor`

```
/etc/firewall/sshd.rules       → tcp 22
/etc/firewall/HDRadio.rules    → tcp 3125
/etc/firewall/whitelist.rules  → modprobe usbhid hid_generic evdev
```

All three are guarded by `if [ -e /run/backdoor ]`.

---

## Coding data

`/opt/.ids/db/swfl_*/swfl_*.la` — per-file manifest with SHA-256.
The NCD parameter table (`syset_table.txt`, 3830 lines) maps coding blocks to
parameters, e.g. block `0x3004` byte 11 = `TRACE`, byte 10 mask `0x40` =
`HTTP_ILEVEL_UPDATE`. See `01_UDS_SURFACE.md`.

## Firmware image from the supplier menu

`/lib/firmware/dra7-ipu2-fw.xem4` (the M4 IPU image) and
`usr/local/bin/m4.bin` (the packaged copy) — see `05_FLASH_ANALYSIS.md`.
