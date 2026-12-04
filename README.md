# EN2-SSH — EntryEvo / EntryNav2 root access

> **Status: SOLVED — with a paid Feature Installer code.**
>
> This repository started as an attempt to get root SSH on a **BMW EntryNav2
> ("EntryEvo", HU_ENTRYNAV2)** head unit **without** paying for a code and
> **without** desoldering the flash.
>
> **The free route does not exist.** After exhausting the diagnostic surface we
> bought one Feature Installer code (~€21), and it worked. This repository now
> documents the whole thing: the dead ends, the working path, what the activation
> actually changes on the unit, how it survives reboots, and what we did with
> root afterwards.

---

## TL;DR

| Question | Answer |
| --- | --- |
| Is root SSH on EntryEvo possible? | **Yes — confirmed on a real unit** |
| Is there a free public method? | **No.** We found none, and we tried hard |
| What is the cheapest working route? | A **Feature Installer code** (~€21, VIN-bound, reusable) |
| How is SSH gated? | `m4/DebugModeFlag` → `earlystarter` → `/tmp/.DebugModeFlag` → `shadow-odp` → `/run/backdoor` → `sshd.rules` opens tcp/22 |
| Is the flag a boolean? | **No** — it is a 32-bit magic **`0xBD4AC3A6`** |
| Where does the flag live after activation? | **SPI NOR offset `0xA5100`**, and it is re-read at every boot |
| Does SSH survive a reboot? | **Yes** — verified across several reboots |
| Can the code be reused? | **Yes, unlimited times.** It is VIN-bound and one-way |
| Can SSH be closed again? | **No.** There is no code that closes it |

---

## The activation, in one table

Measured on a Magneti Marelli **EE0002** (BMW P/N 9875929, HWEL `00005D1E`,
SWFL `00003BB8`, hostname `xse-j6-apn-entryevo`).

| Step | What happens |
| --- | --- |
| 1 | You buy a Feature Installer code for your VIN |
| 2 | ENET cable between the car and the PC, Feature Installer running |
| 3 | FI uses **SecurityAccess level 11 (`27 15`)** — the one level we could never reach |
| 4 | FI calls the SSH routine **`31 01 A0 B0`** on ECU `0x63` |
| 5 | The M4 writes the magic **`0xBD4AC3A6`** into the **NOR at `0xA5100`** |
| 6 | On the next boot, `earlystarter` reads it and prints `EA(1):DebugModeFlag: BD4AC3A6` |
| 7 | `shadow-odp` creates `/run/backdoor`; the firewall adds `tcp dpt:22 ACCEPT` |
| 8 | `sshd.socket` activates; log in as `root` / `Entry0?Evo!1` |

**Confirmed in `dmesg` on the real unit:**

```
[    1.362257] EA(1):DebugModeFlag: BD4AC3A6
[    1.489393] EA(1):create Debug Mode file
```

That is the whole free-vs-paid question in two lines: the free tools can write
the *input* to this chain but cannot unlock `27 15`, and `A0B0` will not fire
without it.

---

## Why the free path is closed

The short version. Every detail, with return codes, is in
[`docs/04_DEAD_ENDS.md`](docs/04_DEAD_ENDS.md) and
[`docs/12_FI_ACTIVATION.md`](docs/12_FI_ACTIVATION.md).

| Route | Result |
| --- | --- |
| Any UDS write to `m4/DebugModeFlag` | **No path.** Not exposed by any service on any session |
| `31 01 A0 B0` without the code | `7F 31 33` (securityAccessDenied), every session |
| `27 15` (level 11) without the code | `7F 27 7E` (subFunctionNotSupportedInActiveSession) |
| Unlocking L3 first (`27 11`) then `27 15` | Still `0x7E`. L3 does not help |
| Sessions `40/41/42/60/61` | `NRC 0x22` — cannot be entered at all |
| Flashing a patched `earlystarter` | Blocked by per-SWE SHA-256 verified against RAM-held hashes |
| `0x23` / `0x3D` / `0xBA` / `0xBB` memory services | **Do not exist** on this unit (full SID scan) |
| The Bavarian SSH Client (free community tool) | **Does not support EntryNav2.** It targets NBT / NBT EVO |

---

## The gate, in full

```
PCL key  m4/DebugModeFlag  (4 bytes, big-endian)
   │
   │  read at boot by  /usr/bin/earlystarter → coding_init()
   │  via dlopen("/usr/local/lib/libhwinfoperscustom.so")
   │      plugin_get_data("m4/DebugModeFlag", &val, 4)
   ▼
global  0x01147C   (must equal 0xBD4AC3A6)
   │
   │  Get_DebugModeFlag() @0x0C478 returns it
   │  three comparison sites: 0xA918, 0xAA9C, 0xAE70
   ▼
/tmp/.DebugModeFlag
   │
   ▼
shadow-odp (oneshot service)
   │
   ▼
mkdir /run/backdoor
   │
   ▼
/etc/firewall/sshd.rules   →  iptables -A INPUT -p tcp --dport 22 -j ACCEPT
/etc/firewall/HDRadio.rules →  iptables -A INPUT -p tcp --dport 3125 -j ACCEPT
   │
   ▼
sshd.socket (socket activated)  →  port 22
```

Root credentials: user `root`, password `Entry0?Evo!1`.

**The whole problem reduces to:** make `m4/DebugModeFlag == 0xBD4AC3A6`.
Feature Installer is, as far as we can tell, the only thing that can.

---

## What we did with root

Once SSH was up, the rest of this repository is about using it.

| Thing | Doc |
| --- | --- |
| Verify the activation is persistent, and find where it lives | [`docs/13_NOR_PERSISTENCE.md`](docs/13_NOR_PERSISTENCE.md) |
| Back the unit up before touching anything | [`docs/13_NOR_PERSISTENCE.md`](docs/13_NOR_PERSISTENCE.md#backup) |
| Install iDriveDeck on a firmware it does not officially support | [`docs/14_IDRIVEDECK.md`](docs/14_IDRIVEDECK.md) |
| Localise the iDriveDeck menus (any language, incl. CJK) | [`docs/16_I18N.md`](docs/16_I18N.md) |
| Screenshot the iDrive screen from the PC | [`docs/15_SCREENSHOT_AND_REBOOT.md`](docs/15_SCREENSHOT_AND_REBOOT.md) |
| Reboot the unit from software (and why the obvious ways fail) | [`docs/15_SCREENSHOT_AND_REBOOT.md`](docs/15_SCREENSHOT_AND_REBOOT.md#reboot) |

This is the actual result — five iDriveDeck menus on a **My Vehicle** screen that
never had them, on a firmware iDriveDeck does not officially support, with the
menu text localised to Chinese:

![My Vehicle with iDriveDeck menus, in Chinese](images/entrynav2-idrivedeck-zh.png)

Three commands worth having on hand:

```bash
# screenshot the screen (PNG, 800x480) - BMW ships this tool
XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl dump screen 0 to /tmp/shot.png

# reboot reliably - systemctl reboot does NOT work on this unit
echo 1 > /proc/sys/kernel/sysrq
sync; sync
echo b > /proc/sysrq-trigger

# log in
ssh root@169.254.1.0     # password Entry0?Evo!1
```

---

## Repository layout

```
README.md                     you are here
STATUS.md                     detailed progress table - read this second
docs/
  01_UDS_SURFACE.md           every UDS service/routine found on the wire
  02_FIRMWARE_MAP.md          filesystem, partitions, what lives where
  03_THE_SSH_GATE.md          the chain above, with file offsets and disassembly
  04_DEAD_ENDS.md             everything we ruled out - the most useful file
  05_FLASH_ANALYSIS.md        SWDL / bootloader / signature analysis
  06_SECURITY_LEVELS.md       SecurityAccess: what is published, what is not
  07_COMMUNITY.md             prior art, links, what others did
  08_SUPPLIER_MENU.md         the on-screen service menu
  09_CAR_TEST_PLAN.md         what to run on the car, in order, with interpretation
  10_BACKDOOR_CONSUMERS.md    everything /run/backdoor unlocks, plus filesystem facts
  11_ROUTINE_DISPATCH.md      where A0B0 is (not) dispatched
  12_FI_ACTIVATION.md         NEW: what the paid activation does, and what we measured
  13_NOR_PERSISTENCE.md       NEW: the NOR record, and how to back up the unit
  14_IDRIVEDECK.md            NEW: iDriveDeck on an unsupported EntryNav2 firmware
  15_SCREENSHOT_AND_REBOOT.md NEW: screenshot + reboot + HMI restart pitfalls
  16_I18N.md                  NEW: localising the plugin menus
tools/
  en2tool.py                  HSFZ/UDS client (sessions, dids, routines, sa, ssh)
  en2_sids.py                 scan every UDS service ID
  en2_sa_probe.py             probe each SecurityAccess level and try the L3 key
  en2_quicktest.py            run rounds 1-2 end to end and write a report
  en2_progmode_probe.py       enter programming session via EnergyMode prep
  en2_len_probe.py            sweep payload lengths for 27 11 / 27 15
  en2_l3_then_l11.py          unlock L3, then retry level 11
  en2_sess41.py               try coding session 0x41 and others
  en2_session_probe.py        probe sessions and all 27 sub-functions
  hsfz_pcap_decode.py         decode a captured FI session into UDS commands
  en2_surface.py              scan sessions / readable DIDs / writable DIDs / routines
  en2_coding_trace.py         read+write coding block 0x3004 (TRACE -> opens DLT)
  en2_patch_earlystarter.py   apply the 10-byte debug-flag patch + build container
  en2_flash_container.py      SWDL writer (ported from the NBT-Evo public method)
  en2_vlan73.py               probe the VLAN 73 / SOME/IP interface
  nor_analyze.py              analyse a SPI NOR dump
  mock_en2.py                 offline mock ECU - normal / --flashable / --win
  en2_ssh.py                  NEW: SSH helper - login, run commands, sftp get/put
  en2_ssh_recon.py            NEW: one-shot system recon over SSH
  en2_backup.py               NEW: full unit backup (NOR + partitions + filesystems)
  en2_screen.py               NEW: screenshot the iDrive screen to the PC
  i18n_translate.py           NEW: translate the plugin XML text attributes
hardware/
  README.md                   board photos, component map, what is NOT on the PCB
  pcb-top.jpg / pcb-bottom.jpg
  bot_*.png top_*.png          enlarged detail crops
patches/
  Get_DebugModeFlag.md        exact bytes, before/after, verification
  woodoo-container.md         the file-copy container format (for NBT-Evo class units)
```

---

## Quick start (offline, no car)

```bash
pip install capstone
python tools/mock_en2.py --flashable          # terminal 1
python tools/en2tool.py all                   # terminal 2
python tools/en2_sids.py --focus
```

The mock server implements the frame format, sessions, L3 seed/key with the real
EN2 key, and a flash-mode stub. It exists because **a transport bug in
`en2tool.py` only appeared against the mock**, not against the car.

## Quick start (against a car, before you have SSH)

```bash
# ENET cable between OBD and PC, adapter on 169.254.x.x
python tools/en2tool.py id            # confirm VIN / SVK / session
python tools/en2tool.py sessions
python tools/en2tool.py dids
python tools/en2_sids.py              # the single most valuable scan
python tools/en2_surface.py writes
```

Nothing writes anything by default. `en2_coding_trace.py` and
`en2_flash_container.py` are dry-run unless `--commit` is passed.

## Quick start (after activation, with SSH)

```bash
pip install paramiko

python tools/en2_ssh.py shell                       # interactive-ish: run one command
python tools/en2_ssh.py run "uname -a"
python tools/en2_ssh.py put  local.txt /tmp/local.txt
python tools/en2_ssh.py get  /etc/shadow shadow.txt

python tools/en2_ssh_recon.py                       # dump the interesting bits
python tools/en2_backup.py --only nor               # NOR first, it is the important one
python tools/en2_screen.py -o screen.png            # screenshot the iDrive
```

---

## Hardware identified

From the PCB photographs and the label. Full component map in
[`hardware/`](hardware/), where every marking below was read off the board.

| Part | Value | Marking read on the board |
| --- | --- | --- |
| Head unit | Magneti Marelli **EE0002 / EE0002M** | label |
| BMW P/N | **9875929** (KO-Gr. 6512) | label |
| HWEL | `00005D1E` 002.001.005 | label |
| SoC | TI **DRA72x** (A15 + 2x Cortex-M4 IPU) | under a copper spreader |
| PMIC | TI **TPS659039** | `TPS659039A2D...` |
| Ethernet MAC | Micrel **KSZ8851** | - |
| Automotive PHY | ALINOVA **INAP375** | - |
| Radio DSP | NXP **SAF7751HV/205** | `SAF7751HV/205` `KSJ39112` `NXK27J.00` |
| SPI NOR | Spansion **S25FL512S**, 64 MB | `S25FL512SAGBHI...` `90690104 A` - **SOIC-16** |
| eMMC | Toshiba **TGBMHGCAL8AB** | `TGBMHGCAL8ABAR` `U05283 JAPAN` `1910KEE` |
| Radio module | **ALPS UGXZGA0019A** - this unit, **no WiFi** | see hardware/ for the WiFi part |
| PCB silk | `84-37625201-D MAIN L8` | |

Firmware: Linux `3.12.25-FR21.0`, Yocto based, hostname `xse-j6-apn-entryevo`.
CAFD `00001EF6`, BTLD `000034AC` v002_162_001, SWFL `00003BB8` v002_162_001.
Framework version `R2144B1R`, build `202111011321`.

### The label on the case

Barcode and serial number blurred; everything else untouched.

![Unit label](hardware/label-redacted.jpg)

`P/N 9875929`, `Model EE0002` / `EE0002M`, `HWEL 00005D1E 002.001.005`,
`Ver. ECE 07DB 49`, `MM PN 503551992614`, `Date 24/05/2019`, `14V 15A`,
`FCC ID RX2EE0002`, `IC 4983A-EE0002`, `MSIP-CMM-RX2-EE0002`,
made in Slovakia by Magneti Marelli S.p.A.

Note the **`MOST`** logo: this unit is MOST-approved, so do not assume the bus is
absent just because it is a business-class head unit.

### The board

Component side - five FAKRA positions at the top edge, the dual coax AM/FM
connector bottom left, the 40-pin display FPC bottom centre, and the shielded
radio module on the right.

**This unit does not have WiFi** - its radio module reads
**ALPS `UGXZGA0019A`**. A WiFi-equipped EE0002 carries **ALPS `UGKZ4B7009B`**
instead. Both markings, side by side, in
[`hardware/README.md`](hardware/README.md#3-wifi-vs-non-wifi-the-two-module-part-numbers).

![PCB, component side](hardware/pcb-top.jpg)

Other side - where everything that matters for this project lives:

![PCB, solder side](hardware/pcb-bottom.jpg)

The eMMC (left) and the 64 MB SPI NOR (right of it, SOIC-16), at 4x:

![eMMC and NOR](hardware/bot_emmc.png)

The radio DSP, `NXP SAF7751HV/205`:

![NXP SAF7751HV/205](hardware/bot_saf.png)

### What is *not* on the board - no UART

**We looked for a debug UART on both faces and found none.**

- No 4-pin (TX / RX / GND / VCC) unpopulated header, on either side.
- No test points silkscreened `TP`, `UART`, `CON`, `DBG`, or similar. Every
  copper-ringed circle on the board is a mounting hole.
- The M4 firmware does configure serial ports (`/uart5`, `/uart2` appear in
  `m4.bin`), so the UARTs exist - they are simply not brought out to a pad on the
  outer faces.

**Consequence:** a serial console would need the shield removed and a wire flown
to a BGA pad, or an inner-layer test point found without schematics. We ruled
that out as impractical, and it is why this project stayed on the diagnostic
(ENET / HSFZ) path instead.

### And the NOR does not help either - except it does, afterwards

The `S25FL512SAGBHI` is a 16-pin SOP, so a CH341A clip reaches it. But the NOR
holds the persistence mirror, **not** the bootloader, and the M4 verifies
per-SWE SHA-256 values that live in **RAM** (`hash_Data0..21`) before it sets
`swe_validflag`. Editing the NOR offline to fake a hash produces a unit that
fails its own integrity check - see
[`docs/05_FLASH_ANALYSIS.md`](docs/05_FLASH_ANALYSIS.md).

**However**, once SSH is open the NOR dumps are exactly what you want to back
up, because the debug flag lives there (offset `0xA5100`). See
[`docs/13_NOR_PERSISTENCE.md`](docs/13_NOR_PERSISTENCE.md).

---

## Safety

This repository contains material that can **brick a head unit**.

- `en2_flash_container.py` can erase a bootable partition. It is dry-run by default and refuses to proceed unless the bootloader was actually reached.
- `en2_patch_earlystarter.py` produces a patched **boot-critical binary**. Flash it and the unit may not start. Recovery requires the bootloader, or serial/eMMC access.
- The coding-block write in `en2_coding_trace.py` modifies vehicle configuration. Back up first.
- `en2_backup.py` only reads, but it reads the whole eMMC if you ask it to. Watch the free space.
- Writing to `/proc/sysrq-trigger` with `b` is a hard reboot. `sync` first.

**You own the hardware, you own the consequences.** See `LICENSE`.

---

## Contributing

The most useful things you can send now:

1. **A Feature Installer log or pcap** from an EntryEvo activation. We have the
   outcome (the NOR record) but not the wire traffic of `27 15` / `A0B0`.
2. **The output of `en2_sids.py`** from a different EntryNav2 unit (any i-level,
   any region) - we have one unit's worth of data.
3. **Whether iDriveDeck works on your firmware.** The `Plugins` vs `hmiplugins`
   difference is tracked in [`docs/14_IDRIVEDECK.md`](docs/14_IDRIVEDECK.md); add
   your firmware code and result.

Open an issue with any of those.

---

## License

MIT - see [LICENSE](LICENSE). No warranty, no liability.
