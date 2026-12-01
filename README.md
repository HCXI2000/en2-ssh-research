# EN2-SSH — EntryEvo / EntryNav2 root access research

> **Status: UNFINISHED / RESEARCH IN PROGRESS.**
> This repository documents an attempt to obtain root SSH on a **BMW EntryNav2
> ("EntryEvo", HU_ENTRYNAV2)** head unit **without** paying for a commercial
> unlock code and **without** desoldering the flash.
>
> **It does not currently work end-to-end.** Everything below is published so
> that the next person does not have to redo the dead ends.

---

## What this is

A complete, honest write-up of ~40 hours of reversing against a real
**Magneti Marelli EE0002** (BMW P/N 9875929, HWEL `00005D1E`) head unit, plus
static analysis of its full firmware image (application rootfs, bootloader
rootfs, M4 IPU firmware, supplier menu, DLT stack, PIA diagnostic server).

The goal was simple: **get `root@<hu>` over SSH**. The community-verified way to
do that is to buy a Feature Installer code (~€25) or a commercial tool. This
project tried every free/software-only route first.

---

## TL;DR — what we know now

| Question | Answer |
| --- | --- |
| Is root SSH on EntryEvo possible? | **Yes** — community screenshots show `root@xse-j6-apn-entryevo` |
| Is there a free public method? | **Not yet published** — we did not find one |
| How is SSH gated? | `m4/DebugModeFlag` (PCL key) → `earlystarter` → `/tmp/.DebugModeFlag` → `shadow-odp` → `mkdir /run/backdoor` → `sshd.rules` opens tcp/22 |
| Is the flag a boolean? | **No** — it is a 32-bit magic value **`0xBD4AC3A6`** |
| Can we write that flag over UDS? | **No path found** (see [04_DEAD_ENDS](docs/04_DEAD_ENDS.md)) |
| Can we flash a patched `earlystarter`? | **Blocked** — the bootloader verifies per-SWE SHA-256 against RAM-held `hash_DataN` and sets `swe_validflag` only on match |
| What still looks promising? | **`SecurityAccess` at levels above 3** (`27 13`, `27 09`, `27 1D`) — untested |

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
/etc/firewall/sshd.rules  →  iptables -A INPUT -p tcp --dport 22 -j ACCEPT
/etc/firewall/HDRadio.rules →  iptables -A INPUT -p tcp --dport 3125 -j ACCEPT
   │
   ▼
sshd.socket (socket activated)  →  port 22
```

Root credentials, once the gate is open: user `root`, password `Entry0?Evo!1`.
(found in firmware; also independently reported by the community)

**The whole problem reduces to:** make `m4/DebugModeFlag == 0xBD4AC3A6`.

---

## Repository layout

```
README.md                     you are here
STATUS.md                     detailed progress table — read this second
docs/
  01_UDS_SURFACE.md           every UDS service/routine found on the wire
  02_FIRMWARE_MAP.md          filesystem, partitions, what lives where
  03_THE_SSH_GATE.md          the chain above, with file offsets and disassembly
  04_DEAD_ENDS.md             everything we ruled out — the most useful file
  05_FLASH_ANALYSIS.md        SWDL / bootloader / signature analysis
  06_SECURITY_LEVELS.md       SecurityAccess: what is published, what is not
  07_COMMUNITY.md             prior art, links, what others did
  08_SUPPLIER_MENU.md         the on-screen service menu — untested, real reach
  09_CAR_TEST_PLAN.md         what to run on the car, in order, with interpretation
  10_BACKDOOR_CONSUMERS.md    everything /run/backdoor unlocks, plus filesystem facts
  11_ROUTINE_DISPATCH.md     where A0B0 is (not) dispatched - a negative result worth having
tools/
  en2tool.py                  HSFZ/UDS client (sessions, dids, routines, sa, ssh)
  en2_sids.py                 scan every UDS service ID (finds 0x23/0x3D/0xBB)
  en2_sa_probe.py             probe each SecurityAccess level and try the L3 key
  en2_quicktest.py           run rounds 1-2 end to end and write a report
  en2_progmode_probe.py      enter programming session via EnergyMode prep
  en2_len_probe.py           sweep payload lengths for 27 11 / 27 15
  en2_l3_then_l11.py         unlock L3, then retry level 11
  en2_sess41.py              try coding session 0x41 and others
  en2_session_probe.py       probe sessions and all 27 sub-functions
  hsfz_pcap_decode.py         decode a captured FI session into UDS commands
  en2_surface.py              scan sessions / readable DIDs / writable DIDs / routines
  en2_coding_trace.py         read+write coding block 0x3004 (TRACE → opens DLT)
  en2_patch_earlystarter.py   apply the 10-byte debug-flag patch + build container
  en2_flash_container.py      SWDL writer (ported from the NBT-Evo public method)
  en2_vlan73.py               probe the VLAN 73 / SOME/IP interface
  nor_analyze.py              analyse a SPI NOR dump
  mock_en2.py                 offline mock ECU — normal / --flashable / --win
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

## Quick start (against a car)

```bash
# ENET cable between OBD and PC, adapter on 169.254.x.x
python tools/en2tool.py id            # confirm VIN / SVK / session
python tools/en2tool.py sessions
python tools/en2tool.py dids
python tools/en2_sids.py              # the single most valuable scan
python tools/en2_surface.py writes
```

Nothing in `tools/` writes anything by default. `en2_coding_trace.py` and
`en2_flash_container.py` are dry-run unless `--commit` is passed.

---

## Hardware identified

From the PCB photographs and the label. Full component map in
[`hardware/`](hardware/), where every marking below was read off the board.

| Part | Value | Marking read on the board |
| --- | --- | --- |
| Head unit | Magneti Marelli **EE0002 / EE0002M** | label |
| BMW P/N | **9875929** (KO-Gr. 6512) | label |
| HWEL | `00005D1E` 002.001.005 | label |
| SoC | TI **DRA72x** (A15 + 2× Cortex-M4 IPU) | under a copper spreader |
| PMIC | TI **TPS659039** | `TPS659039A2D…` |
| Ethernet MAC | Micrel **KSZ8851** | — |
| Automotive PHY | ALINOVA **INAP375** | — |
| Radio DSP | NXP **SAF7751HV/205** | `SAF7751HV/205` `KSJ39112` `NXK27J.00` |
| SPI NOR | Spansion **S25FL512S**, 64 MB | `S25FL512SAGBHI…` `90690104 A` — **SOIC-16** |
| eMMC | Toshiba **TGBMHGCAL8AB** | `TGBMHGCAL8ABAR` `U05283 JAPAN` `1910KEE` |
| Radio module | **ALPS UGXZGA0019A** — this unit, **no WiFi** | see hardware/ for the WiFi part |
| PCB silk | `84-37625201-D MAIN L8` | |

Firmware: Linux `3.12.25-FR21.0`, Yocto based, hostname `xse-j6-apn-entryevo`.
CAFD `00001EF6`, BTLD `000034AC` v002_162_001, SWFL `00003BB8` v002_162_001.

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

Component side — five FAKRA positions at the top edge, the dual coax AM/FM
connector bottom left, the 40-pin display FPC bottom centre, and the shielded
radio module on the right.

**This unit does not have WiFi** — its radio module reads
**ALPS `UGXZGA0019A`**. A WiFi-equipped EE0002 carries **ALPS `UGKZ4B7009B`**
instead. Both markings, side by side, in
[`hardware/README.md`](hardware/README.md#3-wifi-vs-non-wifi-the-two-module-part-numbers).
![PCB, component side](hardware/pcb-top.jpg)

Other side — where everything that matters for this project lives:

![PCB, solder side](hardware/pcb-bottom.jpg)

The eMMC (left) and the 64 MB SPI NOR (right of it, SOIC-16), at 4×:

![eMMC and NOR](hardware/bot_emmc.png)

The radio DSP, `NXP SAF7751HV/205`:

![NXP SAF7751HV/205](hardware/bot_saf.png)

### What is *not* on the board — no UART

**We looked for a debug UART on both faces and found none.**

- No 4-pin (TX / RX / GND / VCC) unpopulated header, on either side.
- No test points silkscreened `TP`, `UART`, `CON`, `DBG`, or similar. Every
  copper-ringed circle on the board is a mounting hole.
- The M4 firmware does configure serial ports (`/uart5`, `/uart2` appear in
  `m4.bin`), so the UARTs exist — they are simply not brought out to a pad on the
  outer faces.

**Consequence:** a serial console would need the shield removed and a wire flown
to a BGA pad, or an inner-layer test point found without schematics. We ruled
that out as impractical, and it is why this project stayed on the diagnostic
(ENET / HSFZ) path instead.

### And the NOR does not help either

The `S25FL512SAGBHI` is a 16-pin SOP, so a CH341A clip reaches it. But the NOR
holds the persistence mirror, **not** the bootloader, and the M4 verifies
per-SWE SHA-256 values that live in **RAM** (`hash_Data0..21`) before it sets
`swe_validflag`. Editing the NOR offline produces a unit that fails its own
integrity check — see [`docs/05_FLASH_ANALYSIS.md`](docs/05_FLASH_ANALYSIS.md).

---

## Safety

This repository contains material that can **brick a head unit**.

- `en2_flash_container.py` can erase a bootable partition. It is dry-run by default and refuses to proceed unless the bootloader was actually reached.
- `en2_patch_earlystarter.py` produces a patched **boot-critical binary**. Flash it and the unit may not start. Recovery requires the bootloader, or serial/eMMC access.
- The coding-block write in `en2_coding_trace.py` modifies vehicle configuration. Back up first.

**You own the hardware, you own the consequences.** See `LICENSE`.

---

## Contributing

The most useful thing you can send is **the output of `en2_sids.py`** from a
different EntryNav2 unit (any i-level, any region), and the return code of:

```
27 13        # level 4 — FSC write gate
27 09        # level 5
27 1D        # level 15
```

Those four data points are what we are missing. Open an issue with them.

---

## License

MIT — see [LICENSE](LICENSE). No warranty, no liability.