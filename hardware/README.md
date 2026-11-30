# Hardware photographs and component map

Two photographs of a **Magneti Marelli EE0002** EntryNav2 head unit, taken on a
bench with the case off, plus six enlarged detail crops.

Everything in this directory was photographed by the project author on their own
unit. The board was **not** modified.

---

## Files

| File | What it shows |
| --- | --- |
| `label-redacted.jpg` | the unit's own label — **barcode and serial number blurred** |
| `pcb-top.jpg` | whole board, component side (the side that faces the front panel) |
| `pcb-top-rotated.jpg` | same side, rotated — easier to count the FAKRA row |
| `pcb-bottom.jpg` | whole board, the other side — this is where the SoC, eMMC, NOR and radio DSP sit |
| `bt-module-alps-ugkz4b7009b.jpg` | the Bluetooth module's shield marking, legible |
| `bot_emmc.png` | 4× zoom: the Toshiba eMMC **and** the Spansion NOR next to it |
| `bot_saf.png` | 3× zoom: the NXP radio DSP |
| `bot_pmic.png` | 4× zoom: the TI PMIC |
| `bot_black_chips.png` | 4× zoom: the two large unmarked parts near the PCB silk (power inductors, not flash) |
| `top_shield.png` | 3× zoom: the shielded module on the component side |
| `top_connectors.png` | 3× zoom: the dual coax antenna connector and the display FPC |

---

## The label

![Unit label, serial redacted](label-redacted.jpg)

The sticker on the case. The barcode and `S/No.` are blurred on purpose; nothing
else is altered.

| Field | Value |
| --- | --- |
| Group | `BMW Group` |
| KO-Gr. | `6512` |
| **P/N** | **`9875929`** |
| AI | `02` |
| **Model** | **`EE0002`**, China model **`EE0002M`** |
| **HWEL** | **`00005D1E 002.001.005`** |
| Certification | `Certifi. EE001` |
| **Version** | **`ECE 07DB 49`** |
| MM P/N | `503551992614` |
| Date | `24/05/2019` |
| Power | `14V ⎓ 15A` |
| FCC ID | `RX2EE0002` |
| IC No. | `4983A-EE0002` |
| MSIP | `MSIP-CMM-RX2-EE0002` |
| Manufacturer | Magneti Marelli S.p.A., Viale A. Borletti 61/63, 20011 Corbetta, Italy |
| Assembly | `Made in Slovakia`, `NB00121F` |
| Approvals on the label | `MOST`, `NOM`, `ANATEL`, `PTA`, `TRA`, `NTC`, `MCMC`, `EAC`, `KC`, `Class 1 Laser Product`, `CE`, `E-Mark 10R-05208` |

**Two things worth noting from the label:**

- **The `MOST` logo is present.** Some community reports describe an EE0002 as
  "no MOST"; this unit is MOST-approved, so do not assume the bus is absent just
  because the radio is a business/Entry head unit.
- **`HWEL 00005D1E 002.001.005` matches what the diagnostic session reports**
  (`22 F1 86` / SVT), which is a useful cross-check that a unit on a bench is the
  one you think it is.

---

## Confirmed markings

| Part | Marking read off the board | Notes |
| --- | --- | --- |
| **eMMC** | `TGBMHGCAL8ABAR` / `U05283 JAPAN` / `1910KEE` | Toshiba, BGA-153 |
| **SPI NOR** | `S25FL512SAGBHI…` / `SPANSION` / `90690104 A` | 512 Mbit = **64 MB**, SOIC-16 |
| **PMIC** | `TPS659039A2D…` | TI |
| **Radio DSP** | `NXP SAF7751HV/205` / `KSJ39112` / `NXK27J.00` / `QC` | NXP, BGA |
| **SoC** | *covered* | copper spreader + black thermal compound; DRA72x |
| **PCB silk** | `84-37625201-D  MAIN L8` | board revision |
| **Board number** | `4597615D` (vertical, left edge) | |
| **Panel mark** | `1/4` | |

---

## Layout, component side (`pcb-top.jpg`)

Top edge, left to right:

```
[FAKRA black] [FAKRA beige]   …gap…   [FAKRA magenta] [FAKRA blue] [FAKRA beige]
                                       [black 4-pin header]        [FAKRA beige, far right]
```

- Five FAKRA positions plus one black connector on the top edge.
- Left edge, upper: a flat-flex connector.
- Right side, middle: an octagonal **shielded module** (~13 mm) with pads on all
  four sides. **No antenna connector is fitted to it.**
- Bottom left: a **dual coax** connector in a metal housing (AM/FM diversity).
- Bottom centre: a **40-pin FPC** connector (display link).
- Orange-ringed mounting holes at the four corners.

## Layout, other side (`pcb-bottom.jpg`)

```
                          [shielded module footprint area appears on this side too]

[TPS659039 PMIC]                                   [NXP SAF7751HV/205]

[Toshiba eMMC]  [Spansion S25FL512S]

              [DRA72x SoC, under copper spreader]

       [two large unmarked parts — power inductors]
```

- The SoC is the large square under a copper spreader with black compound. It is
  **not** removable without hot air; do not try to read it.
- The NOR sits immediately to the right of the eMMC, SOIC-16.

---

## Three observations that matter for the SSH work

### 1. There is no UART header

Neither side has a 4-pin (TX/RX/GND/VCC) unpopulated header, and neither side has
silkscreen test points marked `TP`, `UART`, `CON`, or similar. The only
copper-ringed circles are mounting holes.

**Consequence:** a UART console requires removing a shield and flying a wire to a
BGA pad, or finding the pads on the hidden inner layers. Not practical without
schematics, and the author ruled it out for that reason.

`m4.bin` does reference `/uart5` and `/uart2`, so the M4's UARTs are configured —
they just are not brought out to a convenient pad on these faces.

### 2. The NOR is SOIC-16 and therefore clip-able

`S25FL512SAGBHI` in a 16-pin SOP package is reachable with a CH341A clip.

**But this does not solve the problem.** The NOR holds the persistence mirror
(see `docs/03_THE_SSH_GATE.md`), not the bootloader. The M4 verifies per-SWE
SHA-256 values held in **RAM** (`hash_Data0..21`) and sets `swe_validflag` only
after a match (see `docs/05_FLASH_ANALYSIS.md`). Editing the NOR offline produces
a unit that fails its own integrity check.

### 3. The radio module is Bluetooth only — this is why there is no WiFi

This is the most useful thing in this directory for anyone who wants CarPlay or
wireless Android Auto. The octagonal shielded module on the component side is:

```
ALPS
UGKZ4B7009B
9NA
MADE IN JAPAN
```

![ALPS UGKZ4B7009B](bt-module-alps-ugkz4b7009b.jpg)

**It is a Bluetooth-only module.** The owner identified it as such; the part
number is read from the shield, but ALPS does not publish a public datasheet
under this number, so treat "Bluetooth only, no WiFi" as a strong community
finding rather than a datasheet fact.

**This, not a missing antenna pigtail, is the real reason a non-WiFi EE0002
cannot do CarPlay.** The module that would drive a WiFi link is simply not
fitted. Reported symptoms line up with this:

- the car shows Bluetooth pairing and hands-free, and nothing else
- CarPlay activation is refused or produces no usable link
- there is no U.FL/FAKRA antenna connector near the module, because a
  Bluetooth-only module has no second radio to feed

**Consequence:** the upgrade path is to **replace this module with a
WiFi+Bluetooth variant**, not to solder an antenna onto it. Which ALPS part is
the WiFi+BT variant for this board has **not** been established — that is the
open question. If you know it, an issue or a PR with the markings would be
genuinely valuable.

**Warnings before you try it:**

- The module is a leadless shielded part. Replacing it needs hot air and a
  stencil; it is not a socket.
- A different module will almost certainly need matching **firmware and
  coding** — the Linux side has to have the right driver and calibration, and
  the Bluetooth/WiFi subsystem is configured from the persistence layer.
- Board-to-board module pinouts differ between ALPS families even when the
  footprint looks identical. Check the pad count and the antenna pad position
  before lifting the part.

### 4. Antenna positions

The rotated view makes the connector row easier to count:

![Board, rotated](pcb-top-rotated.jpg)

Roughly seven coax positions along the edge (colour-coded housings), the dual
coax AM/FM block at the opposite end, and the 40-pin display FPC. The exact
assignment of each FAKRA position to AM/FM/DAB/GPS/Bluetooth was not traced.

---

## Caveats

- Every identification above is from photographs. The SoC, and the two unmarked
  parts near the silk, were **not** positively identified — the SoC is under a
  spreader, the two large parts have no legible marking.
- Crop regions were chosen by eye; a position given as "left" or "middle" is
  approximate.
- These are 2-megapixel phone photos. If you need a pin-level identification,
  take a macro shot with the shield removed and in raking light.
