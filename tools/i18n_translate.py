#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
i18n_translate.py - translate the iDriveDeck plugin menus

Every visible string in an iDriveDeck app lives in a `text="..."` attribute of
its XML descriptor. This script rewrites only those attributes and leaves the
structure (geometry, ids, models) untouched.

Why this works on the head unit at all, given the Latin font has zero CJK
glyphs: the HMI falls back to `common/font/china.dat` + `china.bp3`
automatically. Details in docs/16_I18N.md.

Usage
-----
    # 1. pull the five descriptors off the unit first (en2_ssh.py get), e.g.
    #    /opt/app/usr/hmi/data/ro/hmiplugins/<App>/<App>.xml  ->  ./orig/
    python i18n_translate.py --src ./orig --out ./zh --lang zh
    python i18n_translate.py --src ./orig --out ./de --lang de

The table below is the Chinese one; copy it and edit for another language.
"""

import argparse
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPS = ["BoostDeck", "ShiftDeck", "WarmDeck", "EngineCodes", "MhdMaps"]

# ---------------------------------------------------------------------------
# translation tables
# ---------------------------------------------------------------------------

ZH = {
    "WarmDeck": {
        "WarmDeck":     "暖机监测",
        "Engine oil":   "机油",
        "Target 85 C":  "目标 85°C",
        "Coolant":      "冷却液",
        "Target 75 C":  "目标 75°C",
        "Transmission": "变速箱",
        "Target 40 C":  "目标 40°C",
    },
    "BoostDeck": {
        "BoostDeck":    "增压仪表",
        "Gauge color":  "仪表配色",
        "Temperature":  "温度单位",
        "BMW Orange":   "宝马橙",
        "Blue":         "蓝色",
        "Green":        "绿色",
        "White":        "白色",
        "Purple":       "紫色",
        "Pink":         "粉色",
        "Cyan":         "青色",
        "Red":          "红色",
        "Multicolor":   "多彩",
        "Celsius":      "摄氏度",
        "Fahrenheit":   "华氏度",
    },
    "ShiftDeck": {
        "ShiftDeck":           "换挡提示",
        "Shift light setting": "换挡灯设置",
        "Speed":               "速度单位",
        "MPH":                 "英里/时",
        "km/h":                "公里/时",
        # the "6,000 RPM" ... "8,000 RPM" labels are numeric pickers and are
        # deliberately left in English
    },
    "EngineCodes": {
        "Engine Fault Codes":        "发动机故障码",
        "Next page":                 "下一页",
        "Clear engine codes...":     "清除故障码...",
        "Read engine codes":         "读取故障码",
        "Clear engine codes?":       "清除故障码？",
        "Confirm clear engine codes": "确认清除故障码",
    },
    "MhdMaps": {
        "MHD+ Suite":  "MHD+ 套件",
        "Max Cooling": "最大冷却",
        "Off":         "关",
        "On":          "开",
    },
}

TABLES = {"zh": ZH}

# ---------------------------------------------------------------------------


def translate_file(app, src_dir, out_dir, table):
    src = os.path.join(src_dir, "%s.xml" % app)
    if not os.path.exists(src):
        print("  skipping %-12s (no %s)" % (app, src))
        return 0

    raw = open(src, "rb").read()
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        print("  %-12s not UTF-8, skipping" % app)
        return 0

    count = 0

    def repl(m):
        nonlocal count
        attr, val = m.group(1), m.group(2)
        if val in table:
            count += 1
            return '%s="%s"' % (attr, table[val])
        return m.group(0)

    # only the text attribute; never touch id=, model=, value=
    out = re.sub(r'\b(text)="([^"]*)"', repl, txt)

    os.makedirs(out_dir, exist_ok=True)
    dst = os.path.join(out_dir, "%s.xml" % app)
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)

    remaining = sorted(set(re.findall(r'text="([^"]*)"', out)) - set(table.values()))
    print("  %-12s %2d replaced, %2d untranslated  -> %s"
          % (app, count, len(remaining), dst))
    return count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="directory with the original <App>.xml files")
    ap.add_argument("--out", required=True, help="directory to write translated XML into")
    ap.add_argument("--lang", default="zh", choices=sorted(TABLES))
    a = ap.parse_args()

    table_all = TABLES[a.lang]
    print("=" * 70)
    print("iDriveDeck text localisation  (lang=%s)" % a.lang)
    print("  from %s" % a.src)
    print("  to   %s" % a.out)
    print("=" * 70)
    print()

    total = 0
    for app in APPS:
        total += translate_file(app, a.src, a.out, table_all.get(app, {}))

    print()
    print("total %d replacements" % total)
    print()
    print("deploy (see docs/16_I18N.md):")
    print("  ssh root@169.254.1.0")
    print("  mount -o remount,rw /")
    print("  # copy each <App>.xml into /opt/app/usr/hmi/data/ro/hmiplugins/<App>/")
    print("  sync; mount -o remount,ro /")
    print("  echo 1 > /proc/sys/kernel/sysrq; sync; sync; echo b > /proc/sysrq-trigger")
    print()
    print("NOTE: after this, the installer will report")
    print('  "the release is damaged: a file does not match MD5SUMS"')
    print("That is expected - MD5SUMS is only checked at install time. Restore the")
    print("original XML before re-running the installer.")


if __name__ == "__main__":
    main()
