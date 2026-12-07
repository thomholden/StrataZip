#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Steven Thomas Holden
#
# This file is part of StrataZip. StrataZip is free software: you can redistribute it
# and/or modify it under the terms of the GNU Affero General Public License, version 3,
# as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
# see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
#
# tools/fmtchk.py: docs/FORMAT.md checked against the source. Every record mode, journal kind,
# feature bit, properties tag, extension-area tag, sync-record tag and attic room the code defines,
# and every version of mode 28 its decoder accepts, must be named on the page; the page is then
# enough to write a reader from, and tools/wlk.py, written from the page alone, is its test.
#
#   python3 -I tools/fmtchk.py [--src src] [--page docs/FORMAT.md]
#
# Exit 0 when nothing is missing; 1 when something the code defines is not on the page (each listed);
# 2 when a definition it looks for cannot be found in the source (the checker itself needs updating).

import argparse
import os
import re
import sys


def read(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def num(s):
    return int(s, 16) if s.lower().startswith("0x") else int(s)


class Missing(Exception):
    pass


def need(m, what):
    if not m:
        raise Missing(what)
    return m


# ---- the source ----

def code_modes(src):
    t = read(os.path.join(src, "stratazip.cpp"))
    modes = {num(v) for v in re.findall(r"\bconst\s+quint8\s+mod\w+\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", t)}
    for h in ("seal.h", "search.h"):
        modes |= {num(v) for v in re.findall(r"\bquint8\s+mod\w+\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", read(os.path.join(src, h)))}
    body = need(re.search(r"moddat\(quint8 m\)\s*\{\s*return([^;]*);", t), "moddat() in stratazip.cpp").group(1)
    modes |= {int(v) for v in re.findall(r"m == (\d+)", body)}
    for a, b in re.findall(r"m >= (\d+) && m <= (\d+)", body):
        modes |= set(range(int(a), int(b) + 1))
    return modes


def code_kinds(src):
    m = need(re.search(r"enum\s+jmk\s*:\s*quint8\s*\{([^}]*)\}", read(os.path.join(src, "stratazip.h"))), "enum jmk in stratazip.h")
    return {int(v) for v in re.findall(r"=\s*(\d+)", m.group(1))}


def code_bits(src):
    h = read(os.path.join(src, "stratazip.h"))
    names = need(re.search(r"nm\[3\]\[\d+\]\s*=\s*\{(.*?)\};", read(os.path.join(src, "stratazip.cpp")), re.S), "the bits' names in stratazip.cpp").group(1)
    rows = re.findall(r"\{([^{}]*)\}", names)
    out = set()
    for w, pre in enumerate(("fr", "fw", "fi")):
        vals = [int(v) for v in re.findall(r"constexpr\s+quint64\s+" + pre + r"[a-z]{3}\s*=\s*(\d+)\s*;", h)]
        if not vals:
            raise Missing("the %s feature bits in stratazip.h" % pre)
        nm = re.findall(r'"([^"]*)"', rows[w])
        for v in vals:
            b = v.bit_length() - 1
            out.add((w, b, nm[b] if b < len(nm) else "?"))
    return out


def code_props(src):
    return {int(v) for v in re.findall(r"\bconst\s+quint64\s+ptg\w+\s*=\s*(\d+)\s*;", read(os.path.join(src, "stratazip.cpp")))}


def code_ext(src):
    return {int(v) for v in re.findall(r"\bconst\s+quint64\s+xtg\w+\s*=\s*(\d+)\s*;", read(os.path.join(src, "stratazip.cpp")))}


def code_sync(src):
    t = read(os.path.join(src, "sync.cpp"))
    a = need(re.search(r"\bbool repget\(", t), "repget() in sync.cpp").start()
    body = t[a:t.index("\n}\n", a)]
    return {int(v) for v in re.findall(r"\bcase\s+(\d+)\s*:", body)} | {1}     # 1, the version: read by default


def code_rooms(src):
    rooms = set()
    for f in os.listdir(src):
        if f.endswith((".cpp", ".h")):
            rooms |= set(re.findall(r'"((?:\.stz-[a-z]+|snc)/)', read(os.path.join(src, f))))
    return rooms


def code_ref_versions(src):
    m = need(re.search(r"refdec\(.*?\{.*?if \(len < 3 \|\| \(([^)]*)\)\)", read(os.path.join(src, "stratazip.cpp")), re.S), "refdec()'s version test in stratazip.cpp")
    return {int(v) for v in re.findall(r"src\[0\] != (\d+)", m.group(1))}


# ---- the page ----

def section(page, head):
    m = need(re.search(r"^#+ " + re.escape(head) + r".*?$(.*?)(?=^#+ |\Z)", page, re.M | re.S), "the section '%s' of the page" % head)
    return m.group(1)


def page_modes(page):
    s = section(page, "Modes")
    out = set()
    for c in re.findall(r"^\|\s*([^|]+?)\s*\|", s, re.M):
        r = re.match(r"(0x[0-9A-Fa-f]+|\d+) to (0x[0-9A-Fa-f]+|\d+)$", c)
        if r:
            out |= set(range(num(r.group(1)), num(r.group(2)) + 1))
        elif re.match(r"(0x[0-9A-Fa-f]+|\d+)$", c):
            out.add(num(c))
    return out


def page_kinds(page):
    m = need(re.search(r"each member's kind in the entry\s*\(n bytes:\s*([^)]*)\)", page), "the journal header's kinds on the page")
    return {int(v) for v in re.findall(r"(\d+) [a-z]", m.group(1))}


def page_bits(page):
    s = section(page, "The feature bits")
    w = {"must-read": 0, "must-write": 1, "may-ignore": 2}
    return {(w[a], int(b), c.strip()) for a, b, c in re.findall(r"^\|\s*(must-read|must-write|may-ignore)\s*\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|", s, re.M)}


def page_props(page):
    s = section(page, "The properties")
    return {int(v) for v in re.findall(r"^\|\s*(\d+)\s*\|", s, re.M)}


def page_ext(page):
    s = section(page, "The file list")
    return {int(v) for v in re.findall(r"^- \*\*(\d+), ", s, re.M)}


def page_sync(page):
    s = section(page, "The sync's members of the attic")
    return {int(v) for v in re.findall(r"^\|\s*(\d+)\s*\|", s, re.M)}


def code_cells(src):
    """the cell features this version knows (const quint64 cf... = 128 + 4 * k + r): their tags"""
    t = read(os.path.join(src, "stratazip.cpp"))
    v = {128 + 4 * int(k) + int(r) for k, r in re.findall(r"^const quint64\s+cf\w+\s*=\s*128 \+ 4 \* (\d+) \+ (\d+);", t, re.M)}
    return need(v or None, "the cell features (const quint64 cf...) in stratazip.cpp")


def page_cells(page):
    s = section(page, "Names and time: the cells 1.3 knows")
    return {128 + 4 * int(k) + {"carry": 0, "drop": 1, "keep-out": 2, "must-read": 3}[r]
            for k, t, r in re.findall(r"^\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(carry|drop|keep-out|must-read)\s*\|", s, re.M) if 128 + 4 * int(k) + {"carry": 0, "drop": 1, "keep-out": 2, "must-read": 3}[r] == int(t)}


def page_ref_versions(page):
    row = need(re.search(r"^\|\s*28\s*\|.*$", page, re.M), "mode 28's row on the page").group(0)
    return {int(v) for v in re.findall(r"\*\*Version (\d+)\*\*", row)}


def main():
    ap = argparse.ArgumentParser(description="docs/FORMAT.md checked against the source")
    ap.add_argument("--src", default="src")
    ap.add_argument("--page", default=os.path.join("docs", "FORMAT.md"))
    a = ap.parse_args()
    page = read(a.page)
    missing = []
    try:
        checks = [
            ("record modes", code_modes(a.src), page_modes(page), lambda v: "mode %d (0x%02X)" % (v, v)),
            ("journal kinds", code_kinds(a.src), page_kinds(page), lambda v: "kind %d" % v),
            ("properties tags", code_props(a.src), page_props(page), lambda v: "tag %d" % v),
            ("extension-area tags", code_ext(a.src), page_ext(page), lambda v: "tag %d" % v),
            ("sync-record tags", code_sync(a.src), page_sync(page), lambda v: "tag %d" % v),
            ("mode 28's versions", code_ref_versions(a.src), page_ref_versions(page), lambda v: "version %d" % v),
            ("cell features", code_cells(a.src), page_cells(page), lambda v: "tag %d (feature %d, rule %d)" % (v, (v - 128) >> 2, v & 3)),
        ]
        bits = code_bits(a.src)
        pbits = page_bits(page)
        rooms = code_rooms(a.src)
    except Missing as e:
        print("fmtchk: cannot find %s: the checker needs updating" % e)
        return 2
    for name, code, onpage, show in checks:
        lost = sorted(code - onpage)
        print("%-20s %d in the code, %s" % (name + ":", len(code), "all on the page" if not lost else "not on the page: " + ", ".join(show(v) for v in lost)))
        missing += lost
    lostb = sorted(b for b in bits if (b[0], b[1]) not in {(w, i) for w, i, _ in pbits})
    words = ("must-read", "must-write", "may-ignore")
    print("%-20s %d in the code, %s" % ("feature bits:", len(bits), "all on the page" if not lostb else "not on the page: " + ", ".join("%s bit %d (%s)" % (words[w], i, n) for w, i, n in lostb)))
    missing += lostb
    lostr = sorted(r for r in rooms if "`" + r not in page)
    print("%-20s %d in the code, %s" % ("attic rooms:", len(rooms), "all on the page" if not lostr else "not on the page: " + ", ".join(lostr)))
    missing += lostr
    print("fmtchk: %s" % ("the page names everything the code defines" if not missing else "%d thing(s) the code defines are not on the page" % len(missing)))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
