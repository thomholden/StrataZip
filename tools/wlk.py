#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Steven Thomas Holden
#
# This file is part of StrataZip. StrataZip is free software: you can redistribute it
# and/or modify it under the terms of the GNU Affero General Public License, version 3,
# as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
# see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
#
# tools/wlk.py: a walker of StrataZip archives, written from docs/FORMAT.md alone. It reads
# every record, length, CRC, commit and property of an archive without decoding a block, and says
# what it found. The test of the page: if this walker passes on every golden archive, the page is
# enough to write a reader from.
#
#   python3 -I tools/wlk.py <archive>...      [-q: only the verdict line]
#
# Exit 0 when every archive walks whole: every record frames, every CRC that can be checked
# without decoding passes, the properties read, every commit chains and its SHA-256 holds.
# 1 when something does not; 2 when a file cannot be read.

import hashlib
import struct
import sys
import zlib

MODES = {0: "stored", 1: "LZ", 2: "cm6", 3: "recovery", 4: "cm7", 5: "DNA", 6: "segment header",
         7: "cm8", 8: "audio", 9: "cm9", 10: "picture", 11: "group (cm9)", 12: "grouped (cm9)",
         13: "deflate", 14: "BWT (10)", 15: "BWT", 16: "cm10", 17: "table", 18: "LZMA-class",
         19: "group (cm10)", 20: "grouped (cm10)", 21: "sealed header", 22: "key", 23: "sealed",
         24: "signature", 25: "search", 26: "properties", 27: "attic header", 28: "reference block (cm10)",
         0x7E: "commit", 0x7F: "end"}
CMT9 = bytes([0, 0, 0, 0, 0x50, 0, 0, 0, 0x7E])  # FORMAT: a commit record's first nine bytes
NEEDS = {14: 10}                      # the format a mode needs; 15 to 28 need 11
for m in range(15, 29):
    NEEDS[m] = 11
FEATURES = [["journal", "references", "shard catalog", "pending hashes", "rules in cells"], ["locks", "attic", "search index"],
            ["owners", "hard links", "special files"]]      # every bit 1.2 sets (FORMAT, the feature bits)
WORDS = ["must-read", "must-write", "may-ignore"]


def varint(b, at, end):
    v, s = 0, 0
    while at < end and s < 64:
        c = b[at]
        at += 1
        v |= (c & 127) << s
        if not c & 128:
            return v, at
        s += 7
    raise ValueError("a varint runs out")


def tags(b, at, end):
    """Tagged fields (tag, length, value) from at to end: yields (tag, value)."""
    while at < end:
        t, at = varint(b, at, end)
        n, at = varint(b, at, end)
        if n > end - at:
            raise ValueError("a field runs past its end")
        yield t, b[at:at + n]
        at += n


def props(pay):
    p = {}
    for t, v in tags(pay, 0, len(pay)):
        le = int.from_bytes(v, "little")
        if t == 1: p["level"] = le
        elif t == 2: p["id"] = v.hex()
        elif t == 3: p["generation"] = le
        elif t == 4: p["writer"] = v.decode("utf-8", "replace")
        elif t == 5:
            if len(v) != 24:
                raise ValueError("feature words not 24 bytes")
            p["features"] = [int.from_bytes(v[8 * i:8 * i + 8], "little") for i in range(3)]
        elif t == 6: p["recovery"] = le
        elif t == 7: p["made_ns"] = le
        elif t == 8: p["paths"] = "UTF-8" if le == 1 else str(le)
        elif t == 9: p["use_record"] = len(v)              # a journal entry's amendment only (FORMAT, the properties)
        elif t == 10: p["references"] = v[0] if v else 0  # its count (a varint, at most 255: one byte up to 127)
        else: p.setdefault("unknown_tags", []).append(t)
    return p


def featnames(w):
    out = []
    for word in range(3):
        for bit in range(64):
            if w[word] >> bit & 1:
                known = FEATURES[word][bit] if bit < len(FEATURES[word]) else None
                out.append(f"{WORDS[word]}: {known}" if known else f"{WORDS[word]} bit {bit} (unknown)")
    return out


def filelist(d, journal):
    """A decoded file list (or journal header): members, and the extension area's tags."""
    mag = d[:4]
    if mag != (b"HDSJ" if journal else b"HDSG"):
        raise ValueError("a file list's magic is " + repr(mag))
    n = struct.unpack_from("<I", d, 4)[0]
    if not 1 <= n <= 65536:
        raise ValueError("a file list of %d members" % n)
    at = 8
    if journal:
        jk = d[at:at + n]
        at += n
    kinds = d[at:at + n]; at += n
    refs = d[at:at + n]; at += n
    shr = []
    for _ in range(n):
        s, r = struct.unpack_from("<HH", d, at)
        shr.append((s, r)); at += 4
    paths, prev = [], b""
    for s, r in shr:
        if s > len(prev) or s + r == 0:
            raise ValueError("a path does not frame")
        p = prev[:s] + d[at:at + r]; at += r
        if p.startswith(b"/") or any(c in (b"", b".", b"..") for c in p.split(b"/")):
            raise ValueError("an unsafe path: %r" % p)
        paths.append(p); prev = p
    at += 4 * n + 8 * n                                   # modes, times
    files = 0
    for k in kinds:
        if k == 0:
            at += 40; files += 1
        elif k > 2:
            raise ValueError("a member of kind %d" % k)
    for k in kinds:
        if k == 2:
            ln = struct.unpack_from("<H", d, at)[0]; at += 2 + ln
    pending = 0
    if journal:
        for k in jk:
            if k > 4:
                raise ValueError("a journal member of kind %d" % k)
            if k in (2, 4):                             # a patch; 4, a patch whose result's hash is pending (FORMAT, the journal)
                at += 32
                runs = struct.unpack_from("<I", d, at)[0]; at += 4 + 16 * runs
                pending += k == 4
    if at > len(d):
        raise ValueError("a file list runs past its end")
    ext = []
    if at < len(d):                                     # the extension area (format 11)
        ln, at = varint(d, at, len(d))
        if ln > len(d) - at:
            raise ValueError("the extension area runs past its list")
        ext = [t for t, _ in tags(d, at, at + ln)]
    return {"members": n, "files": files, "paths": paths, "ext": ext, "pending": pending}


class Walk:
    def __init__(self, path):
        self.b = open(path, "rb").read()
        self.path = path
        self.bad = []                                   # what does not hold
        self.mend = []                                  # what is damaged but --repair mends (a twin, its own parity)
        self.dmg = []                                   #   their places [from, to), which explain a digest or signature that no longer matches
        self.lists = []                                 #   damaged file lists, mended only if their own recovery record exists
        self.heads = set()                              #   the groups (start, length) of every recovery record whose head reads
        self.hfix = set()                               #   recovery records whose header was read from their head
        self.pre = {}                                   #   every recovery record head in the file (magic, own CRC): its group's start -> length
        for i in range(len(self.b)):
            i = self.b.find(b"HDRR", i)
            if i < 0:
                break
            if i + 30 <= len(self.b):
                k, m = self.b[i + 20], self.b[i + 21]
                hl = 26 + 4 * (k + m)
                if i + hl + 4 <= len(self.b) and zlib.crc32(self.b[i:i + hl]) & 0xFFFFFFFF == struct.unpack_from("<I", self.b, i + hl)[0]:
                    st, ln = struct.unpack_from("<QQ", self.b, i + 4)
                    self.pre.setdefault(st, ln)
        self.shards = []                                #   data shards whose CRC in their record no longer matches: (from, to, heavy, record's place)
        self.notes = []
        self.counts = {}
        self.props = []                                 # (where, the fields) of every copy that reads
        self.badprops = 0
        self.commits = []
        self.sov = 0
        self.sigs = 0                                   # set here: a walk that stops in the base still reports
        self.fmt, self.dir, self.blk = 0, False, 0      # and one whose header does not read
        self.areas = []
        self.unchecked = 0                              # data records whose CRC needs a decoder
        self.aid = None                                 # the properties' id, which every key record names
        self.locks = {}                                 #   lock id -> its key record's flags
        self.sealed = {}                                #   lock id -> its sealed records
        self.sealedlen = {}                             #   lock id -> their lengths

    def hdr(self, at):
        if at + 13 > len(self.b):
            return None
        raw, enc, mod, crc = struct.unpack_from("<IIBI", self.b, at)
        if not (0 <= mod <= 28 or mod in (0x7E, 0x7F) or 0x40 <= mod <= 0x5F) or at + 13 + enc > len(self.b) \
                or (mod == 6 and (raw == 0 or raw > (1 << 26))):
            g = self.pre.get(at)                        # a heavy record's own recovery record covers its header: its length
            if g is not None and g >= 13:
                if at not in self.hfix:
                    self.hfix.add(at)
                    self.mend.append(f"a record at {at}: its header damaged, its length from its own recovery record")
                    self.dmg.append((at, at + 13))
                return raw, g - 13, mod, crc, self.b[at + 13:at + g]
        if at == 10 and self.fmt >= 11 and mod != 26 and at + 13 + enc <= len(self.b) and zlib.crc32(self.b[at + 13:at + 13 + enc]) & 0xFFFFFFFF == crc:
            try:
                props(self.b[at + 13:at + 13 + enc])     # the first properties copy, its mode damaged: known by its payload
                if at not in self.hfix:
                    self.hfix.add(at)
                    self.mend.append("the first properties copy: its header's mode damaged (its payload checks and frames)")
                    self.dmg.append((at, at + 13))
                return 0, enc, 26, crc, self.b[at + 13:at + 13 + enc]
            except ValueError:
                pass
        L = self.rrlen(at)                              # a recovery record's length and mode from its own head
        if L is not None and (enc != L - 13 or mod != 3 or raw != 0):
            if at not in self.hfix:
                self.hfix.add(at)
                self.mend.append(f"a recovery record at {at}: its header damaged, its length read from its own head")
                self.dmg.append((at, at + 13))
            enc, mod, raw = L - 13, 3, 0
        if at + 13 + enc > len(self.b):
            return None
        return raw, enc, mod, crc, self.b[at + 13:at + 13 + enc]

    def record(self, at, where):
        """One record: checked as far as it can be without a decoder. Its length with its header, or None."""
        h = self.hdr(at)
        if h is None:
            self.bad.append(f"{where}: a record at {at} does not frame (truncated)")
            return None
        raw, enc, mod, crc, pay = h
        name = MODES.get(mod, "step-over" if 0x40 <= mod <= 0x5F else None)
        if name is None:
            self.bad.append(f"{where}: a record of mode {mod} at {at}, which a reader refuses")
            return None
        if self.fmt < NEEDS.get(mod, 0):
            self.bad.append(f"{where}: mode {mod} at {at} in format {self.fmt}")
        self.counts[name] = self.counts.get(name, 0) + 1
        payok = zlib.crc32(pay) & 0xFFFFFFFF == crc
        if raw == 0 or mod in (21, 23):               # the CRC is over the payload as stored
            if not payok:
                if mod == 26:
                    self.badprops += 1
                    self.dmg.append((at, at + 13 + enc))
                elif mod == 0x7F:                       # the base's end without it; nothing is lost (the binary: NEEDS REPAIR)
                    self.mend.append(f"{where}: the end record at {at} is damaged (its totals unchecked)")
                    self.dmg.append((at, at + 13 + enc))
                elif mod == 3:                          # a recovery record is made again by --repair from what it covers
                    self.mend.append(f"{where}: a recovery record at {at}: its CRC does not match (--repair makes it again)")
                    self.dmg.append((at, at + 13 + enc))
                elif mod in (11, 19, 21, 22):            # a heavy record: its own recovery record may mend it (decided after the walk)
                    self.lists.append((at, 13 + enc, f"{where}: the CRC of a {name} record at {at} does not match"))
                else:
                    self.bad.append(f"{where}: the CRC of a {name} record at {at} does not match")
        elif mod in (6, 27):                            # a file list: readable when stored
            if pay[:1] == b"\x00":
                d = pay[1:]
                if len(d) != raw or zlib.crc32(d) & 0xFFFFFFFF != crc:
                    self.lists.append((at, 13 + enc, f"{where}: a stored file list at {at} does not check"))
                else:
                    try:
                        fl = filelist(d, where != "base")
                        self.notes.append(f"{where}: {'attic' if mod == 27 else 'file list'} of {fl['members']} member(s)"
                                          + (f", extension tags {fl['ext']}" if fl["ext"] else ""))
                    except ValueError as e:
                        self.bad.append(f"{where}: file list at {at}: {e}")
            else:
                self.unchecked += 1
        elif mod == 0:
            if len(pay) != raw or not payok:
                self.bad.append(f"{where}: a stored block at {at} does not check")
        else:
            self.unchecked += 1
        if raw == 0 and mod != 0 and 0x40 <= mod <= 0x5F:
            self.sov += 1
        # (FORMAT.md, the seal): what can be checked of the seal without a key.
        if mod in (21, 23):
            if raw != 0:
                self.bad.append(f"{where}: a sealed record at {at} of the first version (raw length {raw}), which a reader refuses")
            elif enc < 108:
                self.bad.append(f"{where}: a sealed record at {at} shorter than its 108 bytes of seal")
            else:
                self.sealed[pay[:16]] = self.sealed.get(pay[:16], 0) + 1
                self.sealedlen.setdefault(pay[:16], []).append(enc)
        if mod == 22 and payok:
            if len(pay) < 39 or pay[:4] != b"HSKR" or pay[4] not in (1, 2) or (pay[4] == 2 and len(pay) < 41):
                self.bad.append(f"{where}: a key record at {at} that is not one")
            elif pay[37] & ~3:
                self.bad.append(f"{where}: a key record at {at} with an unknown flag ({pay[37]:#x})")
            elif pay[4] == 2 and (pay[38] != 1 or pay[39] != 1):
                self.bad.append(f"{where}: a key record at {at} of cipher suite {pay[38]}, KEM {pay[39]}: a later version's")
            else:
                self.locks[pay[21:37]] = pay[37]
                if self.aid is not None and pay[5:21] != self.aid:
                    self.bad.append(f"{where}: a key record at {at} of another archive (its id is not the properties')")
        if mod == 24 and payok:                         # version 2 names its first copy's place; 0 a void; 1 before 1.2
            if len(pay) < 5 or pay[:4] != b"HSIG":
                self.bad.append(f"{where}: a signature record at {at} that is not one")
            elif pay[4] == 2 and (len(pay) < 46 or struct.unpack_from("<Q", pay, 5)[0] not in (at, at - 13 - enc)):
                self.bad.append(f"{where}: a signature record at {at} that does not name its first copy's place")
            elif pay[4] not in (0, 1, 2):
                self.bad.append(f"{where}: a signature record at {at} of version {pay[4]}")
        if mod == 26 and payok:
            try:
                self.props.append((where, props(pay)))
                if self.aid is None and "id" in self.props[-1][1]:
                    self.aid = bytes.fromhex(self.props[-1][1]["id"])
            except ValueError as e:
                self.badprops += 1
                self.notes.append(f"{where}: properties at {at} do not frame: {e}")
        if mod == 3 and len(pay) >= 30 and pay[:4] == b"HDRR":
            k, m = pay[20], pay[21]
            hl = 26 + 4 * (k + m)
            if len(pay) < hl + 4 or zlib.crc32(pay[:hl]) & 0xFFFFFFFF != struct.unpack_from("<I", pay, hl)[0]:
                t = self.tailhead(pay)                  # the head again at the end (FORMAT: a burst over the first leaves it readable by its last)
                if t is None:
                    self.bad.append(f"{where}: a recovery record at {at}: neither head's CRC matches")
                else:
                    self.heads.add(t)
                    self.mend.append(f"{where}: a recovery record at {at}: its first head damaged, read from its last")
                    self.dmg.append((at, at + 13 + enc))
            else:
                st, ln = struct.unpack_from("<QQ", pay, 4)
                self.heads.add((st, ln))
                sz = struct.unpack_from("<I", pay, 22)[0]
                b = self.b
                if sz and st + ln <= len(b) and len(pay) >= 26 + 4 * (k + m):   # each data shard against its CRC
                    cs = struct.unpack_from(f"<{k + m}I", pay, 26)
                    for i in range(k):
                        x, y = st + i * sz, min(st + (i + 1) * sz, st + ln)
                        if x >= y:
                            break
                        d = b[x:y] + bytes(sz - (y - x))
                        if zlib.crc32(d) & 0xFFFFFFFF != cs[i]:
                            self.shards.append((x, y, None, at))
                heavy = (not (b[9] & 1) and st + 13 <= len(b) and st + ln <= at and (st in self.hfix or (b[st + 8] in (6, 11, 19, 21, 22, 27)
                         and struct.unpack_from("<I", b, st + 4)[0] + 13 == ln)))
                if heavy:                               # without -r, a heavy record's own, at the far end of what it serves
                    self.heavy = getattr(self, "heavy", 0) + 1
                elif st + ln != at:                     # a record's group ends where the record begins
                    self.bad.append(f"{where}: a recovery record at {at} whose group ({st}, {ln}) does not end at it")
                self.shards = [(x, y, heavy if r == at else hv, r) for x, y, hv, r in self.shards]
                if len(pay) == 2 * (hl + 4) + m * sz:   # the head again at the end
                    if pay[-(hl + 4):] != pay[:hl + 4]:
                        self.mend.append(f"{where}: a recovery record at {at}: its two heads differ (the last damaged)")
                        self.dmg.append((at, at + 13 + enc))
                elif len(pay) == hl + 4 + m * sz:
                    self.notes.append(f"{where}: a recovery record at {at} with one head (made before 1.2)")
                else:
                    self.bad.append(f"{where}: a recovery record at {at} of a length its head does not give")
        return 13 + enc

    def rrlen(self, at):
        """A recovery record at at known by its first head (magic, its own CRC): its length with its header, or None."""
        b = self.b
        p = at + 13
        if b[p:p + 4] != b"HDRR" or p + 30 > len(b):
            return None
        k, m = b[p + 20], b[p + 21]
        hl = 26 + 4 * (k + m)
        if p + hl + 4 > len(b) or zlib.crc32(b[p:p + hl]) & 0xFFFFFFFF != struct.unpack_from("<I", b, p + hl)[0]:
            return None
        sz = struct.unpack_from("<I", b, p + 22)[0]
        L, L1 = 13 + 2 * (hl + 4) + m * sz, 13 + hl + 4 + m * sz   # two heads (1.2), or one (before)
        raw, enc, mod = struct.unpack_from("<IIB", b, at)
        if enc + 13 in (L, L1):
            return None if raw == 0 and mod == 3 else enc + 13   # the length holds: only the raw length or mode to mend
        if at + L <= len(b) and b[at + L - hl - 4:at + L] == b[p:p + hl + 4]:
            return L
        return L if at + L <= len(b) else (L1 if at + L1 <= len(b) else None)

    @staticmethod
    def tailhead(pay):
        """A recovery record's head at its payload's end, if its own CRC passes: its group (start, length)."""
        for km in range(2, 256):
            hl = 26 + 4 * km
            if len(pay) < hl + 4:
                break
            t = pay[len(pay) - hl - 4:]
            if t[:4] == b"HDRR" and t[20] + t[21] == km and zlib.crc32(t[:hl]) & 0xFFFFFFFF == struct.unpack_from("<I", t, hl)[0]:
                return struct.unpack_from("<QQ", t, 4)
        return None

    def rrbef(self, q):
        """the start of a recovery record that ends at q, placed by its last head (FORMAT), or None."""
        b = self.b
        for km in range(2, 256):
            hl = 26 + 4 * km
            h0 = q - hl - 4
            if h0 < 0:
                break
            t = b[h0:q]
            if t[:4] != b"HDRR" or t[20] + t[21] != km or zlib.crc32(t[:hl]) & 0xFFFFFFFF != struct.unpack_from("<I", t, hl)[0]:
                continue
            m, sz = t[21], struct.unpack_from("<I", t, 22)[0]
            r = q - (13 + 2 * (hl + 4) + m * sz)
            if r >= 0:
                return r
        return None

    def commit_at(self, q):
        """A commit record at q whose CRC passes: (number, previous, length, members, data, its payload), or None."""
        c = self.b[q:q + 93]
        if len(c) == 93 and c[:9] == CMT9 and zlib.crc32(c[13:]) & 0xFFFFFFFF == struct.unpack_from("<I", c, 9)[0]:
            cn, cp, cl, mb, dt = struct.unpack_from("<QQQQQ", c, 13)
            return cn, cp, cl, mb, dt, c[13:]
        return None

    def frames(self, s, a):
        """The records from s frame to exactly a, none a commit: their bytes for the SHA-256 (recovery records left out), or None."""
        recs, p = [], s
        while p < a:
            h = self.hdr(p)
            if h is None or h[2] == 0x7E or p + 13 + h[1] > a:
                return None
            if h[2] != 3:
                recs.append(self.b[p:p + 13 + h[1]])
            p += 13 + h[1]
        return recs if p == a else None

    def wholesig(self, x, lim):
        """Whole signature records (CRC good) from x, at most lim bytes on: their places and payloads."""
        b, out = self.b, []
        for y in range(x, max(x, min(len(b), x + lim) - 13)):
            if b[y + 8] != 24 or b[y:y + 4] != b"\0\0\0\0":
                continue
            n = struct.unpack_from("<I", b, y + 4)[0]
            if 5 <= n < 65536 and y + 13 + n <= len(b) and zlib.crc32(b[y + 13:y + 13 + n]) & 0xFFFFFFFF == struct.unpack_from("<I", b, y + 9)[0]:
                out.append((y, b[y + 13:y + 13 + n]))
        return out

    def run(self):
        b = self.b
        if len(b) < 10:
            self.bad.append("too short"); return
        mag, self.fmt = b[:4], b[4]
        ok = (mag == b"HDZB" and self.fmt == 11) or (mag == b"HDZA" and self.fmt == 10) or \
             (mag[:3] == b"HDZ" and 54 <= mag[3] <= 57 and self.fmt == mag[3] - 48)
        if not ok:
            self.bad.append("not an archive: magic %r, format %d" % (mag, self.fmt)); return
        self.blk, self.flg = struct.unpack_from("<IB", b, 5)
        self.dir = bool(self.flg & 2)
        at, first = 10, True
        while True:
            raw, enc, mod, crc = struct.unpack_from("<IIBI", b, at) if at + 13 <= len(b) else (0, 0, 0, 0)
            # the end record known by its shape when its header is damaged: its mode, or its length and CRC
            if at + 29 <= len(b) and (raw, enc, mod) != (0, 16, 0x7F) and \
                    (mod == 0x7F or (enc == 16 and zlib.crc32(b[at + 13:at + 29]) & 0xFFFFFFFF == crc)):
                self.mend.append(f"base: the end record's header at {at} damaged (known by its shape)")
                self.dmg.append((at, at + 29))
                self.counts["end"] = self.counts.get("end", 0) + 1
                self.eor = at
                at += 29
                break
            h = self.hdr(at)
            if h is None:
                self.bad.append("the base has no end record"); return
            if first and self.fmt >= 11 and h[2] != 26:
                self.notes.append("the first record is not the properties")
            first = False
            n = self.record(at, "base")
            if n is None:
                return
            if h[2] == 0x7F:
                if h[1] != 16:
                    self.bad.append("the end record is not 16 bytes")
                self.eor = at
                at += n
                break
            at += n
        while True:                                     # the recovery record after the end record
            h = self.hdr(at)
            if h is None or h[2] != 3:
                break
            at += self.record(at, "base")
        self.base_end = at
        self.areas = []                                 # the signature areas [from, to)
        self.sigs = 0
        if self.fmt >= 11 and self.dir:
            self.journal(at)
        else:
            e = self.area(at, len(b), "base")
            self.areas.append((at, e))
            if e != len(b):
                self.bad.append(f"{len(b) - e} bytes after the base of an archive without a journal")

    def covered(self, place):
        """the SHA-256 of every byte before place but the signature areas."""
        h, p = hashlib.sha256(), 0
        for x, y in sorted(self.areas):
            if x >= place:
                break
            h.update(self.b[p:x]); p = max(p, y)
        if p < place:
            h.update(self.b[p:place])
        return h.digest()

    def twin(self, at, lim):
        """a signature copy at at that does not read: its twin, a whole version-2 record that names at
        as its first copy's place, right after a copy of the twin's length. (its place, its payload), or None."""
        b = self.b
        for y in range(at + 13 + 5, min(lim, at + 13 + 65536) - 13 + 1):
            if b[y + 8] != 24 or b[y:y + 4] != b"\0\0\0\0":
                continue
            n = struct.unpack_from("<I", b, y + 4)[0]
            if y - at != 13 + n or y + 13 + n > lim:
                continue
            pay = b[y + 13:y + 13 + n]
            if zlib.crc32(pay) & 0xFFFFFFFF == struct.unpack_from("<I", b, y + 9)[0] and pay[:4] == b"HSIG" \
                    and len(pay) >= 46 and pay[4] == 2 and struct.unpack_from("<Q", pay, 5)[0] == at:
                return y, pay
        return None

    def area(self, at, lim, where):
        """a signature area from at: each signature twice, alike, its SHA-256 checked (no key is
        needed for that); a void; a record of version 1. A copy that does not read is read from its
        twin. Returns where it stops."""
        b = self.b
        start = at
        while at < lim:
            h = self.hdr(at)
            ok = h is not None and h[2] == 24 and at + 13 + h[1] <= lim
            if ok:
                raw, enc, mod, crc, pay = h
                ok = zlib.crc32(pay) & 0xFFFFFFFF == crc and pay[:4] == b"HSIG" and len(pay) >= 5
            if not ok:
                t = self.twin(at, lim)
                if t is None:
                    if h is not None and h[2] == 24:
                        self.notes.append(f"{where}: a signature copy at {at} does not read, nor a twin of it")
                    break
                y, pay = t
                L = y - at
                self.record(y, where)
                self.mend.append(f"{where}: the first copy of the {'digest' if pay[45] == 0 else 'signature'} at {at} damaged; read from its twin at {y}")
                self.dmg.append((at, y))
            else:
                self.record(at, where)
                if pay[4] != 2:
                    at += 13 + enc
                    continue
                L = 13 + enc
                if at + 2 * L > len(b):
                    self.notes.append(f"{where}: a signing cut short at {at} (the next writer cuts it)")
                    return at
                if b[at:at + L] != b[at + L:at + 2 * L]:
                    self.mend.append(f"{where}: the two copies of the {'digest' if len(pay) > 45 and pay[45] == 0 else 'signature'} at {at} differ (one is damaged; its twin mends it)")
                    self.dmg.append((at + L, at + 2 * L))
                else:
                    self.record(at + L, where)
            self.areas.append((start, at))                # the area so far is not covered
            want = self.covered(at)
            self.areas.pop()
            if pay[13:45] != want:
                what = f"{where}: the {'digest' if pay[45] == 0 else 'signature'} at {at}: its SHA-256 is not that of what it covers"
                if any(x < at for x, y in self.dmg) or any(x < at for x, n, m in self.lists) or any(x < at for x, y, h, r in self.shards):
                    self.notes.append(what + " (the damage above explains it)")
                else:
                    self.bad.append(what)
            elif pay[45] == 0:
                self.notes.append(f"{where}: the base's digest at {at} matches")
            else:
                self.sigs += 1
            at += 2 * L
        return at

    def journal(self, at):
        b, prev, num = self.b, self.eor, 1
        while at < len(b):
            a0 = at
            at = self.area(at, len(b), "signature" if num > 1 else "base")
            self.areas.append((a0, at))
            if at >= len(b):
                break
            s, recs, p, why = at, [], at, None
            nb = len(self.bad)
            while True:
                h = self.hdr(p)
                if h is None:
                    why = "frame"; break
                if h[2] == 0x7E:
                    break
                n = self.record(p, f"entry {num}")
                if n is None:
                    why = "frame"; break
                if h[2] != 3:
                    recs.append(b[p:p + n])
                p += n
            good = None
            if why is None:
                c1 = b[p:p + 93]
                q = p + 93                              # with recovery records, the second copy after the entry's last one
                h = self.hdr(q)
                if h is not None and h[2] == 3:
                    q += self.record(q, f"entry {num}")
                c2 = b[q:q + 93]
                for c in (c1, c2):
                    if len(c) == 93 and struct.unpack_from("<IIB", c)[:3] == (0, 80, 0x7E) and \
                            zlib.crc32(c[13:]) & 0xFFFFFFFF == struct.unpack_from("<I", c, 9)[0]:
                        good = c[13:]
                        break
                if good is None:
                    why = "commit"
                else:
                    cn, cp, cl, mb, dt, tm = struct.unpack_from("<QQQQQq", good)
                    sha = hashlib.sha256(b"".join(recs)).digest()
                    if cn != num or cp != prev or cl != p - s or sha != good[48:80]:
                        why = "commit"
            if why is not None:
                del self.bad[nb:]                       # what the failed entry said is the search's to judge
                nxt = self.after(s, num, prev)
                if nxt is None:
                    return
                prev, at, num = nxt[0], nxt[1], num + 1
                continue
            if c1 != c2:
                if len(c2) == 93:
                    self.mend.append(f"commit #{num}: its two copies differ (one is damaged; read from the other)")
                    self.dmg.append((p, q + 93))
                else:
                    self.notes.append(f"commit #{num}: its second copy is missing (a crash between the copies; the next writer writes it)")
            self.commits.append((cn, mb, dt))
            prev, at, num = p, q + 93 if len(c2) == 93 else p + 93, num + 1

    def after(self, s, num, prev):
        """FORMAT "Walking the journal": the entry from s failed. The rest of the file is searched
        for this journal's commits. The next one with its first copy damaged: read from its twin (a repair
        mends it), and the walk goes on: (its first copy's place, where the walk resumes). Otherwise None:
        later commits mean damage, none a torn tail (zeroed sector and its two exceptions included)."""
        b = self.b
        found, q = [], b.find(CMT9, s)
        while q >= 0:
            c = self.commit_at(q)
            if c is not None and c[0] >= num:
                found.append((q, c))
            q = b.find(CMT9, q + 1)
        fe, p = s, s                                    # where the records from s stop framing
        while True:
            h = self.hdr(p)
            if h is None or h[2] == 0x7E:
                break
            p += 13 + h[1]
        fe = p

        def places(q, c):
            out = [q, q - 93]
            rb = self.rrbef(q)
            if rb is not None:
                out.append(rb - 93)
            if s < fe < q - 93:
                out.append(fe)
            return [a for a in out if a >= s and a - c[2] >= s]

        # The next entry: its first copy lost (its twin holds), or the signature area before it not read (a
        # stretch no longer than a pair). Twins first: a recovery record carries a copy of the commit it
        # follows, which, taken at its own place, would seem an entry after a lost stretch.
        tries = [(q, c, a) for q, c in found if c[0] == num and c[1] == prev for a in places(q, c) if a != q]
        tries += [(q, c, q) for q, c in found if c[0] == num and c[1] == prev]
        tries.sort(key=lambda t: (t[2] - t[1][2] != s, t[2] == t[0]))   # an entry that begins at the stop first
        for q, c, a in tries:
            if True:
                es = a - c[2]
                if es < s or es - s > 2 * (13 + 65535) or (a == q and es == s):
                    continue
                if es > s and (b[s:s + 3] == b"HDZ" or self.frames(s, es) is not None):
                    continue                            # a stretch that begins as an entry's records is not a signature area
                recs = self.frames(es, a)
                if recs is None or hashlib.sha256(b"".join(recs)).digest() != c[5][48:80]:
                    continue
                if es > s:
                    self.mend.append(f"signature area at {s}: {es - s} bytes that do not read (a signature lost; a void to be written)")
                    self.dmg.append((s, es))
                    self.areas.append((s, es))
                    s0 = s
                else:
                    s0 = None
                pp = es                                 # its records, checked as any entry's
                while pp < a:
                    pp += self.record(pp, f"entry {num}")
                if a != q:
                    self.mend.append(f"commit #{num}: its first copy at {a} damaged, read from its second at {q}"
                                     + (" (a closing entry)" if c[2] == 0 else ""))
                    self.dmg.append((a, a + 93))
                    nxt = q + 93
                else:                                   # the first copy reads: the second after it, or after the record that follows
                    q2 = a + 93
                    h = self.hdr(q2)
                    if h is not None and h[2] == 3:
                        q2 += 13 + h[1]
                    c2 = self.commit_at(q2)
                    if c2 is None or b[q2:q2 + 93] != b[a:a + 93]:
                        self.mend.append(f"commit #{num}: its second copy damaged or missing")
                    nxt = q2 + 93 if q2 + 93 <= len(b) else a + 93
                self.commits.append((c[0], c[3], c[4]))
                return a, nxt
        if not found:
            for y, pay in self.wholesig(s, 16 << 20):   # no commit past the stop, but a signature that covers past it
                if len(pay) >= 13 and pay[:4] == b"HSIG" and pay[4] == 2 and struct.unpack_from("<Q", pay, 5)[0] > s:
                    self.bad.append(f"the journal is damaged at byte {s}: a signature at {y} covers bytes past it (at least one commit out of reach)")
                    return None
            self.notes.append(f"a torn tail of {len(b) - s} bytes from {s} (a crash; the next writer cuts it)")
            return None
        nums = sorted({c[0] for q, c in found})
        if nums == [num] and len(found) <= 2:           # the only commit found is the next one
            q, c = max(found)
            for a in places(q, c):
                if self.frames(s, a) is None and a != fe:
                    continue
                es = a - c[2]
                zs = any(b[k:k + 512] == bytes(512) for k in range((max(s, es) + 511) // 512 * 512, a - 511, 512))
                if not zs:
                    break
                second = q if q > a else a + 93
                signed = any(True for _ in self.wholesig(second + 93, 1 << 20))
                rcd = second > a + 93 + 13
                if not signed and not rcd:
                    self.notes.append(f"a torn tail of {len(b) - s} bytes from {s}: commit #{num} landed before its data (a zeroed sector; D2), the next writer cuts it")
                    return None
                break
        self.bad.append(f"the journal is damaged at byte {s}: {len(nums)} commit(s) after it cannot be reached (#{nums[0]} to #{nums[-1]})")
        return None

    def settle(self):
        """after the walk, what depends on all of it: a damaged heavy record is mended by its own
        recovery record (one whose group is that record); a properties copy by another that reads."""
        for x, y, heavy, r in self.shards:
            if any(a < y and x < z for a, z in self.dmg) or any(a < y and x < a + n for a, n, m in self.lists):
                continue                                # meets a copy or list already found damaged: that explains it
            if heavy:
                self.mend.append(f"bytes {x} to {y}, under the recovery record at {r} (a heavy record's own), no longer match its CRC; it mends them")
                self.dmg.append((x, y))
            else:
                self.bad.append(f"bytes {x} to {y}, in the group of the recovery record at {r}, no longer match its CRC (--repair rebuilds what its parity reaches)")
        for at, n, msg in self.lists:
            if (at, n) in self.heads:
                self.mend.append(msg + "; its own recovery record mends it")
                self.dmg.append((at, at + n))
            else:
                self.bad.append(msg)
        if self.badprops:
            if self.props:
                self.mend.append(f"{self.badprops} copy(ies) of the properties damaged; read from another")
            else:
                self.notes.append("every copy of the properties damaged: read on without them")

    def seal(self):
        """a padded lock's sealed records have only Padme's lengths (FORMAT.md, the seal)."""
        for lid, n in self.sealed.items():
            if lid not in self.locks:
                self.bad.append(f"sealed records of a lock with no key record ({lid.hex()})")
            elif self.locks[lid] & 2:
                odd = [e for e in self.sealedlen[lid] if padme(e) != e]
                if odd:
                    self.bad.append(f"lock {lid.hex()} is padded, but {len(odd)} of its sealed records are not Padme's lengths")

    def report(self, quiet):
        w = self.path
        verdict = "FAIL" if self.bad else "NEEDS REPAIR" if self.mend else "OK"
        line = (f"{w}: {verdict}, format {self.fmt}, {'a directory' if self.dir else 'one stream'}, blocks of {self.blk} KiB"
                if self.fmt else f"{w}: {verdict}, not an archive this walker knows")
        if self.fmt >= 11:
            line += f"; properties: {len(self.props)} cop{'y' if len(self.props) == 1 else 'ies'} read, {self.badprops} damaged"
        line += f"; {len(self.commits)} commit(s); {self.sigs} signature(s) whose SHA-256 checks; {self.sov} step-over record(s); {self.unchecked} block(s) left to a decoder"
        print(line)
        if quiet:
            return
        print("  records: " + ", ".join(f"{k} {v}" for k, v in sorted(self.counts.items())))
        base = next((p for wh, p in self.props if wh == "base"), None)
        amd = [p for wh, p in self.props if wh != "base"]
        if base:
            f = list(base.get("features", [0, 0, 0]))
            for a in amd:
                if "features" in a:
                    f = a["features"]
            print("  properties: " + ", ".join(f"{k} {v}" for k, v in base.items() if k != "features"))
            print("  features: " + (", ".join(featnames(f)) or "none") + (f" (amended by {len(amd)} entr{'y' if len(amd) == 1 else 'ies'})" if amd else ""))
        for c in self.commits:
            print(f"  commit #{c[0]}: {c[1]} members, {c[2]} bytes of data")
        for lid, fl in self.locks.items():
            print(f"  lock {lid.hex()}: {self.sealed.get(lid, 0)} sealed record(s)"
                  + (", padded (every length Padme's)" if fl & 2 else "") + (", its name hidden" if fl & 1 else ""))
        for n in self.notes:
            print("  note: " + n)
        for x in self.mend:
            print("  MENDABLE: " + x)
        for x in self.bad:
            print("  BAD: " + x)


def padme(L):
    """Padme (PURBs, PoPETs 2019, Algorithm 1): the low E - S bits of L rounded up to zero."""
    if L < 2:
        return L
    E = L.bit_length() - 1
    S = E.bit_length()
    z = E - S
    if z <= 0:
        return L
    m = (1 << z) - 1
    return (L + m) & ~m


def sums(path):
    """(FORMAT.md, "The code, stated for another implementation"): for every recovery record whose head's own
    CRC passes, the M check sums of every byte column of its group and parity are zero. Returns (records, bad)."""
    b = open(path, "rb").read()
    exp, log = [0] * 512, [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x; log[x] = i; x <<= 1
        if x & 256: x ^= 0x11D
    for i in range(255, 512): exp[i] = exp[i - 255]
    mul = lambda a, c: 0 if a == 0 or c == 0 else exp[log[a] + log[c]]
    inv = lambda a: exp[255 - log[a]]
    tab = [bytes(mul(a, c) for a in range(256)) for c in range(256)]   # a shard times c, by bytes.translate
    n_rec, bad, i = 0, [], 0
    while True:
        i = b.find(b"HDRR", i)
        if i < 0: break
        q = i; i += 1
        if q + 26 > len(b): continue
        k, m = b[q + 20], b[q + 21]
        if k < 1 or m < 1 or k + m > 255: continue
        hl = 26 + 4 * (k + m)
        if q + hl + 4 > len(b) or zlib.crc32(b[q:q + hl]) & 0xFFFFFFFF != struct.unpack_from("<I", b, q + hl)[0]: continue
        st, ln = struct.unpack_from("<QQ", b, q + 4); s = struct.unpack_from("<I", b, q + 22)[0]
        par = q + hl + 4
        if b[q - 13 + 8:q - 13 + 9] != b"\x03" or par + m * s > len(b): continue   # a first head, its record header before it
        n_rec += 1
        g = b[st:st + ln].ljust(k * s, b"\0")
        sh = [g[j * s:(j + 1) * s] for j in range(k)] + [b[par + j * s:par + (j + 1) * s] for j in range(m)]
        v = []
        for xx in range(k):
            p = 1
            for j in range(m): p = mul(p, xx ^ (k + j))
            v.append(inv(p))
        for j in range(m):
            p = 1
            for j2 in range(m):
                if j2 != j: p = mul(p, (k + j) ^ (k + j2))
            v.append(inv(p))
        for kk in range(m):
            acc = 0
            for xx in range(k + m):
                a, c = xx ^ 255, v[xx]
                for _ in range(kk): c = mul(c, a)
                acc ^= int.from_bytes(sh[xx].translate(tab[c]), "little")
            if acc:
                bad.append(f"the recovery record at {q - 13}: sum {kk} of its group ({st}, {ln}) is not zero")
                break
    return n_rec, bad


def main(argv):
    quiet = "-q" in argv
    if "--sums" in argv:                                # the code's check sums, record by record
        rc = 0
        for p in [a for a in argv if a not in ("-q", "--sums")]:
            n_rec, bad = sums(p)
            print(f"{p}: {n_rec} recovery record(s), every group's check sums {'zero' if not bad else 'NOT zero'}")
            for l in bad: print("  BAD: " + l)
            rc = max(rc, 1 if bad else 0)
        return rc
    paths = [a for a in argv if a != "-q"]
    if not paths:
        print(__doc__ or "usage: wlk.py <archive>...", file=sys.stderr)
        return 2
    rc = 0
    for p in paths:
        try:
            w = Walk(p)
        except OSError as e:
            print(f"{p}: {e}", file=sys.stderr)
            rc = max(rc, 2)
            continue
        w.run()
        w.settle()
        w.seal()
        w.report(quiet)
        if w.bad:
            rc = max(rc, 1)
        elif w.mend:
            rc = max(rc, 3)                             # as the binary: read whole, a repair wanted
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
