// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// parity.h - StrataZip 1.3,parity across shards (goal 5).
//
// m parity files beside the n shard archives of a catalog, so that what any m of them held can be made again from the
// rest: RAID across files that may lie on different disks, machines or clouds. The recovery records' Cauchy Reed-Solomon
// code over GF(256), here with the shard files as its pieces, a block at a time.
//
// An archive only grows, so what is covered of a shard, its bytes up to the last commit it had then, stays as it is through
// every later commit: parity made last week still gives back a shard as it was last week, and helps the others, whatever was
// synced into them since. Only a compaction writes a shard anew; that one is out of the set until --reparity.
//
// Damage counts block by block: each block of each piece has its hash, so every file of the set may be damaged somewhere, as
// long as no block is bad in more of them than there are parity files.
//
// A parity file is an ordinary archive with an empty tree. What it holds is in the attic room .stz-prt/ (FORMAT.md):
//   list      the set: its id, how many shards and parity files, the block; for each shard its archive id, the bytes covered, the hash
//             of its blocks' hashes, its compactions and commits, its name; for each parity file its name. The catalog has this one too.
//   sums      eight bytes of each block's SHA-256: the shards' in turn, then the parity files'
//   catalog   the catalog's bytes, every bit turned, so the catalog may be the file that is lost (turned: a search for records takes none of its for the file's own)
//   data-<j>  this file's parity, j from 1

#ifndef STRATAZIP_PARITY_H
#define STRATAZIP_PARITY_H

#include "shards.h"

namespace stratazip {
namespace prt {

using Z = Archiver;

inline const QByteArray         rom         = QByteArrayLiteral(".stz-prt/");
constexpr int                   maxp        = 255;      // pieces in all: GF(256)

struct cov {                                            // a shard, as the set covers it
    std::array<quint8, 16>      id_{};
    bool                        hid_        = false;
    qint64                      len_        = 0;        // its bytes up to the end of its last commit then
    std::array<quint8, 32>      sha_{};                 // SHA-256 of its blocks' SHA-256
    quint64                     gen_        = 0;        // the compactions it had been through: another number, and it was written anew
    quint64                     cmt_        = 0;        // the commits it had
    QByteArray                  nam_;
};
struct set {
    std::array<quint8, 16>      id_{};
    qint64                      blk_        = 0;
    std::vector<cov>            shd_;
    std::vector<QByteArray>     pnm_;                   // the parity files' names
    qint64                      lng() const { qint64 l = 0; for (const cov& c : shd_) l = std::max(l, c.len_); return l; }
    qint64                      rws() const { return blk_ ? (lng() + blk_ - 1) / blk_ : 0; }
};

QByteArray                      setenc(const set& s);
bool                            setdec(const QByteArray& b, set& s, QString& er);

// The set a catalog names; false where it has none (er empty), or cannot be read (er).
bool                            setred(Z& z, const QString& arc, set& s, QString& er);

// The parity files of the catalog cat made, as <stem>.p1.stz to .p<m>.stz: beside it, or of the names given (as: made under other
// names first, -c --shards; pths: where the shards are now). m 0: as many as the set there is has. sum: what was done.
Z::rsl                          mak(Z& z, const QString& cat, int m, const QString& sdir, QString& sum, const QStringList& pths = {}, bool chk = true, const QString& nam = {}, QStringList* tmps = nullptr,
                                    int rcvp = 0);        // rcvp: the parity files' own recovery records, as -r (2% at least)

// For -v on a catalog: what the parity covers, as it stands; prb: what is wrong, coded. pths: the parity files, to be verified as archives.
void                            chk(Z& z, const QString& cat, const QString& sdir, QStringList& out, QStringList& pths, std::vector<std::pair<const char*, QString>>& prb);

// Whether anything of a set stands at cat: a catalog that names one, or, with no catalog there, a parity file beside it.
bool                            any(Z& z, const QString& cat, const QString& sdir);

// --repair --in-place <catalog>: the catalog, every shard and every parity file made whole again. A damaged file that is replaced is
// kept beside it (kep seconds, 0: not). say: a line for each thing done; lft: what could not be.
Z::rsl                          mnd(Z& z, const QString& cat, const QString& sdir, qint64 kep, QStringList& say, QStringList& lft);

} // namespace prt
} // namespace stratazip

#endif
