// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// audit.h: the seal's audit, one helper every package's tests use (22.134, 22.140).
//
// The rule (FORMAT.md, "The rule: a lock is a space of its own"): nothing from inside a lock is ever in the plain
// tree, in another lock, or in anything either says. A package that adds a structure (an index, a summary, a map,
// a reference) proves it keeps the rule by one call, over an archive that holds that structure and a lock:
//
//     const QString e = stratazip::aud::chk(arc, open, stratazip::aud::ins({paths in the lock}, {contents in the lock}));
//     ... e.isEmpty()
//
// chk decodes everything in the archive twice (Archiver::arcall). Without a key, not one of the strings may be
// found anywhere. With the key (open: a ring that opens the lock), every one of them must be found: the control,
// without which an audit that looks nowhere would pass. And sum() gives the compaction summary, so a test compares
// one made with the lock open to one made with it shut, byte for byte.
//
// Choose strings that nothing else in the archive holds: long enough, and of no other file. A path is looked for
// whole and by its last part; a content by three pieces of itself and by its SHA-256, as bytes and in hex.
#ifndef STRATAZIP_AUDIT_H
#define STRATAZIP_AUDIT_H

#include <functional>
#include <map>
#include <memory>
#include <vector>
#include <QFile>
#include <QStringList>
#include "stratazip.h"
#include "seal.h"
#include "sha256.h"

namespace stratazip::aud {

struct ndl { QString what_; QByteArray b_; bool must_ = true; };   // must_: found by the control too (a hash in hex is nowhere, open or shut)

inline std::vector<ndl>
ins(const std::vector<QByteArray>& pths, const std::vector<QByteArray>& cnts) {
    std::vector<ndl> o;
    for (const QByteArray& p : pths) {
        o.push_back({"the path " + QString::fromUtf8(p), p});
        const QByteArray b = p.mid(p.lastIndexOf('/') + 1);
        if (b != p) o.push_back({"the name " + QString::fromUtf8(b), b});
    }
    for (const QByteArray& c : cnts) {
        const QString w = "the content " + QString::fromUtf8(c.left(24).toPercentEncoding(" "));
        const qsizetype n = std::min<qsizetype>(c.size(), 32);
        for (const qsizetype at : {qsizetype(0), (c.size() - n) / 2, c.size() - n}) o.push_back({w + QString(" (%1 bytes from %2)").arg(n).arg(at), c.mid(at, n)});
        const auto h = stratazip::cryprm::sha256(reinterpret_cast<const quint8*>(c.constData()), size_t(c.size()));
        const QByteArray hb(reinterpret_cast<const char*>(h.data()), 32);
        o.push_back({w + ", its SHA-256", hb});
        o.push_back({w + ", its SHA-256 in hex", hb.toHex(), false});
    }
    return o;
}

// Where each string is found by a reader holding r (null: no key): the string's name -> the places, each once.
// why: set if the archive could not be read whole, which is never an answer.
inline std::map<QString, QStringList>
fnd(const QString& arc, std::shared_ptr<stratazip::sel::rng> r, const std::vector<ndl>& nd, QString& why, size_t* seen = nullptr) {
    std::map<QString, QStringList> o;
    why.clear();
    QFile f(arc);
    if (!f.open(QIODevice::ReadOnly)) { why = "cannot open " + arc; return o; }
    stratazip::Archiver z(4, 64);
    if (r) z.setrng(r);
    size_t n = 0;
    const auto s = z.arcall(f, [&](const QString& at, const QByteArray& b) {
        ++n;
        for (const ndl& d : nd) if (!d.b_.isEmpty() && b.contains(d.b_)) { QStringList& l = o[d.what_]; if (!l.contains(at)) l << at; }
    });
    if (!s.oky_) why = s.msg_.isEmpty() ? QStringLiteral("the archive could not be decoded whole") : s.msg_;
    if (seen) *seen = n;
    return o;
}

// Empty when the archive keeps the rule for these strings: none found without a key, each found with open's.
inline QString
chk(const QString& arc, std::shared_ptr<stratazip::sel::rng> open, const std::vector<ndl>& nd, size_t* seen = nullptr) {
    QString w;
    const auto a = fnd(arc, nullptr, nd, w, seen);
    if (!w.isEmpty()) return "without the key: " + w;
    for (const auto& [k, v] : a) return "found without the key: " + k + ", in " + v.join("; ");
    const auto b = fnd(arc, open, nd, w);
    if (!w.isEmpty()) return "with the key: " + w;
    for (const ndl& d : nd) if (d.must_ && !b.count(d.what_)) return "the control: with the key, nowhere: " + d.what_;
    return {};
}

// The compaction summary in the archive's base, as stored (empty: none).
inline QByteArray
sum(const QString& arc) {
    QFile f(arc);
    stratazip::Archiver::idx x;
    return f.open(QIODevice::ReadOnly) && stratazip::Archiver(4, 64).idxopn(f, x).oky_ ? x.bsm_ : QByteArray();
}

}  // namespace stratazip::aud

#endif
