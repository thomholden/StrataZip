// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// table.h: a listing as a table (22.140, R1a-2): JSON Lines or CSV, one
// row a line, the same columns in every row of a command and in both forms.
//
// JSON Lines: one object a line, every column in it, in the columns' order, an absent value null.
// CSV: a first line of the columns' names, then RFC 4180's fields, lines ending in "\n"; an absent
// value is an empty field. Numbers are written whole (never through a double), true and false as words.
//
// Names (a path, a link's target, an owner's name, a lock's): bytes, written as they are wherever the
// form can carry them, so two tables join on them. JSON carries every name that is UTF-8 (control
// characters by its own \u escapes, so a line stays a line); CSV every name that is UTF-8 and holds no
// control character. Any other row has its names in the one printer's form (escnam: \n, \xNN, a
// backslash doubled), all of the row's names alike, and its last column, escaped, says true.
#ifndef STRATAZIP_TABLE_H
#define STRATAZIP_TABLE_H

#include <initializer_list>
#include <vector>
#include <QDateTime>
#include <QIODevice>
#include <QTimeZone>
#include "stratazip.h"

namespace stratazip::tab {

enum fmt : int { non = 0, jsl = 1, csv = 2, tsv = 3 };   // tsv (--show alone): a row's values with a tab between, no names of columns, no "escaped"

// --show: the columns wanted, in their order; empty: all.
inline std::vector<QByteArray>& shw() { static std::vector<QByteArray> v; return v; }

struct val {                                              // one field
    enum knd : quint8 { nul, raw, str, nam } k_ = nul;    // raw: a number or a word, as it is; str: text; nam: a name (escaped, if the form asks)
    QByteArray b_;
    val() = default;
    val(knd k, QByteArray b) : k_(k), b_(std::move(b)) {}
};
inline val num(quint64 n) { return {val::raw, QByteArray::number(n)}; }
inline val yes(bool b) { return {val::raw, b ? QByteArrayLiteral("true") : QByteArrayLiteral("false")}; }
inline val txt(const QString& s) { return {val::str, s.toUtf8()}; }
inline val txt(const QByteArray& s) { return {val::str, s}; }
inline val nam(const QByteArray& s) { return {val::nam, s}; }

// A time, ns since the epoch, in UTC to the nanosecond, always 30 characters, so times sort as text.
inline QByteArray
tim(qint64 ns) {
    qint64 s = ns / 1000000000, r = ns % 1000000000;
    if (r < 0) { r += 1000000000; --s; }
    return QDateTime::fromSecsSinceEpoch(s, QTimeZone::utc()).toString(QStringLiteral("yyyy-MM-ddTHH:mm:ss")).toLatin1() + '.' + QByteArray::number(r).rightJustified(9, '0') + 'Z';
}

// What a name holds: 0 only plain UTF-8, 1 UTF-8 with a control character (C0, DEL, C1, or a line or
// paragraph separator), 2 bytes that are not UTF-8.
inline int
nmk(const QByteArray& p) {
    const auto* b = reinterpret_cast<const quint8*>(p.constData());
    const qsizetype n = p.size();
    int w = 0;
    for (qsizetype i = 0; i < n;) {
        const quint8 c = b[i];
        if (c < 0x80) { if (c < 0x20 || c == 0x7F) w = 1; ++i; continue; }
        const int k = c >= 0xF0 && c <= 0xF4 ? 4 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xC2 && c <= 0xDF ? 2 : 0;
        if (!k || i + k > n) return 2;
        quint32 u = k == 2 ? c & 0x1F : k == 3 ? c & 0x0F : c & 0x07;
        for (int j = 1; j < k; ++j) { if ((b[i + j] & 0xC0) != 0x80) return 2; u = (u << 6) | (b[i + j] & 0x3F); }
        if ((k == 3 && (u < 0x800 || (u >= 0xD800 && u <= 0xDFFF))) || (k == 4 && (u < 0x10000 || u > 0x10FFFF))) return 2;
        if (u < 0xA0 || u == 0x2028 || u == 0x2029 || u == 0xFEFF) w = 1;
        i += k;
    }
    return w;
}

class wrt {
public:
    // cols: the columns' names; esc: the last of them is "escaped", and row() gives it
    wrt(QIODevice& o, fmt f, std::vector<QByteArray> cols, bool esc) : o_(o), f_(f), c_(std::move(cols)), e_(esc) {
        if (!shw().empty()) {                             //
            std::vector<QByteArray> c;
            for (const QByteArray& w : shw()) for (size_t i = 0; i < c_.size(); ++i) if (c_[i] == w) { p_.push_back(i); c.push_back(w); }
            if (e_) c.push_back(c_.back());
            c_.swap(c);
        }
        if (f_ == csv) o_.write(c_.empty() ? QByteArray("\n") : [&] { QByteArray l; for (const auto& n : c_) { if (!l.isEmpty()) l += ','; l += n; } return l + '\n'; }());
    }
    void
    row(const std::vector<val>& v0) {
        std::vector<val> v1;
        for (size_t i : p_) v1.push_back(i < v0.size() ? v0[i] : val());
        const std::vector<val>& v = p_.empty() ? v0 : v1;
        if (f_ == tsv) {
            QByteArray l;
            for (size_t i = 0; i + (e_ ? 1 : 0) < c_.size(); ++i) { if (i) l += '\t'; if (i < v.size()) l += v[i].k_ == val::nam || v[i].k_ == val::str ? stratazip::Archiver::escnam(v[i].b_).toUtf8() : v[i].b_; }
            o_.write(l + '\n');
            return;
        }
        bool x = false;                                   // this row's names in the printer's form
        for (const val& a : v) if (a.k_ == val::nam && nmk(a.b_) >= (f_ == jsl ? 2 : 1)) x = true;
        QByteArray l;
        const size_t n = c_.size();
        for (size_t i = 0; i < n; ++i) {
            val a = e_ && i + 1 == n ? yes(x) : i < v.size() ? v[i] : val();
            // a text (a writer's label) has no column to say so: the printer's form only where it must be
            if ((a.k_ == val::nam && x) || (a.k_ == val::str && nmk(a.b_) >= (f_ == jsl ? 2 : 1))) a.b_ = stratazip::Archiver::escnam(a.b_).toUtf8();
            if (f_ == csv) { if (i) l += ','; l += csvf(a); }
            else { l += i ? ",\"" : "{\""; l += c_[i]; l += "\":"; l += jslf(a); }
        }
        l += f_ == csv ? "\n" : "}\n";
        o_.write(l);
    }
private:
    static QByteArray
    csvf(const val& a) {
        if (a.k_ == val::nul || a.k_ == val::raw) return a.b_;
        bool q = a.b_.isEmpty() || a.b_.startsWith(' ') || a.b_.endsWith(' ');   // an empty text is "", so it is not an absent one
        for (const char c : a.b_) q = q || c == ',' || c == '"' || c == '\n' || c == '\r';
        if (!q) return a.b_;
        QByteArray o = a.b_;
        o.replace("\"", "\"\"");
        return '"' + o + '"';
    }
    static QByteArray
    jslf(const val& a) {
        if (a.k_ == val::nul) return QByteArrayLiteral("null");
        if (a.k_ == val::raw) return a.b_;
        QByteArray o("\"");
        const auto* b = reinterpret_cast<const quint8*>(a.b_.constData());
        const qsizetype n = a.b_.size();
        auto hex = [&](quint32 u) { o += "\\u" + QByteArray::number(u, 16).rightJustified(4, '0'); };
        for (qsizetype i = 0; i < n; ++i) {
            const quint8 c = b[i];
            if (c == '"' || c == '\\') { o += '\\'; o += char(c); }
            else if (c == '\n') o += "\\n";
            else if (c == '\t') o += "\\t";
            else if (c == '\r') o += "\\r";
            else if (c < 0x20 || c == 0x7F) hex(c);
            else if (c == 0xC2 && i + 1 < n && b[i + 1] < 0xA0) { hex(b[i + 1]); ++i; }                       // C1
            else if (c == 0xE2 && i + 2 < n && b[i + 1] == 0x80 && (b[i + 2] == 0xA8 || b[i + 2] == 0xA9)) { hex(0x2000u + (b[i + 2] & 0x3F)); i += 2; }   // U+2028, U+2029
            else if (c == 0xEF && i + 2 < n && b[i + 1] == 0xBB && b[i + 2] == 0xBF) { hex(0xFEFF); i += 2; }   // a byte order mark
            else o += char(c);
        }
        return o + '"';
    }
    QIODevice&              o_;
    fmt                     f_;
    std::vector<QByteArray> c_;
    bool                    e_;
    std::vector<size_t>     p_;                           // --show's, by their places among all
};

// ---- a member's fields, one meaning for every table ----
using Zt = stratazip::Archiver;
inline QByteArray
knd(const Zt::mbr& m) {
    if (m.knd_ == Zt::mdir) return "directory";
    if (m.knd_ == Zt::mlnk) return "link";
    static const char* const s[5] = {"file", "pipe", "socket", "character device", "block device"};
    return m.spc_ <= 4 ? s[m.spc_] : "special";
}
inline bool fil(const Zt::mbr& m) { return m.knd_ == Zt::mfil && !m.spc_; }
inline val siz(const Zt::mbr& m) { return fil(m) ? num(m.siz_) : val(); }
inline val mod(const Zt::mbr& m) { return {val::str, QByteArray::number(m.mod_ & 07777, 8).rightJustified(4, '0')}; }
inline val mtm(const Zt::mbr& m) { return {val::str, tim(m.mtm_)}; }
inline val tgt(const Zt::mbr& m) { return m.knd_ == Zt::mlnk ? nam(m.lnk_) : val(); }
inline val
sha(const Zt::mbr& m, bool pnd = false) {                 // absent: not a file, not hashed (a folder's side of --diff), or a pending patch's
    if (!fil(m) || pnd) return {};
    bool h = m.siz_ == 0;
    for (const quint8 c : m.sha_) h = h || c;
    if (!h) return {};
    if (m.siz_ == 0) return {val::str, QByteArrayLiteral("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")};
    return {val::str, QByteArray(reinterpret_cast<const char*>(m.sha_.data()), 32).toHex()};
}

}  // namespace stratazip::tab

#endif
