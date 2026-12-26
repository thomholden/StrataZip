// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// format 11, the selection, --where: which versions of which paths, asked
// by where they are, when they were and what they hold. A row is a version of a path (Z::jvr: what it was, from one commit until
// just before another); a question is held against each, and answers yes, no or unknown: unknown is what the archive cannot
// say (what a compaction folded), never taken for no without a word.
//
//   whr   where: the questions, joined by & (both), ^ (one and not the other), | (either), ! (not) and parentheses
//   per   period: a stretch of the archive's time, by its commits or by the clock
//   tbl   table: the versions, each beside the one before it
//   sel   selection: a question read (cmp), then held to an archive (bnd), then asked of a row (ask)
//
// Signed.

#ifndef STRATAZIP_WHERE_H
#define STRATAZIP_WHERE_H

#include "stratazip.h"
#include "codes.h"
#include "table.h"

#include "platform.h"
#include <QByteArray>
#include <QDateTime>
#include <QRegularExpression>
#include <QString>
#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <vector>

namespace stratazip::whr {

using Z = stratazip::Archiver;
enum ans : quint8 { no = 0, yes = 1, unk = 2 };
inline ans yn(bool b) { return b ? yes : no; }

// ---- a pattern of paths ----
// * and ? stay within a name, ** crosses folders, [a-z] one of, [!a-z] none of. A pattern with no / is held against the name alone,
// as --exclude's is.
inline QRegularExpression
glb(const QString& p0) {
    const QString p = stratazip::plt::rgx(p0);                     // a name's bytes that are no UTF-8 (plt::dec), on both sides
    QString r = QStringLiteral("\\A(?:");
    for (int i = 0; i < p.size(); ++i) {
        const QChar c = p[i];
        if (c == '*') {
            if (i + 1 < p.size() && p[i + 1] == '*') { ++i; if (i + 1 < p.size() && p[i + 1] == '/') { ++i; r += QStringLiteral("(?:.*/)?"); } else r += QStringLiteral(".*"); }
            else r += QStringLiteral("[^/]*");
        }
        else if (c == '?') r += QStringLiteral("[^/]");
        else if (c == '[') {
            const int e = int(p.indexOf(']', i + (i + 1 < p.size() && p[i + 1] == '!' ? 3 : 2)));
            if (e < 0) { r += QStringLiteral("\\["); continue; }
            QString s = p.mid(i + 1, e - i - 1);
            const bool n = s.startsWith('!');
            if (n) s = s.mid(1);
            r += (n ? QStringLiteral("[^/") : QStringLiteral("[")) + s.replace('\\', QStringLiteral("\\\\")).replace('[', QStringLiteral("\\[")).replace('^', QStringLiteral("\\^")) + ']';
            i = e;
        }
        else r += QRegularExpression::escape(QString(c));
    }
    return QRegularExpression(r + QStringLiteral(")\\z"), QRegularExpression::DotMatchesEverythingOption);
}

// ---- the versions, each beside the one before it ----
struct tbl {
    const Z::idx&                 x;
    const std::vector<Z::jvr>&    v;                        // in path order, a path's by time (jrnvrs)
    std::map<quint64, Z::wtr>     wt;
    bool                          fld;                      // a compaction folded what came before the base
    qint64                        bst = 0;                  // when the base stood: made, or the last commit it folded; 0 not known
    std::vector<int>              ord;                      // the version's place among its path's (1 the oldest held)
    std::vector<long>             prv;                      // the version it took over from, where the path was there just before; -1
    std::map<long, Z::tld>        tld;                      // what each commit says of itself; -1 the base
    std::vector<bool>             gon, ren, cop, rev;       // it ended and nothing took over; it came as a renaming, a copy, a return

    static long end(const Z::jvr& a) { return a.til_ < 0 ? std::numeric_limits<long>::max() : a.til_; }
    bool was(size_t i) const { return fld && v[i].fro_ < 0; }   // its beginning is folded
    bool neu(size_t i) const { return prv[i] < 0; }

    tbl(const Z& z, QIODevice& in, const Z::idx& xx, const std::vector<Z::jvr>& vv) : x(xx), v(vv), fld(xx.prp_.gen_ > 0) {
        QString w;
        if (!z.wtrtbl(in, x, wt, w)) wt.clear();
        bst = x.prp_.tim_;
        tld = Z::tlds(x);
        if (fld) { Z::smy sm; bst = !x.bsm_.isEmpty() && Z::smyget(x.bsm_, sm) ? sm.lt_ : 0; }
        const size_t n = v.size();
        ord.assign(n, 1); prv.assign(n, -1); gon.assign(n, false); ren.assign(n, false); cop.assign(n, false); rev.assign(n, false);
        std::map<QByteArray, std::vector<size_t>> by;       // by content: files that hold something
        for (size_t i = 0; i < n; ++i) {
            const bool sm = i && v[i - 1].m_.pth_ == v[i].m_.pth_;
            if (sm) { ord[i] = ord[i - 1] + 1; if (v[i - 1].til_ >= 0 && v[i - 1].til_ == v[i].fro_) prv[i] = long(i) - 1; }
            gon[i] = v[i].til_ >= 0 && !(i + 1 < n && v[i + 1].m_.pth_ == v[i].m_.pth_ && v[i + 1].fro_ == v[i].til_);
            if (hash(i)) by[key(i)].push_back(i);
        }
        for (auto& [h, l] : by) {
            if (l.size() < 2) continue;
            std::set<long> out;                             // commits at which this content left a path for good
            for (size_t i : l) if (gon[i]) out.insert(v[i].til_);
            std::stable_sort(l.begin(), l.end(), [&](size_t a, size_t b) { return v[a].fro_ < v[b].fro_; });
            long mx = -2;                                   // how far the versions that began before this one reach
            for (size_t a = 0; a < l.size();) {
                size_t b = a;
                for (; b < l.size() && v[l[b]].fro_ == v[l[a]].fro_; ++b) {
                    const size_t i = l[b];
                    if (v[i].fro_ < 0 || !neu(i)) continue;
                    if (out.count(v[i].fro_)) ren[i] = true; else if (mx > v[i].fro_) cop[i] = true;
                }
                for (size_t k = a; k < b; ++k) mx = std::max(mx, end(v[l[k]]));
                a = b;
            }
            std::stable_sort(l.begin(), l.end());           // by path and time again: the same content twice at one path, another between
            for (size_t k = 1; k < l.size(); ++k)
                if (v[l[k]].m_.pth_ == v[l[k - 1]].m_.pth_ && l[k] != l[k - 1] + 1) rev[l[k]] = true;
        }
    }
    bool hash(size_t i) const { return !v[i].pnd_ && v[i].m_.knd_ == Z::mfil && !v[i].m_.spc_ && v[i].m_.siz_ > 0; }
    QByteArray key(size_t i) const { return QByteArray(reinterpret_cast<const char*>(v[i].m_.sha_.data()), 32); }
    QString wtr(quint64 w) const { const auto i = wt.find(w); return i == wt.end() || i->second.lbl_.isEmpty() ? QString::number(w) : QString::fromUtf8(i->second.lbl_); }
    // The last commit at or before t (-1 the base); -2 before the base stood.
    long at(qint64 t) const {
        long k = -1;
        while (size_t(k + 1) < x.cmt_.size() && x.cmt_[size_t(k + 1)].tim_ <= t) ++k;
        return k < 0 && bst && t < bst / 1000000000 * 1000000000 ? -2 : k;
    }
};

// ---- a stretch of time ----
struct per {
    bool   clk = false;                                     // by the clock: lo, hi are what was meant (hi not in it)
    qint64 lo = std::numeric_limits<qint64>::min(), hi = std::numeric_limits<qint64>::max();
    long   beg = -1;                                        // the commit whose tree stands at its start; -2 none yet
    long   fst = 0, lst = -1;                               // the commits in it (-1 the base), first to last
    bool   pre = false;                                     // some of it lies at or before the base
};

// One moment or a stretch named by one word: "now", "#12", "laptop:12", "@seconds", "2026", "2026-12", "2026-12-26", "2026-12-26T09:30".
struct mom { bool cmt = false; long k = -1; qint64 lo = 0, hi = 0; };
inline bool
momget(const QString& a, const tbl* t, mom& m, QString& why) {
    m = mom();
    const long n = t ? long(t->x.cmt_.size()) : 0;
    if (a == QLatin1String("now")) { m.cmt = true; m.k = n - 1; return true; }
    static const QRegularExpression num(QStringLiteral("\\A#(\\d{1,18})\\z")), nam(QStringLiteral("\\A(.+):(\\d{1,18})\\z")), sec(QStringLiteral("\\A@(\\d{1,10})(?:\\.(\\d{1,9}))?\\z")),
        yr(QStringLiteral("\\A(\\d{4})\\z")), mo(QStringLiteral("\\A(\\d{4})-(\\d\\d)\\z")), dy(QStringLiteral("\\A\\d{4}-\\d\\d-\\d\\d\\z")), hm(QStringLiteral("\\A\\d{4}-\\d\\d-\\d\\d[T ]\\d\\d:\\d\\d"));
    auto ns = [](const QDateTime& d) { return d.toMSecsSinceEpoch() * 1000000; };
    if (const auto r = num.match(a); r.hasMatch()) {
        m.cmt = true;
        const quint64 w = r.captured(1).toULongLong();
        if (!t || !w) return true;
        for (long k = 0; k < n; ++k) if (t->x.cmt_[size_t(k)].num_ == w) { m.k = k; return true; }
        why = stratazip::cod::cer("cmtmisrfs", QString("there is no commit #%1: the archive holds %2").arg(w).arg(n ? QString("commits #%1 to #%2").arg(t->x.cmt_.front().num_).arg(t->x.cmt_.back().num_) : QStringLiteral("only its base (no commits)")));
        return false;
    }
    if (const auto r = sec.match(a); r.hasMatch()) { m.lo = r.captured(1).toLongLong() * 1000000000 + r.captured(2).leftJustified(9, '0').toLongLong(); m.hi = m.lo + 1; return true; }
    QDate d;
    if (const auto r = yr.match(a); r.hasMatch()) d = QDate(r.captured(1).toInt(), 1, 1), m.hi = 12;
    else if (const auto q = mo.match(a); q.hasMatch()) d = QDate(q.captured(1).toInt(), q.captured(2).toInt(), 1), m.hi = 1;
    else if (dy.match(a).hasMatch()) d = QDate::fromString(a, Qt::ISODate), m.hi = 0;
    if (d.isValid()) { m.lo = ns(d.startOfDay()); m.hi = ns((m.hi ? d.addMonths(int(m.hi)) : d.addDays(1)).startOfDay()); return true; }
    if (hm.match(a).hasMatch()) {
        QString s = a;
        s[10] = 'T';
        const bool sc = s.mid(16, 1) == QLatin1String(":");
        qint64 fr = 0, un = sc ? qint64(1000000000) : qint64(60000000000);
        static const QRegularExpression frc(QStringLiteral("\\.(\\d{1,9})"));
        if (const auto f = frc.match(s); sc && f.hasMatch() && f.capturedStart() == 19) {   // to the nanosecond, as the tables give it
            fr = f.captured(1).leftJustified(9, '0').toLongLong();
            un = 1;
            for (int k = int(f.capturedLength(1)); k < 9; ++k) un *= 10;
            s.remove(19, f.capturedLength());
        }
        const QDateTime q = QDateTime::fromString(s, Qt::ISODate);
        if (q.isValid()) { m.lo = ns(q) + fr; m.hi = m.lo + un; return true; }
    }
    if (const auto r = nam.match(a); r.hasMatch() && !hm.match(a).hasMatch()) {
        m.cmt = true;
        if (!t) return true;
        const quint64 c = r.captured(2).toULongLong();
        auto is = [&](quint64 w) { return QString::number(w) == r.captured(1) || t->wtr(w) == r.captured(1); };
        if (t->x.bnc_ == c && is(t->x.bnw_)) return true;
        for (long k = 0; k < n; ++k) if (t->x.cmt_[size_t(k)].cnt_ == c && is(t->x.cmt_[size_t(k)].wtr_)) { m.k = k; return true; }
        why = stratazip::cod::cer("cmtmisrfs", "no commit is named " + a + ": --log lists them");
        return false;
    }
    why = stratazip::cod::cer("optvalusg", "not a time or a commit: " + a + " (2026, 2026-12, 2026-12-26, 2026-12-26T09:30, now, #12, or a commit's name)");
    return false;
}
// "a", "a..b" (b in it), "a..<b" (b not in it), "a..", "..b".
inline bool
perget(const QString& s, const tbl* t, per& p, QString& why) {
    p = per();
    const int d = int(s.indexOf(QLatin1String("..")));
    const bool rng = d >= 0, hlf = rng && s.mid(d + 2, 1) == QLatin1String("<");
    const QString a = rng ? s.left(d) : s, b = rng ? s.mid(d + (hlf ? 3 : 2)) : s;
    if ((a.isEmpty() && b.isEmpty()) || (hlf && b.isEmpty())) { why = stratazip::cod::cer("optvalusg", "a stretch of time is a..b, a.., ..b or a..<b: " + s); return false; }
    mom ma, mb;
    if (!a.isEmpty() && !momget(a, t, ma, why)) return false;
    if (!b.isEmpty() && !momget(b, t, mb, why)) return false;
    if (!t) return true;
    const long n = long(t->x.cmt_.size());
    p.clk = (a.isEmpty() || !ma.cmt) && (b.isEmpty() || !mb.cmt);
    if (a.isEmpty()) { p.beg = -2; p.fst = -1; p.pre = true; }
    else if (ma.cmt) { p.beg = p.fst = ma.k; p.pre = ma.k < 0; }
    else {
        p.lo = ma.lo;
        p.beg = t->at(ma.lo);
        p.fst = p.beg >= 0 && t->x.cmt_[size_t(p.beg)].tim_ == ma.lo ? p.beg : p.beg == -1 && t->bst && t->bst >= ma.lo ? -1 : p.beg + 1;
        if (p.beg == -2) p.fst = -1;
        p.pre = !t->bst || ma.lo <= t->bst;
    }
    if (b.isEmpty()) p.lst = n - 1;
    else if (mb.cmt) p.lst = hlf ? mb.k - 1 : mb.k;
    else { p.hi = hlf ? mb.lo : mb.hi; p.lst = t->at(p.hi - 1); }
    if (rng && !a.isEmpty() && !b.isEmpty() && ma.cmt == mb.cmt && (ma.cmt ? mb.k < ma.k : mb.lo < ma.lo)) { why = stratazip::cod::cer("optvalusg", "ends before it begins: " + s); return false; }
    return true;
}

// ---- a question ----
struct lef {                                                // one predicate
    QString                                    nam, op, val;   // as it was written: size > 1M
    int                                        at = 0;         // where, for what is said of it
    std::function<ans(const tbl&, size_t)>     f;
};
struct prd { const char* nam_; const char* frm_; const char* txt_; };
inline constexpr prd prds[] = {
    {"path",     "path:<glob>",        "where: the path, or with no / in it the name (* ? [..] within a name, ** across folders)"},
    {"under",    "under:<folder>",     "that folder and all in it"},
    {"depth",    "depth<=2",           "how many names the path has"},
    {"at",       "at:<time>",          "when: there at that time"},
    {"during",   "during:<a..b>",      "there at any time of it"},
    {"changed",  "changed:<a..b>",     "became what it is then (new, or its content, mode, time or owner changed)"},
    {"new",      "new[:<a..b>]",       "the path was not there just before"},
    {"gone",     "gone[:<a..b>]",      "deleted then"},
    {"modified", "modified:<a..b>",    "by the file's own time"},
    {"version",  "version:3",          "its place among the path's versions held (1 the oldest)"},
    {"writer",   "writer:<glob>",      "committed there"},
    {"author",   "author:<glob>",      "who answers for the commit (--author)"},
    {"agent",    "agent:<glob>",       "the software that made it (--agent)"},
    {"note",     "note:<words>",       "the commit's note holds them, in any case"},
    {"kind",     "kind:file (or folder, link, pipe, socket, device)", "what it is"},
    {"size",     "size>1M",            "a file's bytes (K M G T, of 1024)"},
    {"hash",     "hash:<hex>",         "its SHA-256 begins so"},
    {"same-as",  "same-as:<path>",     "the content some version of that path had"},
    {"grew",     "grew[>50% | >1M]",   "longer than the version before it"},
    {"shrank",   "shrank[>50% | >1M]", "shorter"},
    {"renamed",  "renamed",            "came as its content left another path, in one commit"},
    {"copied",   "copied",             "came with a content another path had and kept"},
    {"reverted", "reverted",           "has again a content the path had before"},
    {"lock",     "lock:<glob>",        "under that lock (given its key)"},
};

inline bool
sizget(const QString& s, double& v) {
    static const QRegularExpression r(QStringLiteral("\\A(\\d+(?:\\.\\d+)?)([kKmMgGtT]?)(?:i?[bB])?\\z"));
    const auto m = r.match(s);
    if (!m.hasMatch()) return false;
    v = m.captured(1).toDouble();
    for (int k = int(QStringLiteral(" kmgt").indexOf(m.captured(2).isEmpty() ? QChar(' ') : m.captured(2)[0].toLower())); k > 0; --k) v *= 1024;
    return true;
}
template <class T> bool cmpr(const T& a, const QString& op, const T& b) {
    return op == QLatin1String(">") ? a > b : op == QLatin1String(">=") ? a >= b : op == QLatin1String("<") ? a < b : op == QLatin1String("<=") ? a <= b : op == QLatin1String("!=") ? a != b : a == b;
}

class sel {
public:
    bool empty() const { return cod_.empty(); }
    // The words of it read: true, or why not (a code in it).
    bool
    cmp(const QString& s, QString& why) {
        s_ = s; i_ = 0; cod_.clear(); lef_.clear(); why_.clear(); dep_ = 0;
        if (alt() && (spc(), i_ < s_.size())) bad(s_[i_] == ')' ? "a ) with no ( before it" : "two questions side by side: & asks for both, | for either, ^ for one and not the other");
        if (why_.isEmpty()) for (lef& l : lef_) if (!lefmak(l, nullptr)) break;
        why = why_;
        return why_.isEmpty();
    }
    // Held to an archive: its commits and times found in it.
    bool bnd(const tbl& t, QString& why) { why_.clear(); for (lef& l : lef_) if (!lefmak(l, &t)) break; why = why_; return why_.isEmpty(); }
    ans
    ask(const tbl& t, size_t i) const {
        std::vector<ans> k;
        for (const int c : cod_) {
            if (c >= 0) { k.push_back(lef_[size_t(c)].f(t, i)); continue; }
            if (c == nt) { k.back() = k.back() == unk ? unk : yn(k.back() == no); continue; }
            const ans b = k.back(); k.pop_back();
            ans& a = k.back();
            if (c == an) a = a == no || b == no ? no : a == unk || b == unk ? unk : yes;
            else if (c == or_) a = a == yes || b == yes ? yes : a == unk || b == unk ? unk : no;
            else a = a == unk || b == unk ? unk : yn(a != b);
        }
        return k.empty() ? yes : k.back();
    }

private:
    enum : int { an = -1, xr = -2, or_ = -3, nt = -4 };
    QString s_, why_;
    int i_ = 0, dep_ = 0;
    std::vector<int> cod_;                                  // the leaves by place, the joins after what they join
    std::vector<lef> lef_;

    bool bad(const QString& t, int at = -1) { if (why_.isEmpty()) why_ = stratazip::cod::cer("optvalusg", QString("--where: %1, at character %2 of: %3").arg(t).arg((at < 0 ? i_ : at) + 1).arg(s_)); return false; }
    void spc() { while (i_ < s_.size() && s_[i_].isSpace()) ++i_; }
    bool alt() { return bin('|', or_, &sel::dif); }
    bool dif() { return bin('^', xr, &sel::con); }
    bool con() { return bin('&', an, &sel::one); }
    bool
    bin(char c, int op, bool (sel::*nxt)()) {
        if (!(this->*nxt)()) return false;
        for (spc(); i_ < s_.size() && s_[i_] == c; spc()) {
            ++i_;
            if (i_ < s_.size() && s_[i_] == c) ++i_;        // && and || as they are typed elsewhere
            if (!(this->*nxt)()) return false;
            cod_.push_back(op);
        }
        return true;
    }
    bool
    one() {
        spc();
        if (i_ >= s_.size()) return bad(s_.trimmed().isEmpty() ? "nothing is asked" : "it ends where a question should come");
        if (s_[i_] == '!') { ++i_; if (++dep_ > 200) return bad("too deep"); if (!one()) return false; --dep_; cod_.push_back(nt); return true; }
        if (s_[i_] == '(') {
            const int b = i_++;
            if (++dep_ > 200) return bad("too deep");
            if (!alt()) return false;
            spc();
            if (i_ >= s_.size() || s_[i_] != ')') return bad("a ( that is not closed", b);
            ++i_; --dep_;
            return true;
        }
        lef l;
        l.at = i_;
        while (i_ < s_.size() && (s_[i_].isLetterOrNumber() || s_[i_] == '-' || s_[i_] == '_')) l.nam += s_[i_++];
        if (l.nam.isEmpty()) return bad(QString("a question begins with its name, not with %1").arg(s_[i_]));
        if (i_ < s_.size() && QStringLiteral(":<>=!").contains(s_[i_])) {
            l.op = s_[i_++];
            if (l.op != QLatin1String(":") && i_ < s_.size() && s_[i_] == '=') l.op += s_[i_++];
            if (l.op == QLatin1String("!")) return bad("! goes before a question; not equal is !=");
            if (l.op == QLatin1String("==") || l.op == QLatin1String("=")) l.op = ':';
            bool any = false;
            while (i_ < s_.size() && !s_[i_].isSpace() && !QStringLiteral("()&|^").contains(s_[i_])) {
                any = true;
                if (s_[i_] != '"') { l.val += s_[i_++]; continue; }
                const int b = i_++;
                while (i_ < s_.size() && s_[i_] != '"') { if (s_[i_] == '\\' && i_ + 1 < s_.size() && (s_[i_ + 1] == '"' || s_[i_ + 1] == '\\')) ++i_; l.val += s_[i_++]; }
                if (i_ >= s_.size()) return bad("a \" that is not closed", b);
                ++i_;
            }
            if (!any) return bad(l.nam + l.op + " has nothing after it");
        }
        cod_.push_back(int(lef_.size()));
        lef_.push_back(std::move(l));
        return true;
    }

    // What a leaf asks. t null: its words alone are checked.
    bool
    lefmak(lef& l, const tbl* t) {
        const QString n = l.nam, v = l.val, op = l.op, w = n + op + v;
        const prd* p = nullptr;
        for (const prd& q : prds) if (n == QLatin1String(q.nam_)) p = &q;
        if (!p) { QStringList a; for (const prd& q : prds) a << q.nam_; return bad("no question is called " + n + " (" + a.join(' ') + ")", l.at); }
        auto form = [&]() { return bad(QString("%1 is asked as %2").arg(n, QString::fromLatin1(p->frm_)), l.at); };
        auto prob = [&](const QString& e) { if (why_.isEmpty()) { QString m = e; const char* c = stratazip::cod::cut(m); why_ = stratazip::cod::cer(c ? c : "optvalusg", "--where: " + n + ": " + m); } return false; };
        const bool eq = op == QLatin1String(":");
        const bool isr = p->nam_ == QLatin1String("at") || n == "during" || n == "changed" || n == "new" || n == "gone" || n == "modified";
        if (isr) {
            const bool bare = op.isEmpty();
            if (bare ? n != "new" && n != "gone" : !eq) return form();
            per r;
            QString e;
            if (!bare && !perget(v, t, r, e)) return prob(e);
            if (n == "at" && v.contains(QLatin1String(".."))) return bad("at is one time; a stretch is during:" + v, l.at);
            if (n == "modified" && t && !r.clk) return bad("modified is by the file's own time: a time, not a commit", l.at);
            if (n == "at") {                                // a day, a month: at its end, as --at takes them
                const long k = r.lst;
                l.f = [k](const tbl& b, size_t i) { return yn(b.v[i].fro_ <= k && k < tbl::end(b.v[i])); };
            }
            else if (n == "during") l.f = [r](const tbl& b, size_t i) {
                const Z::jvr& a = b.v[i];
                return yn((r.beg >= -1 && a.fro_ <= r.beg && r.beg < tbl::end(a)) || (a.fro_ >= r.fst && a.fro_ <= r.lst));
            };
            else if (n == "modified") l.f = [r](const tbl& b, size_t i) { const qint64 m = b.v[i].m_.mtm_; return yn(m >= r.lo && m < r.hi); };
            else if (n == "gone") l.f = [r, bare](const tbl& b, size_t i) { return yn(b.gon[i] && (bare || (b.v[i].til_ >= r.fst && b.v[i].til_ <= r.lst))); };
            else {
                const bool nw = n == "new";
                l.f = [r, bare, nw](const tbl& b, size_t i) {
                    if (b.was(i)) return bare || r.pre ? unk : no;   // it stood in the base a compaction made: since when, it does not say
                    if (nw && !b.neu(i)) return no;
                    return yn(bare || (b.v[i].fro_ >= r.fst && b.v[i].fro_ <= r.lst));
                };
            }
            return true;
        }
        if (n == "author" || n == "agent" || n == "note") {
            if (!eq) return form();
            const QRegularExpression g = glb(v);
            if (!g.isValid()) return bad("not a pattern: " + v, l.at);
            const int c = n == "author" ? 0 : n == "agent" ? 1 : 2;
            l.f = [g, c, v](const tbl& b, size_t i) {
                const auto s = b.tld.find(b.v[i].fro_);
                if (b.was(i)) return unk;                   // what the base says is of the compaction, not of what it folded
                if (s == b.tld.end()) return no;
                const QString t = QString::fromUtf8(c == 0 ? s->second.aut_ : c == 1 ? s->second.agt_ : s->second.not_);
                return yn(!t.isEmpty() && (c == 2 ? t.contains(v, Qt::CaseInsensitive) : g.match(t).hasMatch()));
            };
            return true;
        }
        if (n == "path" || n == "writer" || n == "lock") {
            if (!eq) return form();
            const QRegularExpression g = glb(v);
            if (!g.isValid()) return bad("not a pattern: " + v, l.at);
            const bool nm = !v.contains('/');
            if (n == "path") l.f = [g, nm](const tbl& b, size_t i) {
                const QByteArray& q = b.v[i].m_.pth_;
                return yn(g.match(stratazip::plt::rgx(stratazip::plt::dec(nm ? q.mid(q.lastIndexOf('/') + 1) : q))).hasMatch());
            };
            else if (n == "writer") l.f = [g](const tbl& b, size_t i) {
                const long k = b.v[i].fro_;
                if (k < 0 && (b.was(i) || !b.x.bnw_)) return unk;     // an archive does not say who made it
                const quint64 c = k < 0 ? b.x.bnw_ : b.x.cmt_[size_t(k)].wtr_;
                return yn(g.match(b.wtr(c)).hasMatch() || g.match(QString::number(c)).hasMatch());
            };
            else l.f = [g](const tbl& b, size_t i) { const int k = b.v[i].lck_; return yn(k >= 0 && g.match(QString::fromUtf8(b.x.lks_[size_t(k)].nam_)).hasMatch()); };
            return true;
        }
        if (n == "under") {
            if (!eq) return form();
            QByteArray d = v.toUtf8();
            while (d.endsWith('/')) d.chop(1);
            while (d.startsWith("./")) d = d.mid(2);
            if (d.isEmpty()) return form();
            l.f = [d](const tbl& b, size_t i) { const QByteArray& q = b.v[i].m_.pth_; return yn(q == d || (q.startsWith(d) && q.size() > d.size() && q[d.size()] == '/')); };
            return true;
        }
        if (n == "depth" || n == "version") {
            bool k = false;
            const int c = v.toInt(&k);
            if (op.isEmpty() || !k) return form();
            const bool dp = n == "depth";
            l.f = [op, c, dp](const tbl& b, size_t i) { return yn(cmpr(dp ? int(b.v[i].m_.pth_.count('/')) + 1 : b.ord[i], op, c)); };
            return true;
        }
        if (n == "size") {
            double a = 0, c = 0;
            const int d = int(v.indexOf(QLatin1String("..")));
            if (eq && d >= 0) {
                const bool h = v.mid(d + 2, 1) == QLatin1String("<");
                const QString x = v.left(d), y = v.mid(d + (h ? 3 : 2));
                c = std::numeric_limits<double>::infinity();
                if ((x.isEmpty() && y.isEmpty()) || (!x.isEmpty() && !sizget(x, a)) || (!y.isEmpty() && !sizget(y, c))) return form();
                l.f = [a, c, h](const tbl& b, size_t i) { const double s = double(b.v[i].m_.siz_); return yn(stratazip::tab::fil(b.v[i].m_) && s >= a && (h ? s < c : s <= c)); };
                return true;
            }
            if (op.isEmpty() || !sizget(v, a)) return form();
            l.f = [op, a](const tbl& b, size_t i) { return yn(stratazip::tab::fil(b.v[i].m_) && cmpr(double(b.v[i].m_.siz_), op, std::floor(a))); };
            return true;
        }
        if (n == "grew" || n == "shrank") {
            const double sg = n == "grew" ? 1 : -1;
            double a = 0;
            const bool pc = v.endsWith('%');
            bool k = true;
            if (!op.isEmpty() && (pc ? (a = v.chopped(1).toDouble(&k), !k) : !sizget(v, a))) return form();
            if (!op.isEmpty() && op != ">" && op != ">=") return form();
            l.f = [sg, a, pc, op](const tbl& b, size_t i) {
                if (b.was(i)) return stratazip::tab::fil(b.v[i].m_) ? unk : no;
                if (b.prv[i] < 0 || !stratazip::tab::fil(b.v[i].m_) || !stratazip::tab::fil(b.v[size_t(b.prv[i])].m_)) return no;
                const double o = double(b.v[size_t(b.prv[i])].m_.siz_), g = (double(b.v[i].m_.siz_) - o) * sg;
                return yn(g > 0 && (op.isEmpty() || cmpr(pc ? g * 100 : g, op, pc ? a * o : a)));
            };
            return true;
        }
        if (n == "renamed" || n == "copied" || n == "reverted") {
            if (!op.isEmpty()) return form();
            const int c = n == "renamed" ? 0 : n == "copied" ? 1 : 2;
            l.f = [c](const tbl& b, size_t i) { return b.was(i) && b.hash(i) ? unk : yn(c == 0 ? b.ren[i] : c == 1 ? b.cop[i] : b.rev[i]); };
            return true;
        }
        if (n == "kind") {
            static const std::map<QString, int> ks = {{"file", 0}, {"folder", 1}, {"directory", 1}, {"link", 2}, {"pipe", 3}, {"socket", 4}, {"device", 5}};
            const auto f = ks.find(v);
            if (!eq || f == ks.end()) return form();
            const int c = f->second;
            l.f = [c](const tbl& b, size_t i) {
                const Z::mbr& m = b.v[i].m_;
                return yn(c == (m.knd_ == Z::mdir ? 1 : m.knd_ == Z::mlnk ? 2 : !m.spc_ ? 0 : m.spc_ == 1 ? 3 : m.spc_ == 2 ? 4 : 5));
            };
            return true;
        }
        if (n == "hash") {
            static const QRegularExpression hx(QStringLiteral("\\A[0-9a-fA-F]{4,64}\\z"));
            if (!eq || !hx.match(v).hasMatch()) return bad("hash takes the first of a SHA-256's digits, four at least", l.at);
            const QByteArray h = v.toLower().toLatin1();
            l.f = [h](const tbl& b, size_t i) { return b.v[i].pnd_ ? unk : yn(stratazip::tab::fil(b.v[i].m_) && b.key(i).toHex().startsWith(h)); };
            return true;
        }
        // same-as: some version of that path had this content
        if (!eq) return form();
        std::set<QByteArray> h;
        if (t) {
            const QByteArray q = stratazip::plt::enc(v);
            bool any = false;
            for (size_t i = 0; i < t->v.size(); ++i) if (t->v[i].m_.pth_ == q) { any = true; if (t->hash(i)) h.insert(t->key(i)); }
            if (!any) return prob(stratazip::cod::cer("mbrmisfal", "no version of " + v + " in the archive"));
        }
        l.f = [h](const tbl& b, size_t i) { return yn(b.hash(i) && h.count(b.key(i))); };
        return true;
    }
};

} // namespace stratazip::whr

#endif // STRATAZIP_WHERE_H
