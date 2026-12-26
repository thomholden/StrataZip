// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// format 11, the machine's memory: for each folder this machine syncs with an
// archive, which archive that is and how far it had come. Kept outside the archive, in $XDG_STATE_HOME/stratazip
// (~/.local/state/stratazip; a Mac's ~/Library/Application Support/StrataZip); STRATAZIP_STATE moves it, and
// STRATAZIP_STATE=off keeps none. A record is a hint, never a source of bytes: one that does not read is as if it were not there.
//
//   stt   state: the memory's folder and its records
//   prg   pairing: a folder and the archive it syncs with; or an archive alone (its place: how far the writers of this machine
//         took it, at that path), for the writers that have no folder (a mount, --seal, --sign ...) and the readers
//   rel   relation: how what is seen stands to what is kept, by each writer's count: the same, further, behind, or apart
//
// Signed.

#ifndef STRATAZIP_STATE_H
#define STRATAZIP_STATE_H

#include "stratazip.h"
#include "platform.h"
#include "testswitch.h"

#include <QByteArray>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QString>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <vector>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace stratazip::stt {

using Z = stratazip::Archiver;

// Each writer's highest count, by the writer's own id (16 bytes): what a compaction keeps, and only grows.
using cnts = std::map<QByteArray, quint64>;

struct prg {
    QByteArray  dir;                                        // the folder's path, the archive's (or a far one's url)
    QByteArray  arc;
    QByteArray  id;                                         // the archive's id, or its base's where it has none of its own
    quint64     gen = 0, cmt = 0;                           // compactions; commits since
    QByteArray  tip;                                        // where it ended (S::wid::tip_)
    cnts        cnt;
    qint64      tim = 0;                                    // when this was written, ns
    qint64      ctm = 0;                                    // a file changed at or after this is read, whatever its size and time say (opt::cts_)
    quint64     ino = 0;                                    // the folder's own number and birth: another folder at its path is none it knew
    qint64      btm = 0;
    QByteArray  err;                                        // why the last run did nothing ("" it went well): its code and words
    qint64      ert = 0;                                    //   when
    QByteArray  mch;                                        // the machine it was written on (a hash of its id): a home two machines share holds a record of each
    QByteArray  nte;                                        // a place: the older state a reader was told of (once)
};

// How seen stands to kept: 0 the same, 1 further (every count reached), -1 behind (none past, some not reached), 2 apart (some of each:
// written elsewhere since, without the last commits made here).
inline int rel(const cnts& seen, const cnts& kept) {
    bool up = false, dn = false;
    for (const auto& [w, n] : seen) { const auto k = kept.find(w); if (k == kept.end() ? n > 0 : n > k->second) up = true; }
    for (const auto& [w, n] : kept) { const auto s = seen.find(w); if (s == seen.end() ? n > 0 : s->second < n) dn = true; }
    return up && dn ? 2 : up ? 1 : dn ? -1 : 0;
}

// The memory's folder, "" for none. A self-test's session keeps none unless it says where.
inline QString dir() {
    if (qEnvironmentVariableIsSet("STRATAZIP_STATE")) {
        const QString d = qEnvironmentVariable("STRATAZIP_STATE");
        return d.isEmpty() || d == QLatin1String("off") ? QString() : QDir::cleanPath(stratazip::plt::abp(d));
    }
    return stratazip::tst::ses() ? QString() : stratazip::plt::statedir();
}

inline QByteArray pth(const QString& p) { return p.startsWith(QLatin1String("ssh://")) ? p.toUtf8() : stratazip::plt::enc(QDir::cleanPath(stratazip::plt::abp(p))); }
inline QByteArray sha16(const QByteArray& k) {
    const auto h = stratazip::cryprm::sha256(reinterpret_cast<const quint8*>(k.constData()), size_t(k.size()));
    return QByteArray(reinterpret_cast<const char*>(h.data()), 16);
}
inline const QByteArray& mach() { static const QByteArray m = sha16("stratazip state " + stratazip::tst::env("STRATAZIP_WRITER") + stratazip::plt::machid()); return m; }
inline QString fil(const QByteArray& d, const QByteArray& a) {       // d "": the archive's place
    const QByteArray k = mach() + d + '\0' + a;
    return dir() + (d.isEmpty() ? "/places/" : "/pairs/") + QString::fromLatin1(sha16(k).toHex());
}

namespace dtl {
inline void u64(QByteArray& o, quint64 v) { for (int i = 0; i < 8; ++i) o.append(char(v >> (8 * i))); }
inline quint64 g64(const QByteArray& b, qsizetype at = 0) { quint64 v = 0; for (int i = 0; i < 8 && at + i < b.size(); ++i) v |= quint64(quint8(b[at + i])) << (8 * i); return v; }
inline void fld(QByteArray& o, quint8 t, const QByteArray& v) { o.append(char(t)); QByteArray l; u64(l, quint64(v.size())); o.append(l.left(4)); o.append(v); }
inline QByteArray n64(quint64 v) { QByteArray b; u64(b, v); return b; }
}

// "STZM", a version (1), fields (a tag, a length in 4 bytes, the value), and the CRC-32 of all before it. A tag not known is passed over.
inline QByteArray enc(const prg& p) {
    using namespace dtl;
    QByteArray o("STZM\x01", 5), c;
    fld(o, 1, p.dir); fld(o, 2, p.arc); fld(o, 3, p.id); fld(o, 4, n64(p.gen)); fld(o, 5, n64(p.cmt)); fld(o, 6, p.tip);
    for (const auto& [w, n] : p.cnt) { c += w.leftJustified(16, '\0', true); u64(c, n); }
    fld(o, 7, c); fld(o, 8, n64(quint64(p.tim))); fld(o, 9, n64(quint64(p.ctm))); fld(o, 10, n64(p.ino)); fld(o, 11, n64(quint64(p.btm)));
    if (!p.err.isEmpty()) { fld(o, 12, p.err); fld(o, 13, n64(quint64(p.ert))); }
    if (!p.nte.isEmpty()) fld(o, 14, p.nte);
    fld(o, 15, mach());
    QByteArray r; u64(r, stratazip::Archiver::crcclc(reinterpret_cast<const quint8*>(o.constData()), size_t(o.size())));
    return o + r.left(4);
}
inline bool dec(const QByteArray& b, prg& p) {
    using namespace dtl;
    p = prg();
    if (b.size() < 9 || b.size() > (1 << 20) || !b.startsWith(QByteArray("STZM\x01", 5))) return false;
    const qsizetype e = b.size() - 4;
    if (quint32(g64(b.mid(e))) != stratazip::Archiver::crcclc(reinterpret_cast<const quint8*>(b.constData()), size_t(e))) return false;
    for (qsizetype at = 5; at < e;) {
        if (at + 5 > e) return false;
        const quint8 t = quint8(b[at]);
        const qsizetype n = qsizetype(quint32(g64(b.mid(at + 1, 4))));
        if (n > e - at - 5) return false;
        const QByteArray v = b.mid(at + 5, n);
        at += 5 + n;
        switch (t) {
            case 1: p.dir = v; break; case 2: p.arc = v; break; case 3: p.id = v; break;
            case 4: p.gen = g64(v); break; case 5: p.cmt = g64(v); break; case 6: p.tip = v; break;
            case 7: if (n % 24) return false; for (qsizetype i = 0; i < n; i += 24) p.cnt[v.mid(i, 16)] = g64(v, i + 16); break;
            case 8: p.tim = qint64(g64(v)); break; case 9: p.ctm = qint64(g64(v)); break; case 10: p.ino = g64(v); break; case 11: p.btm = qint64(g64(v)); break; case 12: p.err = v; break; case 13: p.ert = qint64(g64(v)); break; case 14: p.nte = v; break; case 15: p.mch = v; break;
            default: break;
        }
    }
    return !p.arc.isEmpty() && !p.id.isEmpty();
}

inline bool read(const QString& f, prg& p) {
    QFile q(f);
    return stratazip::plt::opn(q, QIODevice::ReadOnly) && q.size() <= (1 << 20) && dec(q.readAll(), p);
}
inline bool get(const QString& d, const QString& a, prg& p) {
    if (dir().isEmpty()) return false;
    const QByteArray db = pth(d), ab = pth(a);
    return read(fil(db, ab), p) && p.dir == db && p.arc == ab;
}
// Written beside and renamed, for its user alone. False with why where the memory cannot be written.
inline bool putf(const QString& f, const prg& p, QString& why) {
    if (dir().isEmpty()) return true;
#ifdef Q_OS_UNIX
    const QByteArray ds = stratazip::plt::enc(stratazip::plt::abd(f));
    if (!stratazip::plt::xst(stratazip::plt::abd(f))) { const mode_t m = ::umask(077); stratazip::plt::mkp(stratazip::plt::abd(f)); ::umask(m); }
    // A new record: those of what is long gone (its folder and its archive both, not written for half a year) go first.
    if (const QFileInfo fi(stratazip::plt::abp(f)); !fi.exists())
        for (const QFileInfo& i : QDir(fi.absolutePath()).entryInfoList(QDir::Files)) {
            if (i.lastModified().daysTo(QDateTime::currentDateTime()) < 180) continue;
            prg q;
            if (!read(i.absoluteFilePath(), q) || ((q.dir.isEmpty() || !stratazip::plt::xst(stratazip::plt::dec(q.dir))) && !stratazip::plt::xst(stratazip::plt::dec(q.arc)) && !q.arc.startsWith("ssh://"))) stratazip::plt::rmv(i.absoluteFilePath());
        }
    const QByteArray t = stratazip::plt::enc(f) + "." + QByteArray::number(qint64(::getpid())), b = enc(p);
    const int fd = ::open(t.constData(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    bool ok = fd >= 0 && ::write(fd, b.constData(), size_t(b.size())) == ssize_t(b.size());
    int en = errno;
    if (fd >= 0) ::close(fd);
    if (ok && ::rename(t.constData(), stratazip::plt::enc(f).constData()) != 0) { ok = false; en = errno; }
    if (!ok) { ::unlink(t.constData()); why = stratazip::plt::abd(f) + ": " + QString::fromLocal8Bit(std::strerror(en)); }
    return ok;
#else
    Q_UNUSED(f); Q_UNUSED(p); Q_UNUSED(why);
    return true;
#endif
}
inline bool put(const prg& p, QString& why) { return putf(fil(p.dir, p.arc), p, why); }
// goal 4: when an archive was last found whole (tim), and what the last check found since (err, ert): --verify-every
inline QString vfyfil(const QByteArray& a) { return dir() + "/checks/" + QString::fromLatin1(sha16(mach() + a).toHex()); }
inline bool vfyget(const QByteArray& a, prg& p) { return !dir().isEmpty() && read(vfyfil(a), p) && p.arc == a; }
// Whether damage that can be mended whole is mended as it is found, on this machine: said once, at a question, and kept.
inline QString autfil() { return dir() + "/auto-repair-" + QString::fromLatin1(mach().toHex().left(16)); }
inline bool autget() { return !dir().isEmpty() && stratazip::plt::xst(autfil()); }
inline bool autput(bool on) {
    if (dir().isEmpty()) return false;
    if (!on) return stratazip::plt::rmv(autfil());
    stratazip::plt::mkp(dir());
    QFile f(autfil());
    return stratazip::plt::opn(f, QIODevice::WriteOnly) && f.write("always\n") == 7 && f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}
inline void vfyput(const QByteArray& a, const QByteArray& err) {
    prg p;
    QString w;
    vfyget(a, p);
    p.arc = a; p.id = "V"; p.err = err;
    (err.isEmpty() ? p.tim : p.ert) = QDateTime::currentMSecsSinceEpoch() * 1000000;
    putf(vfyfil(a), p, w);
}
// ---- an archive's place ----
// Each writer's highest count in the archive's first n commits, by the writer's id. Empty where the archive names none (made by 1.2).
inline cnts cntof(QIODevice& in, const Z::idx& x, size_t n = size_t(-1)) {
    cnts o;
    if (!x.nam()) return o;
    static const Z z;
    std::map<quint64, Z::wtr> tb;
    QString why;
    if (!z.wtrtbl(in, x, tb, why)) return o;
    std::map<quint64, quint64> hw;
    for (const auto& [k, t] : tb) hw[k] = t.hwm_;
    if (x.bnw_) hw[x.bnw_] = std::max(hw[x.bnw_], x.bnc_);
    for (size_t i = 0; i < x.cmt_.size() && i < n; ++i) if (const Z::jcmt& c = x.cmt_[i]; c.wtr_) hw[c.wtr_] = std::max(hw[c.wtr_], c.cnt_);
    for (const auto& [k, v] : hw) if (const auto t = tb.find(k); v && t != tb.end()) o[QByteArray(reinterpret_cast<const char*>(t->second.id_.data()), 16)] = v;
    return o;
}
inline QString day(qint64 ns) { return QDateTime::fromMSecsSinceEpoch(ns / 1000000).toString(QStringLiteral("yyyy-MM-dd HH:mm")); }
inline bool& acc() { static bool v = false; return v; }                      // --accept-older, --new: an older copy is gone on from
inline std::function<void(const QString&, qint64, quint64)>& cutn() { static std::function<void(const QString&, qint64, quint64)> f; return f; }   // a writer cut a torn tail: the archive, its bytes, the last commit
// Why an archive ends sooner than it did: bytes past its last commit that none accounts for are its newest commits, damaged; none, an older copy.
inline QString wold(qint64 siz, const Z::idx& x) {
    return siz > x.end_ ? QString("Its end is damaged: %1 bytes there no commit accounts for (--repair <archive> <copy> --with a copy of it gives back what they were)").arg(siz - x.end_)
                        : QStringLiteral("An older copy of it was put in its place");
}
inline std::function<void(const QString&)>& say() { static std::function<void(const QString&)> f; return f; }   // a reader told of one
inline std::set<QString>& wrt() { static std::set<QString> s; return s; }    // the archives this run wrote to (by the command's own thread)
inline QByteArray plcid(const Z::idx& x) { return x.prp_.hid_ ? "I" + QByteArray(reinterpret_cast<const char*>(x.prp_.id_.data()), 16) : QByteArray(); }
inline QByteArray plctp(const Z::idx& x) { return x.cmt_.empty() ? QByteArray() : QByteArray(reinterpret_cast<const char*>(x.cmt_.back().sha_.data()), 32); }
inline prg plcof(const QString& a, QIODevice& in, const Z::idx& x) {
    prg p;
    p.arc = pth(a); p.id = plcid(x); p.gen = x.prp_.gen_; p.cmt = x.cmt_.size(); p.tip = plctp(x); p.cnt = cntof(in, x);
    p.tim = QDateTime::currentMSecsSinceEpoch() * 1000000;
    return p;
}
// An archive just indexed, against its place: "" as it was, further, another one, or none kept; else what to say of it: it went back.
// Further (another machine's commits), the place moves on. An archive with no id of its own has no place.
inline QString plcchk(const QString& a, QIODevice& in, const Z::idx& x) {
    if (dir().isEmpty() || !x.prp_.hid_ || x.dmg_) return {};   // commits out of reach past damage: it did not go back, and --repair may give them back
    prg p;
    const QString f = fil(QByteArray(), pth(a));
    if (!read(f, p) || p.arc != pth(a) || p.id != plcid(x) || (p.gen == x.prp_.gen_ && p.cmt == x.cmt_.size() && p.tip == plctp(x))) return {};
    const cnts c = p.cnt.empty() ? cnts() : cntof(in, x);
    const int r = !c.empty() ? rel(c, p.cnt) : x.prp_.gen_ < p.gen || (x.prp_.gen_ == p.gen && x.cmt_.size() < p.cmt) ? -1 : 1;
    QString w;
    if (r >= 0) { if (r || x.prp_.gen_ > p.gen || x.cmt_.size() > p.cmt) put(plcof(a, in, x), w); return {}; }   // (compacted: so that the next open need not count again)
    const QString t = QString("%1 went back: it had come to commit #%2 on %3, and %4. %5").arg(a).arg(p.cmt).arg(day(p.tim))
        .arg(x.prp_.gen_ < p.gen ? QString("is as it was before %1 compaction(s), at commit #%2").arg(p.gen - x.prp_.gen_).arg(x.cmt_.size()) : QString("ends at #%1").arg(x.cmt_.size()), wold(in.size(), x));
    const QByteArray n = dtl::n64(x.prp_.gen_) + dtl::n64(x.cmt_.size());
    if (say() && p.nte != n) { say()(t); p.nte = n; put(p, w); }
    return t;
}
inline void plcput(const QString& a) {
    QFile f(a);
    Z::idx x;
    static const Z z;
    QString w;
    if (dir().isEmpty() || !stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !z.idxopn(f, x).oky_ || !x.prp_.hid_ || x.dmg_) return;
    put(plcof(a, f, x), w);
}

// Every pairing kept, for --status.
inline std::vector<prg> all() {
    std::vector<prg> v;
    if (dir().isEmpty()) return v;
    for (const QFileInfo& i : QDir(dir() + "/pairs").entryInfoList(QDir::Files, QDir::Name)) { prg p; if (!stratazip::plt::nam(i).contains('.') && read(i.absoluteFilePath(), p) && !p.dir.isEmpty() && p.mch == mach()) v.push_back(std::move(p)); }
    std::sort(v.begin(), v.end(), [](const prg& a, const prg& b) { return a.dir != b.dir ? a.dir < b.dir : a.arc < b.arc; });
    return v;
}

} // namespace stratazip::stt

#endif // STRATAZIP_STATE_H
