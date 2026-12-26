// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// format 11, trust that ages. An archive with a long journal is read whole, and
// every commit in it hashed, by the first command that opens it; what that proved is kept beside the machine's other records
// ($XDG_STATE_HOME/stratazip/trust, state.h), and the commands after it read what is new and a slice of the old, so
// that all of it is proved again every seven days. Kept only for a journal of 4 MiB or more; a shorter one is read whole each time.
//
//   trs   trust: what a record holds of an archive file: which file it is, how far it was proved, and what is owed of the old part
//
// A record is a hint, never a source of bytes: every read checks its record's CRC and each file's SHA-256 as before. It is read only
// where the archive's first bytes, its base's end record and the last commit proved are what it says, and one that does not read is
// as if it were not there. -v never takes one.
//
// Signed.

#ifndef STRATAZIP_TRUST_H
#define STRATAZIP_TRUST_H

#include "state.h"

#include "platform.h"
#include <QByteArray>
#include <QFile>
#include <QString>
#include <array>
#include <atomic>
#include <cstring>
#include <functional>
#include <mutex>
#include <set>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace stratazip::trs {

constexpr quint64   mny     = quint64(4) << 20;             // the shortest journal a record is kept for
constexpr quint64   per     = quint64(2) << 20;             // proved again at each open, whatever the time
constexpr qint64    day     = qint64(86400) * 1000000000;   // ns
constexpr int       dys     = 7;                            // the whole of the old part proved again in as many days; four times as many on a cloud mount
constexpr double    bud     = 1000;                         // ms an open spends on what is owed, at most

// Test switches (a self-test session's alone): the shortest journal, the slice, the clock.
inline quint64 mnn() { const QByteArray v = stratazip::tst::env("STRATAZIP_TRSM"); return v.isEmpty() ? mny : v.toULongLong(); }
inline quint64 prn() { const QByteArray v = stratazip::tst::env("STRATAZIP_TRSU"); return v.isEmpty() ? per : v.toULongLong(); }
inline double  bdg() { const QByteArray v = stratazip::tst::env("STRATAZIP_TRSB"); return v.isEmpty() ? bud : v.toDouble(); }
inline qint64  now() { return QDateTime::currentMSecsSinceEpoch() * 1000000 + stratazip::tst::env("STRATAZIP_TRSD").toLongLong() * day; }   // so many days on

inline QString dir() { const QByteArray v = stratazip::tst::env("STRATAZIP_TRSS"); return v.isEmpty() ? stratazip::stt::dir() : QString::fromLocal8Bit(v); }   // (a test's: trust alone, without the rest of the memory)

// How this process's opens take the records: 0 not at all (the self-tests, unless they say so); 1 each file read whole once and
// kept for the commands after it (-v, --info, the writers that change what is old); 2 taken.
inline int& mod() { static int m = 0; return m; }

struct rcd {
    // rewritten in place at each open (its own CRC): where the slices have come, the bytes still owed, the last open, since when all
    // of it was proved and when this round of slices began, the file's size and time at the last open, and the machine's run (a
    // commit can be seen before the disk has it)
    quint64     rol = 0, owe = 0, pos = 0;                  // pos: how far in the entry at rol, and its hash's state there
    std::array<quint32, 8> hst = {};
    qint64      lst = 0, whl = 0, rnd = 0, siz = 0, mtm = 0;
    QByteArray  bot = QByteArray(16, '\0');
    // written whole, by name
    QByteArray  arc;                                        // the file's path
    QByteArray  bod;                                        // the walk, as stratazip.cpp puts it
};

// This run of the machine: a file proved in an earlier one has its last commit proved again. Zeros where it cannot be told.
inline const QByteArray& boot() {
    static const QByteArray b = [] {
        QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
        const QByteArray v = stratazip::plt::opn(f, QIODevice::ReadOnly) ? f.read(64) : QByteArray();
        return v.isEmpty() ? QByteArray(16, '\0') : stratazip::stt::sha16("boot " + v);
    }();
    return b;
}
inline QString fil(const QByteArray& a) { return dir() + "/trust/" + QString::fromLatin1(stratazip::stt::sha16(stratazip::stt::mach() + a).toHex()); }

namespace dtl {
constexpr qsizetype hln = 5 + 48 + 16 + 8 + 32 + 8 + 4;                  // "STZT", the version, the fields, their CRC-32
inline QByteArray crc(const QByteArray& b) { QByteArray r; stratazip::stt::dtl::u64(r, stratazip::Archiver::crcclc(reinterpret_cast<const quint8*>(b.constData()), size_t(b.size()))); return r.left(4); }
inline QByteArray head(const rcd& r) {
    using namespace stratazip::stt::dtl;
    QByteArray o("STZT\x01", 5);
    u64(o, r.rol); u64(o, r.owe); u64(o, quint64(r.lst)); u64(o, quint64(r.whl)); u64(o, quint64(r.siz)); u64(o, quint64(r.mtm));
    o += r.bot.leftJustified(16, '\0', true);
    u64(o, r.pos);
    for (int i = 0; i < 8; i += 2) u64(o, r.hst[size_t(i)] | quint64(r.hst[size_t(i) + 1]) << 32);
    u64(o, quint64(r.rnd));
    return o + crc(o);
}
}

inline bool get(const QByteArray& a, rcd& r) {
    using namespace stratazip::stt::dtl;
    r = rcd();
    if (dir().isEmpty()) return false;
    QFile f(fil(a));
    if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || f.size() > (qint64(256) << 20)) return false;
    const QByteArray b = f.readAll();
    if (b.size() < dtl::hln + 12 || !b.startsWith(QByteArray("STZT\x01", 5))) return false;
    const qsizetype n = qsizetype(quint32(g64(b.mid(dtl::hln, 4)))), at = dtl::hln + 4;
    if (n < 0 || n != b.size() - at - 4 || dtl::crc(b.mid(at, n)) != b.right(4)) return false;
    const qsizetype pl = qsizetype(quint32(g64(b.mid(at, 4))));
    if (pl < 0 || pl > n - 4) return false;
    r.arc = b.mid(at + 4, pl);
    r.bod = b.mid(at + 4 + pl, n - 4 - pl);
    if (r.arc != a) return false;
    const QByteArray h = b.left(dtl::hln);
    if (dtl::crc(h.left(dtl::hln - 4)) == h.right(4)) {
        r.rol = g64(h, 5); r.owe = g64(h, 13); r.lst = qint64(g64(h, 21)); r.whl = qint64(g64(h, 29)); r.siz = qint64(g64(h, 37)); r.mtm = qint64(g64(h, 45));
        r.bot = h.mid(53, 16); r.pos = g64(h, 69);
        for (int i = 0; i < 8; i += 2) { const quint64 v = g64(h, 77 + 4 * i); r.hst[size_t(i)] = quint32(v); r.hst[size_t(i) + 1] = quint32(v >> 32); }
        if (r.pos % 64) r.pos = 0;
        r.rnd = qint64(g64(h, 109));
    } else r.owe = ~quint64(0);                             // two opens at once, or a cut: the whole is owed
    return true;
}

// bod true: the record whole, beside and renamed; else its head alone, in place.
inline void put(const rcd& r, bool bod) {
#ifdef Q_OS_UNIX
    if (dir().isEmpty()) return;
    const QString f = fil(r.arc);
    const QByteArray fn = stratazip::plt::enc(f), h = dtl::head(r);
    if (!bod) {
        const int fd = ::open(fn.constData(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) { [[maybe_unused]] const ssize_t n = ::pwrite(fd, h.constData(), size_t(h.size()), 0); ::close(fd); }
        return;
    }
    const QString d = stratazip::plt::abd(f);
    if (!stratazip::plt::xst(d)) { const mode_t m = ::umask(077); stratazip::plt::mkp(d); ::umask(m); }
    else if (!stratazip::plt::xst(f))                         // a new one: those of files long gone go first
        for (const QFileInfo& i : QDir(d).entryInfoList(QDir::Files)) {
            if (i.lastModified().daysTo(QDateTime::currentDateTime()) < 30) continue;
            QFile q(i.absoluteFilePath());
            QByteArray p;
            if (stratazip::plt::opn(q, QIODevice::ReadOnly) && q.seek(dtl::hln + 4)) p = q.read(qint64(std::min<quint64>(65536, stratazip::stt::dtl::g64(q.read(4).leftJustified(8, '\0')))));
            q.close();
            if (p.isEmpty() || !stratazip::plt::xst(stratazip::plt::dec(p))) stratazip::plt::rmv(i.absoluteFilePath());
        }
    static std::atomic<int> nth{0};
    QByteArray b;
    stratazip::stt::dtl::u64(b, quint64(r.arc.size())); b.truncate(4);
    b += r.arc; b += r.bod;
    QByteArray l;
    stratazip::stt::dtl::u64(l, quint64(b.size())); l.truncate(4);
    const QByteArray o = h + l + b + dtl::crc(b), t = fn + "." + QByteArray::number(qint64(::getpid())) + "." + QByteArray::number(++nth);
    const int fd = ::open(t.constData(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    qsizetype n = 0;
    while (fd >= 0 && n < o.size()) { const ssize_t k = ::write(fd, o.constData() + n, size_t(o.size() - n)); if (k <= 0) break; n += k; }
    if (fd >= 0) ::close(fd);
    if (n != o.size() || ::rename(t.constData(), fn.constData()) != 0) ::unlink(t.constData());
#else
    Q_UNUSED(r); Q_UNUSED(bod);
#endif
}
inline void drop(const QByteArray& a) { if (!dir().isEmpty()) stratazip::plt::rmv(fil(a)); }

// The archives whose record this run took. One that then ends in a failure forgets them: what it met may be damage in the old
// part, and the next command reads the whole and says what is wrong with it.
inline std::set<QByteArray>& tkn() { static std::set<QByteArray> s; return s; }
inline std::mutex& tkm() { static std::mutex m; return m; }
inline void took(const QByteArray& a) { std::lock_guard<std::mutex> l(tkm()); tkn().insert(a); }
inline void frgt() { std::lock_guard<std::mutex> l(tkm()); for (const QByteArray& a : tkn()) drop(a); tkn().clear(); }

// Told what of an archive's old part is still owed after an open's second, in hundredths: once a run.
inline std::function<void(const QString&, int)>& say() { static std::function<void(const QString&, int)> f; return f; }

// What the last open on this thread took and proved, for the self-tests (STRATAZIP_OPNTIME).
struct sta { quint64 tkn = 0, did = 0, owe = 0; bool mem = false; };
inline sta& last() { static thread_local sta s; return s; }

} // namespace stratazip::trs

#endif // STRATAZIP_TRUST_H
