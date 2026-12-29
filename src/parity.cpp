// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// parity.cpp - StrataZip 1.3,parity across shards (see the header).

#include "parity.h"
#include "codes.h"
#include "testswitch.h"
#include "platform.h"
#include "xorkernels.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QDate>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRandomGenerator>
#include <QTemporaryDir>
#include <QtConcurrent>
#ifdef Q_OS_UNIX
#include <cerrno>
#include <csignal>
#include <unistd.h>
#endif

namespace stratazip {
namespace prt {

namespace {

using h32 = std::array<quint8, 32>;
QByteArray hx(const quint8* p, int n) { return QByteArray(reinterpret_cast<const char*>(p), n).toHex(); }
template <size_t N>
bool unhx(const QByteArray& h, std::array<quint8, N>& a) {
    const QByteArray b = QByteArray::fromHex(h);
    if (h.size() != int(2 * N) || b.size() != int(N)) return false;
    std::copy(b.begin(), b.end(), a.begin());
    return true;
}
QString stem(QString p) { if (p.endsWith(".stz")) p.chop(4); return p; }
QString pnam(const QString& cat, int j) { return stem(cat) + ".p" + QString::number(j + 1) + ".stz"; }
QString tnam(const QString& p) { const QFileInfo i(p); return i.absolutePath() + "/." + stratazip::plt::nam(i) + ".stz-tmp-pr" + QString::number(QCoreApplication::applicationPid()); }
// The catalog's copy lies in a parity file with every bit turned: a search for records (--salvage's; --repair's, up to 1.2.7) would take the copy's for the file's own.
QByteArray trn(QByteArray b) { for (char& c : b) c = char(~c); return b; }
// Temporary files a killed run of this machine's left beside p: its number is in their names, and no program has it now.
void tcln(const QString& p) {
#ifdef Q_OS_UNIX
    const QFileInfo i(p);
    const QString b = "." + stratazip::plt::nam(i) + ".stz-tmp-pr", e = ".stz-tmp-inp";   // e: one mended was a temporary itself
    for (const QByteArray& n0 : stratazip::plt::lst(stratazip::plt::enc(i.absolutePath()))) {
        const QString n = stratazip::plt::dec(n0), m = n.startsWith("." + b) && n.endsWith(e) ? n.mid(1).chopped(e.size()) : n;
        if (!m.startsWith(b)) continue;
        QString k = m.mid(b.size());
        if (k.endsWith('d')) k.chop(1);
        bool ok = false;
        const int q = k.toInt(&ok);
        bool ded = ok && q > 1 && ::kill(pid_t(q), 0) != 0 && errno == ESRCH;
#ifdef Q_OS_LINUX
        if (ok && q > 1 && !ded) { QFile st("/proc/" + k + "/stat"); if (st.open(QIODevice::ReadOnly)) { const QByteArray s = st.readAll(); ded = s.mid(s.lastIndexOf(')') + 2, 1) == "Z"; } }   // killed, and nobody has asked after it
#endif
        if (ded) stratazip::plt::rmv(i.absolutePath() + "/" + n);
    }
#else
    Q_UNUSED(p);
#endif
}
bool sncf(QFile& f) {
#ifdef Q_OS_UNIX
    return f.flush() && ::fsync(f.handle()) == 0;
#else
    return f.flush();
#endif
}
qint64 rdf(QIODevice& d, quint8* p, qint64 n) { qint64 g = 0; while (g < n) { const qint64 r = d.read(reinterpret_cast<char*>(p) + g, n - g); if (r <= 0) break; g += r; } return g; }

// An attic member's bytes, from off, n of them (all: -1).
bool atcred(Z& z, QIODevice& f, const Z::idx& x, const QByteArray& nam, std::vector<quint8>& v, Z::bcache& c, qint64 off = 0, qint64 n = -1) {
    const auto i = x.atl_.byp_.find(rom + nam);
    if (i == x.atl_.byp_.end()) return false;
    const Z::ient& e = x.ent_[i->second];
    if (n < 0) n = qint64(e.m_.siz_);
    if (off + n > qint64(e.m_.siz_)) return false;
    v.clear();
    if (!n) return true;
    return z.dirread(f, x, e, quint64(off), quint64(n), v, c).oky_ && qint64(v.size()) == n;
}
// A member whole, and by its own SHA-256.
constexpr qint64 maxs = qint64(1) << 28;                  // what is held at once of a set, at most: its blocks' hashes, a row of blocks; a list that asks for more is not read
bool atcwhl(Z& z, QIODevice& f, const Z::idx& x, const QByteArray& nam, std::vector<quint8>& v, Z::bcache& c) {
    const auto i = x.atl_.byp_.find(rom + nam);
    return i != x.atl_.byp_.end() && qint64(x.ent_[i->second].m_.siz_) <= maxs && atcred(z, f, x, nam, v, c) && cryprm::sha256(v.data(), v.size()) == x.ent_[i->second].m_.sha_;
}
// Members put in an archive's attic by one commit: bytes held, or a file.
struct put { QByteArray nam; QByteArray dat; QFile* fil = nullptr; qint64 siz = 0; h32 sha{}; };
Z::rsl atcput(Z& z, const QString& arc, std::vector<put>& v) {
    Z::rsl res;
    QFile f(arc);
    Z::idx x;
    if (!stratazip::plt::opn(f, QIODevice::ReadWrite | QIODevice::ExistingOnly)) { stratazip::cod::put(res, stratazip::cod::cer("arcunwrfs", "cannot write " + arc + ": " + stratazip::plt::qtwhy(f))); return res; }
    if (!Z::jrnlck(f)) { stratazip::cod::put(res, stratazip::cod::cer("arcbsyrfs", "another writer holds " + arc)); return res; }
    if (const Z::rsl r = z.idxopn(f, x); !r.oky_) return r;
    Z::jent e;
    std::vector<qint64> at(v.size(), 0);
    for (put& p : v) {
        if (!p.fil) { p.siz = p.dat.size(); p.sha = cryprm::sha256(reinterpret_cast<const quint8*>(p.dat.constData()), size_t(p.dat.size())); }
        else p.fil->seek(0);
        Z::jmbr j;
        j.jk_ = Z::jwrt; j.m_.knd_ = Z::mfil; j.m_.pth_ = rom + p.nam; j.m_.siz_ = quint64(p.siz); j.m_.mod_ = 0600; j.m_.sha_ = p.sha;
        e.atc_.push_back(j);
    }
    return z.jrnent(f, x, e, [&](int part, size_t k, quint8* p, qint64 n) -> qint64 {
        if (part != -2 || k >= v.size()) return -1;
        const qint64 m = std::min<qint64>(n, v[k].siz - at[k]);
        if (v[k].fil) { if (rdf(*v[k].fil, p, m) != m) return -1; }
        else std::memcpy(p, v[k].dat.constData() + at[k], size_t(m));
        at[k] += m;
        return m; }, nullptr);
}

// The code: parity j of row i is the sum over the shards of cau(j, i) times the block, as the recovery records' (gf::cau).
struct gft {
    std::array<quint8, 512> ex{};
    std::array<int, 256> lg{};
    gft() { int x = 1; for (int i = 0; i < 255; ++i) { ex[size_t(i)] = quint8(x); lg[size_t(x)] = i; x <<= 1; if (x & 256) x ^= 0x11d; } for (int i = 255; i < 512; ++i) ex[size_t(i)] = ex[size_t(i - 255)]; }
    quint8 mul(quint8 a, quint8 b) const { return a && b ? ex[size_t(lg[a] + lg[b])] : quint8(0); }
    quint8 inv(quint8 a) const { return ex[size_t(255 - lg[a])]; }
};
const gft& G() { static const gft g; return g; }
quint8 cau(int n, int j, int i) { return G().inv(quint8((n + j) ^ i)); }
bool minv(std::vector<quint8>& a, int n) {                // in place, by Gauss and Jordan
    std::vector<quint8> b(size_t(n * n), 0);
    for (int i = 0; i < n; ++i) b[size_t(i * n + i)] = 1;
    for (int c = 0; c < n; ++c) {
        int p = c;
        while (p < n && !a[size_t(p * n + c)]) ++p;
        if (p == n) return false;
        for (int k = 0; k < n; ++k) { std::swap(a[size_t(p * n + k)], a[size_t(c * n + k)]); std::swap(b[size_t(p * n + k)], b[size_t(c * n + k)]); }
        const quint8 v = G().inv(a[size_t(c * n + c)]);
        for (int k = 0; k < n; ++k) { a[size_t(c * n + k)] = G().mul(a[size_t(c * n + k)], v); b[size_t(c * n + k)] = G().mul(b[size_t(c * n + k)], v); }
        for (int r = 0; r < n; ++r) {
            const quint8 q = a[size_t(r * n + c)];
            if (r == c || !q) continue;
            for (int k = 0; k < n; ++k) { a[size_t(r * n + k)] ^= G().mul(q, a[size_t(c * n + k)]); b[size_t(r * n + k)] ^= G().mul(q, b[size_t(c * n + k)]); }
        }
    }
    a.swap(b);
    return true;
}
template <class F>
void par(int n, F f) { std::vector<int> k(static_cast<size_t>(n)); for (int i = 0; i < n; ++i) k[size_t(i)] = i; if (n == 1) f(0); else QtConcurrent::blockingMap(k, [&](int i) { f(i); }); }
qint64 inrow(qint64 len, qint64 blk, qint64 r) { return std::clamp<qint64>(len - r * blk, 0, blk); }   // a shard's bytes in row r

// A shard of the same making that ends before what is covered of it.
bool sht(const Z::idx& x, qint64 siz, const cov& c) { return siz < c.len_ || x.cmt_.size() < c.cmt_ || x.end_ < c.len_; }

// Where a parity file is: beside the catalog, else under sdir.
QString pfnd(const QString& cat, const QByteArray& nam, const QString& sdir) { shd::sent s; s.nam_ = nam; return shd::shdfnd(cat, s, sdir); }

// A parity file opened: its set, its sums, which one it is.
struct pfl { QString pth; std::shared_ptr<QFile> f; std::shared_ptr<Z::idx> x; set s; std::vector<quint8> sum; int j = -1; std::shared_ptr<Z::bcache> c; };
bool pfopn(Z& z, const QString& p, pfl& o, QString& er) {
    o = pfl();
    o.pth = p; o.f = std::make_shared<QFile>(p); o.x = std::make_shared<Z::idx>(); o.c = std::make_shared<Z::bcache>(quint64(64) << 20);
    if (!stratazip::plt::opn(*o.f, QIODevice::ReadOnly) || Z::arckind(*o.f) != 2 || !o.f->seek(0)) { er = p + ": not an archive that can be read"; return false; }
    if (const Z::rsl r = z.idxopn(*o.f, *o.x); !r.oky_) { er = p + ": " + stratazip::cod::cln(r.msg_); return false; }
    std::vector<quint8> v;
    if (!atcwhl(z, *o.f, *o.x, "list", v, *o.c) || !setdec(QByteArray(reinterpret_cast<const char*>(v.data()), qsizetype(v.size())), o.s, er)) { if (er.isEmpty()) er = p + ": no parity set in it"; return false; }
    if (!atcwhl(z, *o.f, *o.x, "sums", o.sum, *o.c)) { er = p + ": its blocks' hashes cannot be read"; return false; }
    qint64 n = 0;
    for (const cov& c : o.s.shd_) n += (c.len_ + o.s.blk_ - 1) / o.s.blk_;
    if (qint64(o.sum.size()) != 8 * (n + qint64(o.s.pnm_.size()) * o.s.rws())) { er = p + ": its blocks' hashes are not as many as the set has"; return false; }
    for (int j = 0; j < int(o.s.pnm_.size()) && o.j < 0; ++j) if (const auto i = o.x->atl_.byp_.find(rom + "data-" + QByteArray::number(j + 1)); i != o.x->atl_.byp_.end() && qint64(o.x->ent_[i->second].m_.siz_) == o.s.rws() * o.s.blk_) o.j = j;
    if (o.j < 0) { er = p + ": it holds no parity"; return false; }
    return true;
}
} // namespace

QByteArray setenc(const set& s) {
    QByteArray b = "STZPARITY 1\n" + hx(s.id_.data(), 16) + ' ' + QByteArray::number(qulonglong(s.shd_.size())) + ' ' + QByteArray::number(qulonglong(s.pnm_.size())) + ' ' + QByteArray::number(s.blk_) + '\n';
    for (const cov& c : s.shd_) b += (c.hid_ ? hx(c.id_.data(), 16) : QByteArray("-")) + ' ' + QByteArray::number(c.len_) + ' ' + hx(c.sha_.data(), 32) + ' ' + QByteArray::number(qulonglong(c.gen_)) + ' ' + QByteArray::number(qulonglong(c.cmt_)) + ' ' + c.nam_ + '\n';
    for (const QByteArray& n : s.pnm_) b += n + '\n';
    return b;
}

bool setdec(const QByteArray& b, set& s, QString& er) {
    s = set();
    const auto bad = [&](const char* w) { s = set(); er = QString("the parity list ") + w; return false; };
    if (!b.startsWith("STZPARITY 1\n")) return bad("is not one this version reads");
    if (!b.endsWith('\n')) return bad("is cut short");
    const QList<QByteArray> l = b.chopped(1).split('\n');
    const QList<QByteArray> h = l.value(1).split(' ');
    bool o1 = false, o2 = false, o3 = false;
    const int n = h.value(1).toInt(&o1), m = h.value(2).toInt(&o2);
    s.blk_ = h.value(3).toLongLong(&o3);
    if (h.size() != 4 || !unhx(h[0], s.id_) || !o1 || !o2 || !o3 || n < 1 || m < 1 || n + m > maxp || s.blk_ < 4096 || s.blk_ > (qint64(1) << 24) || (n + m) * s.blk_ > maxs || l.size() != 2 + n + m) return bad("is damaged");
    for (int i = 0; i < n; ++i) {
        const QByteArray& t = l[2 + i];
        const QList<QByteArray> f = t.split(' ');
        cov c;
        if (f.size() < 6) return bad("is damaged");
        c.hid_ = f[0] != "-";
        c.len_ = f[1].toLongLong(&o1); c.gen_ = f[3].toULongLong(&o3); c.cmt_ = f[4].toULongLong(&o2);
        c.nam_ = t.mid(f[0].size() + f[1].size() + f[2].size() + f[3].size() + f[4].size() + 5);
        if ((c.hid_ && !unhx(f[0], c.id_)) || !unhx(f[2], c.sha_) || !o1 || !o2 || !o3 || c.len_ < 1 || c.len_ > (qint64(1) << 50) || c.nam_.isEmpty()) return bad("is damaged");
        s.shd_.push_back(c);
    }
    for (int j = 0; j < m; ++j) { if (l[2 + n + j].isEmpty()) return bad("is damaged"); s.pnm_.push_back(l[2 + n + j]); }
    return true;
}

bool setred(Z& z, const QString& arc, set& s, QString& er) {
    er.clear();
    QFile f(arc);
    Z::idx x;
    Z::bcache c(quint64(16) << 20);
    std::vector<quint8> v;
    if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !f.seek(0) || !z.idxopn(f, x).oky_) { er = arc + ": cannot be read"; return false; }
    if (!x.atl_.byp_.count(rom + "list")) return false;
    if (!atcwhl(z, f, x, "list", v, c)) { er = arc + ": its parity list cannot be read"; return false; }
    return setdec(QByteArray(reinterpret_cast<const char*>(v.data()), qsizetype(v.size())), s, er);
}

Z::rsl mak(Z& z, const QString& cat, int m, const QString& sdir, QString& sum, const QStringList& pths, bool chkd, const QString& nam, QStringList* keep, int rcvp) {
    Z::rsl res;
    const auto no = [&](const char* c, const QString& t) { stratazip::cod::put(res, stratazip::cod::cer(c, t)); return res; };
    const QString own = nam.isEmpty() ? cat : nam;        // the catalog's name, where it is made under another first
    shd::cat ct;
    if (const Z::rsl r = shd::catred(z, cat, ct); !r.oky_) return r;
    set s, was;
    QString er;
    const bool hd = setred(z, cat, was, er);
    if (m < 1) m = hd ? int(was.pnm_.size()) : 0;
    const int n = int(ct.shd_.size());
    if (m < 1) return no("cmdargusg", own + " has no parity yet: --parity <m> says how many files' loss it is to survive");
    if (n < 1) return no("shdmisrfs", own + ": it lists no shard");
    if (n + m > maxp) return no("optvalusg", QString("%1 shards and %2 parity files: %3 in all at most").arg(n).arg(m).arg(maxp));
    // The shards, each to the end of its last commit
    std::vector<std::shared_ptr<QFile>> fs;
    for (int i = 0; i < n; ++i) {
        const shd::sent& e = ct.shd_[size_t(i)];
        const QString p = i < pths.size() ? pths[i] : shd::shdfnd(cat, e, sdir), nm = stratazip::plt::dec(e.nam_);
        if (p.isEmpty()) return no("shdmisrfs", QString("shard %1 (%2) is not there: parity is made from all of them").arg(i + 1).arg(nm) + (hd ? "; --repair --in-place " + own + " gives back one that is lost" : QString()));
        auto f = std::make_shared<QFile>(p);
        Z::idx x;
        if (!stratazip::plt::opn(*f, QIODevice::ReadOnly)) return no("arcunrrfs", p + ": " + stratazip::plt::qtwhy(*f));
        if (const Z::rsl r = z.idxopn(*f, x); !r.oky_) { stratazip::cod::put(res, p + ": " + stratazip::cod::txt(r)); return res; }
        if (e.hid_ && (!x.prp_.hid_ || x.prp_.id_ != e.id_)) return no("shddfrrfs", p + ": another archive, not the shard listed");
        if (x.dmg_) { stratazip::cod::put(res, Z::jrnbad(x, p)); return res; }
        if (chkd) if (const QString w = z.arcsnd(p); !w.isEmpty()) { stratazip::cod::put(res, stratazip::cod::cer("arcdmgrfs", stratazip::cod::cln(w) + ": parity over a damaged shard would keep the damage; mend it first (--repair --in-place)")); return res; }
        cov c;
        c.id_ = x.prp_.id_; c.hid_ = x.prp_.hid_; c.len_ = x.end_; c.gen_ = x.prp_.gen_; c.cmt_ = x.cmt_.size(); c.nam_ = e.nam_;
        s.shd_.push_back(c);
        fs.push_back(f);
    }
    s.blk_ = n + m <= 64 ? qint64(1) << 20 : qint64(1) << 18;   // a row of blocks is held at a time
    if ((n + m) * s.rws() * 8 > maxs) return no("optvalusg", own + ": more than this version makes parity for (a shard of over a terabyte, or many): more shards, or smaller");
    for (size_t i = 0; i < 16; i += 4) { const quint32 r = QRandomGenerator::system()->generate(); std::memcpy(&s.id_[i], &r, 4); }
    if (const int b = stratazip::tst::ival("STRATAZIP_PRTBLK"); b >= 4096) s.blk_ = b;   // for the checks: rows of small archives
    const QDir cd = QFileInfo(own).absoluteDir();
    QStringList pto, tmp, raw;
    for (int j = 0; j < m; ++j) {
        const QString q = pnam(own, j), w = keep ? QString() : pfnd(own, stratazip::plt::enc(cd.relativeFilePath(stratazip::plt::abp(q))), sdir);
        QString p = w.isEmpty() ? q : w;                   // where it is now, on another disk perhaps
        if (!w.isEmpty() && stratazip::plt::knd(w) == 3) {        // through a link only where that is this set's: a link in a folder from elsewhere may point at anything
            pfl f; QString e;
            p = hd && pfopn(z, Z::lnkrl(w), f, e) && f.s.id_ == was.id_ ? Z::lnkrl(w) : q;
        }
        if (stratazip::plt::isd(p) || Z::spcfil(p)) return no("outkndrfs", "cannot write " + p + ": it is no file");
        pto << p; tmp << tnam(p); raw << tnam(p) + "d";
        s.pnm_.push_back(stratazip::plt::enc(cd.relativeFilePath(stratazip::plt::abp(q))));
    }
    const QString ctm = tnam(own);
    tcln(own);
    for (const QString& p : pto) tcln(p);
    auto undo = [&](const Z::rsl& r) { for (const QStringList& l : {tmp, raw}) for (const QString& t : l) stratazip::plt::rmv(t); if (ctm != cat) stratazip::plt::rmv(ctm); return r; };
    // A row at a time: every shard's block read and hashed, the parity of them written
    std::vector<std::shared_ptr<QFile>> ps;
    for (const QString& t : raw) {
        ps.push_back(std::make_shared<QFile>(t));
        if (!stratazip::plt::opn(*ps.back(), QIODevice::ReadWrite | QIODevice::Truncate)) return undo(no("outunwrfs", "cannot write " + t + ": " + stratazip::plt::qtwhy(*ps.back())));
        stratazip::plt::spr(t, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
    const qint64 rws = s.rws(), B = s.blk_;
    std::vector<std::vector<quint8>> d(size_t(n), std::vector<quint8>(static_cast<size_t>(B))), q(size_t(m), std::vector<quint8>(static_cast<size_t>(B)));
    std::vector<cryprm::sha256ctx> tr(static_cast<size_t>(n)), wh(static_cast<size_t>(m));
    std::vector<std::vector<quint8>> sm(size_t(n + m));
    std::atomic<int> bad{-1}, bdw{-1};
    for (qint64 r = 0; r < rws; ++r) {
        par(n, [&](int i) {
            const qint64 l = inrow(s.shd_[size_t(i)].len_, B, r);
            std::vector<quint8>& v = d[size_t(i)];
            if (l && (!fs[size_t(i)]->seek(r * B) || rdf(*fs[size_t(i)], v.data(), l) != l)) { bad = i; return; }
            std::fill(v.begin() + l, v.end(), quint8(0));
            if (!l) return;
            const h32 h = cryprm::sha256(v.data(), size_t(l));
            tr[size_t(i)].add(h.data(), 32);
            sm[size_t(i)].insert(sm[size_t(i)].end(), h.begin(), h.begin() + 8);
        });
        if (bad >= 0) return undo(no("arcunrfal", "shard " + QString::number(bad + 1) + " cannot be read to the end of its last commit"));
        par(m, [&](int j) {
            std::vector<quint8>& v = q[size_t(j)];
            std::fill(v.begin(), v.end(), quint8(0));
            for (int i = 0; i < n; ++i) if (inrow(s.shd_[size_t(i)].len_, B, r)) stratazip::xorkrn::gf256mad(v.data(), d[size_t(i)].data(), size_t(B), cau(n, j, i));
            const h32 h = cryprm::sha256(v.data(), size_t(B));
            sm[size_t(n + j)].insert(sm[size_t(n + j)].end(), h.begin(), h.begin() + 8);
            wh[size_t(j)].add(v.data(), size_t(B));
            if (ps[size_t(j)]->write(reinterpret_cast<const char*>(v.data()), B) != B) bdw = j;
        });
        if (bdw >= 0) return undo(no("outunwfal", "cannot write " + pto[bdw] + ": " + stratazip::plt::qtwhy(*ps[size_t(int(bdw))])));
    }
    for (int i = 0; i < n; ++i) s.shd_[size_t(i)].sha_ = tr[size_t(i)].fin();
    // The catalog with the list, made beside it; then each parity file, with a copy of that
    const bool out = ctm != cat && nam.isEmpty();          // -c --shards makes the catalog under a name of its own
    const QString cw = out ? ctm : cat;
    if (out) { stratazip::plt::rmv(ctm); if (!stratazip::plt::cpf(cat, ctm)) return undo(no("arcunwrfs", "cannot write a copy of " + cat + " beside it")); stratazip::plt::spr(ctm, stratazip::plt::prm(ctm) | QFileDevice::ReadOwner | QFileDevice::WriteOwner); }
    const QByteArray lst = setenc(s);
    { std::vector<put> v(1); v[0].nam = "list"; v[0].dat = lst; if (const Z::rsl r = atcput(z, cw, v); !r.oky_) { Z::rsl e = r; stratazip::cod::put(e, own + ": " + stratazip::cod::txt(r)); return undo(e); } }
    QFile cf(cw);
    if (!stratazip::plt::opn(cf, QIODevice::ReadOnly)) return undo(no("arcunrfal", "cannot read " + cw));
    const QByteArray cby = cf.readAll();
    QByteArray sms;
    for (const auto& v : sm) sms += QByteArray(reinterpret_cast<const char*>(v.data()), qsizetype(v.size()));
    QFileDevice::Permissions pm = stratazip::plt::prm(cat);      // no more open than the closest of what it is made from
    for (int i = 0; i < n; ++i) pm &= stratazip::plt::prm(stratazip::plt::nam(*fs[size_t(i)]));
    qint64 tot = 0;
    for (int j = 0; j < m; ++j) {
        QTemporaryDir td;
        Z zp(1, 4096, 0, std::max(rcvp, 2));               // parity does not compress: each block is stored. It mends itself of a little damage: with its list gone it would be of no use
        QFile t(tmp[j]);
        if (!td.isValid() || !stratazip::plt::opn(t, QIODevice::ReadWrite | QIODevice::Truncate)) return undo(no("outunwrfs", "cannot write " + pto[j] + ": " + stratazip::plt::qtwhy(t)));
        if (const Z::rsl r = zp.direnc(td.path(), t); !r.oky_) return undo(r);
        if (!sncf(t)) return undo(no("outunwfal", "cannot write " + pto[j] + ": " + stratazip::plt::qtwhy(t)));
        t.close();
        std::vector<put> v(4);
        v[0].nam = "list"; v[0].dat = lst;
        v[1].nam = "sums"; v[1].dat = sms;
        v[2].nam = "catalog"; v[2].dat = trn(cby);
        v[3].nam = "data-" + QByteArray::number(j + 1); v[3].fil = ps[size_t(j)].get(); v[3].siz = rws * B; v[3].sha = wh[size_t(j)].fin();
        if (!ps[size_t(j)]->flush()) return undo(no("outunwfal", "cannot write " + pto[j]));
        if (const Z::rsl r = atcput(zp, tmp[j], v); !r.oky_) return undo(r);
        ps[size_t(j)]->close();
        stratazip::plt::rmv(raw[j]);
        stratazip::plt::spr(tmp[j], pm | QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        tot += stratazip::plt::siz(tmp[j]);
    }
    if (keep) { *keep = tmp; }                             // -c --shards gives them their names with the shards'
    else {
        for (int j = 0; j < m; ++j) if (!stratazip::plt::xst(pto[j]) ? !stratazip::plt::rnm(tmp[j], pto[j]) : ::rename(stratazip::plt::enc(tmp[j]).constData(), stratazip::plt::enc(pto[j]).constData()) != 0) return undo(no("outunwfal", "cannot rename " + tmp[j] + " to " + pto[j]));
        stratazip::plt::spr(ctm, stratazip::plt::prm(cat));
        if (out && ::rename(stratazip::plt::enc(ctm).constData(), stratazip::plt::enc(cat).constData()) != 0) return undo(no("arcunwfal", "cannot rename " + ctm + " to " + cat));
    }
    if (!keep && hd) for (size_t j = size_t(m); j < was.pnm_.size(); ++j) {   // fewer than there were: those over, where they are that set's
        const QString p = pfnd(own, was.pnm_[j], sdir);
        pfl f;
        if (!p.isEmpty() && !pto.contains(p) && pfopn(z, p, f, er) && f.s.id_ == was.id_) stratazip::plt::rmv(p);
    }
    sum = QString("%1: parity over %2 shard(s) in %3 file(s), %4 bytes: any %3 of the %5 can be lost, and the catalog").arg(own).arg(n).arg(m).arg(tot).arg(n + m);
    res.oky_ = true;
    return res;
}

namespace {
// The catalog's bytes as a parity file carries them, opened.
bool cpyopn(Z& z, pfl& f, QByteArray& b, Z::idx& x) {
    std::vector<quint8> v;
    if (!atcwhl(z, *f.f, *f.x, "catalog", v, *f.c)) return false;
    b = trn(QByteArray(reinterpret_cast<const char*>(v.data()), qsizetype(v.size())));
    QBuffer q(&b);
    return q.open(QIODevice::ReadOnly) && Z::arckind(q) == 2 && q.seek(0) && z.idxopn(q, x).oky_;
}
// How the catalog at cat stands to that copy: 0 as far or further, or written anew since; 1 the same one, ending sooner (its newest commits
// damaged past reading, or an older copy); 2 cannot be read; 3 another archive.
int catold(Z& z, const QString& cat, const QByteArray& b, const Z::idx& y) {
    QFile f(cat);
    Z::idx x;
    if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !f.seek(0) || !z.idxopn(f, x).oky_ || x.dmg_) return 2;
    if (x.prp_.hid_ != y.prp_.hid_ || x.prp_.id_ != y.prp_.id_) return 3;
    return x.prp_.gen_ == y.prp_.gen_ && (x.end_ < b.size() || x.cmt_.size() < y.cmt_.size()) ? 1 : 0;
}
}

bool any(Z& z, const QString& cat, const QString& sdir) {
    QString er;
    set s;
    const bool isf = stratazip::plt::isf(cat);
    if (isf && setred(z, cat, s, er)) return true;
    if (!isf && stratazip::plt::xst(cat)) return false;
    for (int j = 0; j < maxp; ++j) {                       // none named: the files that are of it all the same
        const QString p = pfnd(cat, stratazip::plt::enc(QFileInfo(pnam(cat, j)).fileName()), sdir);
        if (p.isEmpty()) { if (j > 8) break; continue; }
        if (!isf) return true;
        pfl f; QByteArray b; Z::idx y;
        if (!pfopn(z, p, f, er)) { QFile q(p); if (shd::iscat(z, cat) && stratazip::plt::opn(q, QIODevice::ReadOnly) && Z::arckind(q) == 2) return true; continue; }   // damaged, perhaps
        if (cpyopn(z, f, b, y)) return catold(z, cat, b, y) != 3;
    }
    return false;
}

void chk(Z& z, const QString& cat, const QString& sdir, QStringList& out, QStringList& pths, std::vector<std::pair<const char*, QString>>& prb) {
    set s;
    QString er;
    if (!setred(z, cat, s, er)) { if (!er.isEmpty()) prb.push_back({"prtdmgrpr", er + " (--reparity " + cat + " makes it again)"}); return; }
    int hv = 0;
    for (size_t j = 0; j < s.pnm_.size(); ++j) {
        const QString nm = stratazip::plt::dec(s.pnm_[j]), p = pfnd(cat, s.pnm_[j], sdir);
        pfl f;
        if (p.isEmpty()) { prb.push_back({"prtmisrpr", QString("parity file %1 (%2) is not there").arg(j + 1).arg(nm)}); continue; }
        if (!pfopn(z, p, f, er)) { prb.push_back({"prtdmgrpr", er}); continue; }
        if (f.s.id_ != s.id_ || f.j != int(j)) { prb.push_back({"prtdmgrpr", p + ": of another set than the catalog names"}); continue; }
        ++hv; pths << p;
    }
    QStringList old, gon, sho;
    for (size_t i = 0; i < s.shd_.size(); ++i) {
        const cov& c = s.shd_[i];
        shd::sent e;
        e.nam_ = c.nam_;
        const QString p = shd::shdfnd(cat, e, sdir);
        QFile f(p);
        Z::idx x;
        if (p.isEmpty() || !stratazip::plt::opn(f, QIODevice::ReadOnly) || !z.idxopn(f, x).oky_) continue;   // the shards' own check says it
        const quint64 k = x.cmt_.size();
        if (x.prp_.gen_ != c.gen_ || (c.hid_ && (!x.prp_.hid_ || x.prp_.id_ != c.id_))) gon << QString::number(i + 1);
        else if (sht(x, f.size(), c)) sho << QString("%1 (commit #%2 of #%3)").arg(i + 1).arg(k).arg(c.cmt_);
        else if (k > c.cmt_) old << QString("%1 (%2 commit(s) since)").arg(i + 1).arg(k - c.cmt_);
    }
    out << QString("parity: %1 of %2 file(s) there, over %3 shard(s)%4").arg(hv).arg(s.pnm_.size()).arg(s.shd_.size()).arg(hv ? QString(": any %1 of them can be lost").arg(hv) : QString());
    if (!old.isEmpty()) prb.push_back({"prtoldnte", QString("the parity covers shard %1 as it was when it was made: a lost one comes back so (--reparity %2 covers what is new)").arg(old.join(", ")).arg(cat)});
    if (!gon.isEmpty()) prb.push_back({"prtoldwrn", QString("shard %1 was written anew since the parity was made (a compaction): it is not covered, and can't help the others (--reparity %2)").arg(gon.join(", ")).arg(cat)});
    if (!sho.isEmpty()) prb.push_back({"shdoldrpr", QString("shard %1 ends sooner than when the parity was made: an older copy, or cut short (--repair --in-place %2 gives back the rest)").arg(sho.join(", ")).arg(cat)});
}

Z::rsl mnd(Z& z, const QString& cat, const QString& sdir, qint64 kep, QStringList& say, QStringList& lft) {
    Z::rsl res;
    const auto no = [&](const char* c, const QString& t) { stratazip::cod::put(res, stratazip::cod::cer(c, t)); return res; };
    // The set: the catalog's, where it reads; and the parity files that are of it (with no catalog, of the one most of them are of)
    set s;
    QString er;
    bool cok = stratazip::plt::isf(cat) && z.arcsnd(cat).isEmpty();
    bool hs = stratazip::plt::isf(cat) && setred(z, cat, s, er);
    std::vector<pfl> pf;
    QStringList psn;
    std::map<h32, QString> dn;
    {
        QStringList l;
        if (hs) for (const QByteArray& n : s.pnm_) { const QString p = pfnd(cat, n, sdir); if (!p.isEmpty()) l << p; }
        else for (int j = 0; j < maxp; ++j) { const QString p = pfnd(cat, stratazip::plt::enc(QFileInfo(pnam(cat, j)).fileName()), sdir); if (!p.isEmpty()) l << p; }
        tcln(cat);
        for (const QString& p : l) {
            tcln(p);
            if (!z.arcsnd(p).isEmpty()) { Z::inps ip; if (z.arcinp(p, {}, 0, ip).oky_ && !ip.non_) say << p + ": mended from what it holds itself"; }
            pfl f; QString e;
            if (pfopn(z, p, f, e)) pf.push_back(std::move(f)); else psn << e;
        }
        if (!hs && !pf.empty()) {
            std::map<std::array<quint8, 16>, int> c;
            for (const pfl& f : pf) ++c[f.s.id_];
            const auto b = std::max_element(c.begin(), c.end(), [](const auto& x, const auto& y) { return x.second < y.second; });
            for (const pfl& f : pf) if (f.s.id_ == b->first) { s = f.s; hs = true; break; }
        }
        if (!hs) {                                         // the catalog and its shards, each from what it holds itself
            Z::inps ip;
            shd::cat ct;
            if (stratazip::plt::isf(cat) && z.arcinp(cat, {}, kep, ip).oky_ && !ip.non_) say << cat + ": mended from what it holds itself";
            if (stratazip::plt::isf(cat) && shd::catred(z, cat, ct).oky_)
                for (size_t i = 0; i < ct.shd_.size(); ++i) {
                    const QString p = shd::shdfnd(cat, ct.shd_[i], sdir);
                    if (p.isEmpty()) { lft << QString("shard %1 (%2): lost").arg(i + 1).arg(stratazip::plt::dec(ct.shd_[i].nam_)); continue; }
                    if (z.arcsnd(p).isEmpty()) continue;
                    if (z.arcinp(p, {}, kep, ip).oky_) say << p + ": mended from what it holds itself: " + ip.say_; else lft << p + ": damaged, and left as it was";
                }
            return no("prtmisrfs", cat + ": no parity of it that can be read is here" + (psn.isEmpty() ? QString() : " (" + psn.join("; ") + ")") + (lft.isEmpty() ? QString() : ": " + lft.join("; ")));
        }
        pf.erase(std::remove_if(pf.begin(), pf.end(), [&](const pfl& f) { if (f.s.id_ == s.id_) return false; psn << f.pth + ": of another set"; return true; }), pf.end());
    }
    const int n = int(s.shd_.size()), m = int(s.pnm_.size());
    // A file that takes another's place: that one kept beside it
    auto lay = [&](const QString& tmp, const QString& to, QString& kpt) {
        if (stratazip::plt::xst(to) && kep > 0) {
            const QString b = to + ".damaged-" + QDate::currentDate().toString(Qt::ISODate);
            for (int k = 1; k < 1000 && kpt.isEmpty(); ++k) { const QString t = k == 1 ? b : b + "." + QString::number(k); if (!stratazip::plt::xst(t) && stratazip::plt::rnm(to, t)) kpt = t; }
            if (kpt.isEmpty()) return false;
        }
        return ::rename(stratazip::plt::enc(tmp).constData(), stratazip::plt::enc(to).constData()) == 0;
    };
    if (cok) for (pfl& f : pf) { QByteArray b; Z::idx y; if (cpyopn(z, f, b, y)) { cok = catold(z, cat, b, y) == 0; break; } }   // whole, and short of its newest commits
    // The catalog, from the copy a parity file carries
    if (!cok) {
        bool dne = false;
        for (pfl& f : pf) {
            std::vector<quint8> v;
            if (dne || !atcwhl(z, *f.f, *f.x, "catalog", v, *f.c)) continue;
            for (quint8& b : v) b = quint8(~b);
            const QString t = tnam(cat);
            QFile o(t);
            if (!stratazip::plt::opn(o, QIODevice::WriteOnly | QIODevice::Truncate) || o.write(reinterpret_cast<const char*>(v.data()), qint64(v.size())) != qint64(v.size()) || !sncf(o)) { stratazip::plt::rmv(t); return no("outunwfal", "cannot write " + t); }
            o.close();
            stratazip::plt::spr(t, stratazip::plt::prm(f.pth));
            QString k;
            const bool was = stratazip::plt::xst(cat);
            if (!lay(t, cat, k)) { stratazip::plt::rmv(t); return no("outunwfal", "cannot give the catalog its name"); }
            say << cat + ": the catalog, " + (was ? "damaged" : "lost") + ", given back from " + f.pth + (k.isEmpty() ? QString() : "; the damaged one kept as " + k);
            dne = true;
        }
        if (!dne) lft << cat + ": the catalog is " + (stratazip::plt::xst(cat) ? "damaged" : "lost") + ", and no parity file's copy of it reads";
    }
    // The shards: whole; damaged, and mended from what each holds itself; or to be made again
    std::vector<QString> at(static_cast<size_t>(n)), src(static_cast<size_t>(n));   // src: a copy of a damaged one, mended as far as it goes: better to read the others' parity against
    std::vector<int> ned;
    const QDir cd = QFileInfo(cat).absoluteDir();
    struct srcrm { std::vector<QString>& v; ~srcrm() { for (const QString& s : v) if (!s.isEmpty()) stratazip::plt::rmv(s); } } srg{src};
    auto shr = [&](const QString& p, const cov& c) {       // whole, and as far as it had come (unless a compaction wrote it anew)
        QFile f(p);
        Z::idx x;
        return stratazip::plt::opn(f, QIODevice::ReadOnly) && z.idxopn(f, x).oky_ && (x.prp_.gen_ != c.gen_ || !sht(x, f.size(), c));
    };
    // Where a lost one is put: where the list has it, if that is in the catalog's folder or below it; else beside the catalog
    auto plc = [&](const cov& c) {
        const QString nm = stratazip::plt::dec(c.nam_), p = cd.filePath(nm), rt = stratazip::plt::cnp(cd.absolutePath()), dr = stratazip::plt::cnp(QFileInfo(p).absolutePath());
        return !QFileInfo(nm).isAbsolute() && !rt.isEmpty() && (dr == rt || dr.startsWith(rt == "/" ? rt : rt + "/")) ? p : cd.filePath(QFileInfo(nm).fileName());
    };
    // Whether the file at p is the shard, or was. The list is the set's own word, and a set may come from anyone: what it names is written over
    // only where that is the shard by its id, or where nothing says otherwise of an archive that lies under its plain name in a folder given.
    auto isi = [&](const QString& p, const cov& c, bool giv) {
        QFile f(p);
        Z::idx x;
        const bool a = stratazip::plt::opn(f, QIODevice::ReadOnly) && Z::arckind(f) == 2, r = a && f.seek(0) && z.idxopn(f, x).oky_;
        if (r && c.hid_ && x.prp_.hid_) return x.prp_.id_ == c.id_;
        if (!giv || !p.endsWith(QLatin1String(".stz"))) return false;
        if (a || pf.empty()) return a;
        qint64 o = 0;                                      // its head is gone: a block of it that is as it was
        for (const cov& k : s.shd_) { if (&k == &c) break; o += (k.len_ + s.blk_ - 1) / s.blk_; }
        std::vector<quint8> v(static_cast<size_t>(s.blk_));
        for (qint64 b = 0; b * s.blk_ < c.len_; ++b) {
            const qint64 l = inrow(c.len_, s.blk_, b);
            if (f.seek(b * s.blk_) && rdf(f, v.data(), l) == l && !std::memcmp(cryprm::sha256(v.data(), size_t(l)).data(), &pf[0].sum[size_t(8 * (o + b))], 8)) return true;
        }
        return false;
    };
    for (int i = 0; i < n; ++i) {
        const cov& c = s.shd_[size_t(i)];
        shd::sent e;
        e.nam_ = c.nam_;
        at[size_t(i)] = shd::shdfnd(cat, e, sdir);
        if (at[size_t(i)].isEmpty()) { ned.push_back(i); continue; }
        const bool giv = stratazip::plt::knd(at[size_t(i)]) != 3 && (!c.nam_.contains('/') || stratazip::plt::abp(at[size_t(i)]) != stratazip::plt::abp(cd.filePath(stratazip::plt::dec(c.nam_))));
        at[size_t(i)] = Z::lnkrl(at[size_t(i)]);           // through a link: the shard, not the link, is what a mended one replaces
        const QString& p = at[size_t(i)];
        if (!isi(p, c, giv)) {
            lft << QString("%1: it stands where shard %2 should be, and nothing says that it is that: left as it is (move it away, and the shard is made again)").arg(p).arg(i + 1);
            at[size_t(i)].clear();
            continue;
        }
        tcln(p);
        if (z.arcsnd(p).isEmpty()) { if (!shr(p, c)) ned.push_back(i); continue; }
        const QString t = tnam(p) + "d";
        int chg = 0;
        QFile f(t);
        stratazip::plt::rmv(t);
        if (!stratazip::plt::cpf(p, t)) return no("outunwrfs", "cannot write a copy of " + p + " beside it");
        stratazip::plt::spr(t, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        src[size_t(i)] = t;
        Z::rsl r;
        if (stratazip::plt::opn(f, QIODevice::ReadWrite)) { r = z.arcmnd(f, t, t, {}, chg); if (!sncf(f)) r.oky_ = false; f.close(); }
        if (r.oky_ && chg && z.arcwhl(t).isEmpty() && shr(t, c)) {
            stratazip::plt::spr(t, stratazip::plt::prm(p));
            QString k;
            if (!lay(t, p, k)) return no("outunwfal", "cannot rename " + t + " to " + p);
            src[size_t(i)].clear();
            say << p + ": mended from what it holds itself: " + r.msg_ + (k.isEmpty() ? QString() : "; the damaged one kept as " + k);
            continue;
        }
        ned.push_back(i);
    }
    std::vector<int> plo;                                  // parity files that are lost or damaged
    std::vector<int> pat(size_t(m), -1);
    for (size_t k = 0; k < pf.size(); ++k) pat[size_t(pf[k].j)] = int(k);
    for (int j = 0; j < m; ++j) if (pat[size_t(j)] < 0 || !z.arcsnd(pf[size_t(pat[size_t(j)])].pth).isEmpty()) plo.push_back(j);
    if (!ned.empty() && pf.empty()) for (const int i : ned) lft << QString("shard %1 (%2): no parity file is here to give it back from").arg(i + 1).arg(stratazip::plt::dec(s.shd_[size_t(i)].nam_));
    if (!ned.empty() && !pf.empty()) {
        const std::vector<quint8>& sm = pf[0].sum;
        std::vector<qint64> so(size_t(n + m), 0);          // where each piece's hashes begin
        { qint64 o = 0; for (int i = 0; i < n + m; ++i) { so[size_t(i)] = o; o += 8 * (i < n ? (s.shd_[size_t(i)].len_ + s.blk_ - 1) / s.blk_ : s.rws()); } }
        const qint64 B = s.blk_, rws = s.rws();
        std::vector<std::shared_ptr<QFile>> fs(static_cast<size_t>(n)), os(static_cast<size_t>(n));
        std::vector<QString> tm(static_cast<size_t>(n));
        auto undo = [&](const Z::rsl& r) { for (const QString& t : tm) if (!t.isEmpty()) stratazip::plt::rmv(t); return r; };
        for (int i = 0; i < n; ++i) if (!at[size_t(i)].isEmpty()) { fs[size_t(i)] = std::make_shared<QFile>(src[size_t(i)].isEmpty() ? at[size_t(i)] : src[size_t(i)]); if (!stratazip::plt::opn(*fs[size_t(i)], QIODevice::ReadOnly)) fs[size_t(i)].reset(); }
        for (const int i : ned) {
            const QString to = at[size_t(i)].isEmpty() ? plc(s.shd_[size_t(i)]) : at[size_t(i)];
            tcln(to);
            tm[size_t(i)] = tnam(to);
            os[size_t(i)] = std::make_shared<QFile>(tm[size_t(i)]);
            if (!stratazip::plt::opn(*os[size_t(i)], QIODevice::ReadWrite | QIODevice::Truncate)) return undo(no("outunwrfs", "cannot write " + tm[size_t(i)] + ": " + stratazip::plt::qtwhy(*os[size_t(i)])));
            stratazip::plt::spr(tm[size_t(i)], QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        }
        std::vector<std::vector<quint8>> d(size_t(n), std::vector<quint8>(static_cast<size_t>(B)));
        std::vector<char> ok(static_cast<size_t>(n));
        std::vector<cryprm::sha256ctx> tr(static_cast<size_t>(n));
        std::vector<qint64> ls(size_t(n), 0);
        for (qint64 r = 0; r < rws; ++r) {
            par(n, [&](int i) {
                const qint64 l = inrow(s.shd_[size_t(i)].len_, B, r);
                std::vector<quint8>& v = d[size_t(i)];
                ok[size_t(i)] = l == 0 || (fs[size_t(i)] && fs[size_t(i)]->seek(r * B) && rdf(*fs[size_t(i)], v.data(), l) == l && !std::memcmp(cryprm::sha256(v.data(), size_t(l)).data(), &sm[size_t(so[size_t(i)] + 8 * r)], 8));
                std::fill(v.begin() + (ok[size_t(i)] ? l : 0), v.end(), quint8(0));
            });
            std::vector<int> bd, gp;
            for (int i = 0; i < n; ++i) if (!ok[size_t(i)]) bd.push_back(i);
            bool wnt = false;
            for (const int i : bd) wnt = wnt || std::find(ned.begin(), ned.end(), i) != ned.end();
            std::vector<std::vector<quint8>> q;
            for (size_t k = 0; wnt && k < pf.size() && gp.size() < bd.size(); ++k) {
                std::vector<quint8> v;
                if (!atcred(z, *pf[k].f, *pf[k].x, "data-" + QByteArray::number(pf[k].j + 1), v, *pf[k].c, r * B, B) || std::memcmp(cryprm::sha256(v.data(), v.size()).data(), &sm[size_t(so[size_t(n + pf[k].j)] + 8 * r)], 8)) continue;
                gp.push_back(pf[k].j); q.push_back(std::move(v));
            }
            const int e = int(bd.size());
            std::vector<quint8> a(size_t(e * e));
            if (wnt && int(gp.size()) == e) {
                for (int y = 0; y < e; ++y) for (int c = 0; c < e; ++c) a[size_t(y * e + c)] = cau(n, gp[size_t(y)], bd[size_t(c)]);
                if (minv(a, e)) {
                    par(e, [&](int y) { for (int i = 0; i < n; ++i) if (ok[size_t(i)] && inrow(s.shd_[size_t(i)].len_, B, r)) stratazip::xorkrn::gf256mad(q[size_t(y)].data(), d[size_t(i)].data(), size_t(B), cau(n, gp[size_t(y)], i)); });
                    par(e, [&](int c) {
                        const int i = bd[size_t(c)];
                        std::vector<quint8>& v = d[size_t(i)];
                        for (int y = 0; y < e; ++y) stratazip::xorkrn::gf256mad(v.data(), q[size_t(y)].data(), size_t(B), a[size_t(c * e + y)]);
                        const qint64 l = inrow(s.shd_[size_t(i)].len_, B, r);
                        ok[size_t(i)] = !std::memcmp(cryprm::sha256(v.data(), size_t(l)).data(), &sm[size_t(so[size_t(i)] + 8 * r)], 8);
                    });
                }
            }
            for (const int i : ned) {
                const qint64 l = inrow(s.shd_[size_t(i)].len_, B, r);
                if (!l) continue;
                std::vector<quint8>& v = d[size_t(i)];
                if (!ok[size_t(i)]) { ++ls[size_t(i)]; std::fill(v.begin(), v.end(), quint8(0)); if (fs[size_t(i)] && fs[size_t(i)]->seek(r * B)) rdf(*fs[size_t(i)], v.data(), l); }   // as it is there
                const h32 h = cryprm::sha256(v.data(), size_t(l));
                tr[size_t(i)].add(h.data(), 32);
                if (os[size_t(i)]->write(reinterpret_cast<const char*>(v.data()), l) != l) return undo(no("outunwfal", "cannot write " + tm[size_t(i)] + ": " + stratazip::plt::qtwhy(*os[size_t(i)])));
            }
        }
        for (const int i : ned) {
            const cov& c = s.shd_[size_t(i)];
            const QString nm = stratazip::plt::dec(c.nam_), t = tm[size_t(i)];
            QFile& o = *os[size_t(i)];
            const bool whl = tr[size_t(i)].fin() == c.sha_;
            if (!sncf(o)) return undo(no("outunwfal", "cannot write " + t));
            o.close();
            const QString lk = QString("%1 of its %2 block(s) are lost in more files than there are parity files for").arg(ls[size_t(i)]).arg((c.len_ + B - 1) / B);
            if (at[size_t(i)].isEmpty()) {
                const QString to = plc(c), is = QFileInfo(nm).isAbsolute() ? nm : cd.filePath(nm);
                if (!whl) { stratazip::plt::rmv(t); tm[size_t(i)].clear(); lft << QString("shard %1 (%2): lost, and %3").arg(i + 1).arg(nm, lk); continue; }
                { QFile q(t); Z::idx x; if (!stratazip::plt::opn(q, QIODevice::ReadOnly) || Z::arckind(q) != 2 || !q.seek(0) || !z.idxopn(q, x).oky_) { q.close(); stratazip::plt::rmv(t); tm[size_t(i)].clear(); lft << QString("shard %1 (%2): lost, and what the parity gives is no archive").arg(i + 1).arg(nm); continue; } }
                QFileDevice::Permissions pm = stratazip::plt::prm(cat);
                for (int k = 0; k < n; ++k) if (k != i && !at[size_t(k)].isEmpty()) { pm = stratazip::plt::prm(at[size_t(k)]); break; }
                stratazip::plt::spr(t, pm | QFileDevice::ReadOwner | QFileDevice::WriteOwner);
                QString k;
                if (stratazip::plt::xst(to) || !lay(t, to, k)) { stratazip::plt::rmv(t); tm[size_t(i)].clear(); lft << QString("shard %1: cannot be put at %2").arg(i + 1).arg(to); continue; }
                tm[size_t(i)].clear(); at[size_t(i)] = to;
                say << QString("%1: shard %2, lost, made again from the others: %3 bytes, to commit #%4, by its hashes").arg(to).arg(i + 1).arg(c.len_).arg(c.cmt_)
                    + (stratazip::plt::abp(to) == stratazip::plt::abp(is) ? QString() : QString(" (the catalog looks for it at %1, outside its folder: it was not put there)").arg(is));
                continue;
            }
            // Damaged. What the parity covers of it is whole again; and what it had since, taken from it as it is, mended by its own records
            Z::inps ip;
            if (whl) {
                std::vector<quint8> v(size_t(1) << 20);
                quint64 nc = c.cmt_; qint64 tl = 0;
                bool gd = false;
                for (const QString& fr : {at[size_t(i)], src[size_t(i)]}) {   // as it lies there first; then from the copy its own records had gone over
                    if (gd || fr.isEmpty()) break;
                    QFile w(t), g(fr);
                    bool cp = stratazip::plt::opn(w, QIODevice::ReadWrite) && w.resize(c.len_) && w.seek(c.len_) && stratazip::plt::opn(g, QIODevice::ReadOnly);
                    const bool mor = cp && g.size() > c.len_;
                    if (mor) { cp = g.seek(c.len_); for (qint64 q; cp && (q = rdf(g, v.data(), qint64(v.size()))) > 0;) cp = w.write(reinterpret_cast<const char*>(v.data()), q) == q; }
                    cp = cp && sncf(w);
                    w.close();
                    gd = cp && (!mor || z.arcsnd(t).isEmpty() || z.arcinp(t, {}, 0, ip).oky_);
                    if (gd && mor) { QFile q(t); Z::idx x; gd = stratazip::plt::opn(q, QIODevice::ReadOnly) && z.idxopn(q, x).oky_ && !x.dmg_ && x.cmt_.size() >= c.cmt_; nc = x.cmt_.size(); tl = q.size() - x.end_; }
                }
                if (!gd) { QFile q(t); if (!stratazip::plt::opn(q, QIODevice::ReadWrite) || !q.resize(c.len_) || !sncf(q)) return undo(no("outunwfal", "cannot write " + t)); nc = c.cmt_; tl = 0; }
                stratazip::plt::spr(t, stratazip::plt::prm(at[size_t(i)]));
                QString k;
                if (lay(t, at[size_t(i)], k)) {
                    tm[size_t(i)].clear();
                    say << at[size_t(i)] + QString(": shard %1, damaged, mended by the others, to commit #%2").arg(i + 1).arg(nc)
                        + (nc > c.cmt_ ? QString(" (%1 of them since the parity was made, as they were there)").arg(nc - c.cmt_) : QString())
                        + (!gd ? QStringLiteral("; what came after that is damaged past mending") : tl ? QString("; %1 bytes after it no commit accounts for: a newest commit damaged past reading, or a write cut short").arg(tl) : QString())
                        + (k.isEmpty() ? QString() : "; the damaged one kept as " + k);
                } else { stratazip::plt::rmv(t); tm[size_t(i)].clear(); lft << at[size_t(i)] + ": cannot be replaced"; }
                continue;
            }
            const Z::rsl r = z.arcinp(at[size_t(i)], {t}, kep, ip);
            if (r.oky_ && !ip.non_) say << at[size_t(i)] + QString(": shard %1, mended by the others: ").arg(i + 1) + QString(ip.say_).replace(t, "parity") + (ip.kpt_.isEmpty() ? QString() : "; the damaged one kept as " + ip.kpt_);
            else lft << QString("%1: shard %2, damaged: %3; it is left as it was").arg(at[size_t(i)]).arg(i + 1).arg(lk);
            stratazip::plt::rmv(t);
            tm[size_t(i)].clear();
        }
    }
    // The parity files that are gone or damaged: made again from the shards, as they are now
    if (!plo.empty() && lft.isEmpty()) {
        QString q;
        pf.clear();
        const Z::rsl r = mak(z, cat, m, sdir, q, {}, false);
        if (r.oky_) say << QString("%1 parity file(s) lost or damaged, all made again: %2").arg(plo.size()).arg(q);
        else lft << "the parity: " + stratazip::cod::cln(stratazip::cod::txt(r));
    }
    res.oky_ = lft.isEmpty();
    if (!res.oky_) { res.cod_ = "prtirrfal"; res.msg_ = lft.join("; "); }
    return res;
}

} // namespace prt
} // namespace stratazip
