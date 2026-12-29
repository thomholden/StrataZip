// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// format 11,the sync module (sync.h)
// . the pieces carried forward: the quick check, the
// three views and their fusion, Myers' diff and diff3, atomic writes checked again before the rename,
// the watcher; the archive's journal stands where snc's second directory stood. Signed.

#include "sync.h"
#include "testswitch.h"
#include "codes.h"                 // R1a: the codes

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDataStream>
#include <QDateTime>
#include <QJsonArray>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QProcess>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSysInfo>
#include <QThreadPool>
#include <QtConcurrent/QtConcurrentMap>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <set>
#include <tuple>
#include <thread>

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#if defined(__linux__)
#include <sys/inotify.h>                          // --watch told by the kernel; elsewhere it polls (M1a)
#endif
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "platform.h"

using S    = stratazip::Sync;
using Z    = stratazip::Archiver;
using h256 = std::array<quint8, 32>;

namespace {

// ==============================================================================
// Small things
// ==============================================================================

QByteArray nat(const QString& s) { return stratazip::plt::enc(s); }
QString jn(const QString& root, const QByteArray& rel) { return rel.isEmpty() ? root : root + "/" + stratazip::plt::dec(rel); }
QByteArray shk(const h256& h) { return QByteArray(reinterpret_cast<const char*>(h.data()), 32); }
QByteArray parent(const QByteArray& p) { const int i = p.lastIndexOf('/'); return i < 0 ? QByteArray() : p.left(i); }
QByteArray namof(const QByteArray& p) { const int i = p.lastIndexOf('/'); return i < 0 ? p : p.mid(i + 1); }
double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

h256 shaof(const QByteArray& d) {
    stratazip::cryprm::sha256ctx c;
    c.add(d.constData(), size_t(d.size()));
    return c.fin();
}

// A path as the file system has it, without following a link; knd 0xFF: none of a file, a folder,
// a link or a special file. a pipe, a socket or a device is an empty file whose list
// says what it is (as -c keeps one); it is never opened (read from /dev/null).
// R1e-2: with own, its owner too (a one-way pass records owners, as -c does).
bool stt(const QByteArray& abs, Z::mbr& x, bool own = false, bool hln = false, qint64* ctm = nullptr) {
    struct stat s;
    if (::lstat(abs.constData(), &s) != 0) return false;
    if (ctm) *ctm = stratazip::plt::ctimns(s);                    // R1c
    if (own && !stratazip::tst::set("STRATAZIP_NOOWN")) Z::ownput(x, quint32(s.st_uid), quint32(s.st_gid));
    x.mod_ = quint32(s.st_mode & 07777);
    x.mtm_ = stratazip::plt::mtimns(s);
    x.siz_ = 0;
    x.lnk_.clear();
    x.hln_ = hln && S_ISREG(s.st_mode) && s.st_nlink > 1 && !stratazip::tst::set("STRATAZIP_NOOWN") ? Z::hlnid(quint64(s.st_dev), quint64(s.st_ino)) : 0;   // R1b-2
    if (S_ISREG(s.st_mode))      { x.knd_ = Z::mfil; x.siz_ = quint64(s.st_size); }
    else if (S_ISDIR(s.st_mode)) { x.knd_ = Z::mdir; }
    else if (S_ISLNK(s.st_mode)) {
        x.knd_ = Z::mlnk;
        x.mod_ = 0777;                                   // a link's mode is 0777 everywhere
        std::vector<char> b(size_t(std::max<off_t>(s.st_size, 0)) + 4097);
        const ssize_t n = ::readlink(abs.constData(), b.data(), b.size());
        if (n < 0) return false;
        x.lnk_ = QByteArray(b.data(), qsizetype(n));
    } else if (S_ISFIFO(s.st_mode) || S_ISSOCK(s.st_mode) || S_ISCHR(s.st_mode) || S_ISBLK(s.st_mode)) {
        x.knd_ = Z::mfil;
        x.spc_ = S_ISFIFO(s.st_mode) ? 1 : S_ISSOCK(s.st_mode) ? 2 : S_ISCHR(s.st_mode) ? 3 : 4;
        x.dev_ = x.spc_ >= 3 ? quint64(s.st_rdev) : 0;
    } else x.knd_ = 0xFF;
    return true;
}
// Where a file's bytes are read from: a special file's from /dev/null, so nothing opens it.
QString rdpath(const QString& abs, const Z::mbr& m) { return m.spc_ ? QStringLiteral("/dev/null") : abs; }

// The same state: kind, size and time (and a link's target). What "checked again just before it
// is replaced" compares (Unison's rule, snc).
bool samestat(const Z::mbr& a, const Z::mbr& b) {
    return a.knd_ == b.knd_ && a.siz_ == b.siz_ && a.mtm_ == b.mtm_ && a.lnk_ == b.lnk_ && (a.knd_ == Z::mdir || a.mod_ == b.mod_) && a.spc_ == b.spc_ && a.dev_ == b.dev_;
}

bool fsyncfd(int fd) { return stratazip::plt::syncfd(fd); }      // M1a: fdatasync; a Mac's F_FULLFSYNC

// ==============================================================================
// Exclusions
// ==============================================================================

struct exs {
    std::vector<QRegularExpression>  rx;
    QByteArray                       arc;                   // the archive's own path inside the folder, if it is there
    bool                             swp = false;           // two ways: our temporary names swept as they are met
    bool                             ost = false;           // a .stratazip folder a test build of left: left alone
    // 1.2.1: what the walk could not keep this pass (a name not UTF-8, a folder it cannot open):
    // left alone on both sides, as what is excluded is, so nothing under it is tombstoned
    mutable std::set<QByteArray>     lft;
    bool hit(const QByteArray& rel) const {
        if (ost && (rel == ".stratazip" || rel.startsWith(".stratazip/"))) return true;
        if (!arc.isEmpty() && (rel == arc)) return true;
        const QByteArray nm = namof(rel);
        if (nm.contains(".stz-tmp-") || nm.endsWith(".stz-compact") || nm.endsWith(".stz-stage") || nm.endsWith(".stz-sync")) return true;
        if (!arc.isEmpty() && parent(rel) == parent(arc) && nm.startsWith("." + namof(arc) + ".")) return true;   // its temporary names
        if (rx.empty()) return false;
        const QString r = stratazip::plt::dec(rel), n = stratazip::plt::dec(nm);
        for (const auto& x : rx) if (x.match(stratazip::plt::rgx(n)).hasMatch() || x.match(stratazip::plt::rgx(r)).hasMatch()) return true;
        return false;
    }
    // A path of the archive left alone: it, or a folder above it, excluded.
    bool under(const QByteArray& rel) const {
        for (int i = 0; i >= 0;) {
            const int j = rel.indexOf('/', i);
            const QByteArray pre = j < 0 ? rel : rel.left(j);
            if (hit(pre) || lft.count(pre)) return true;
            i = j < 0 ? -1 : j + 1;
        }
        return false;
    }
};

exs exsmak(const QString& root, const QString& arc, const QStringList& pat) {
    exs e;
    for (const QString& p : pat) e.rx.emplace_back(QRegularExpression::wildcardToRegularExpression(stratazip::plt::rgx(p)));
    // nothing reads or writes <dir>/.stratazip now. One a build left (its sync state, its
    // store of bases) is left alone, neither synced nor removed; a folder of the user's by that name
    // is the user's.
    e.ost = stratazip::plt::xst(root + "/.stratazip/sync") || stratazip::plt::isd(root + "/.stratazip/obj");
    const QString ra = stratazip::plt::cnp(root), aa = stratazip::plt::cnp(stratazip::plt::abd(arc)) + "/" + QFileInfo(arc).fileName();
    if (!ra.isEmpty() && aa.startsWith(ra + "/")) e.arc = nat(aa.mid(ra.size() + 1));
    return e;
}

// ==============================================================================
// The folder
// ==============================================================================

struct fen {
    Z::mbr  m;                                              // pth_ relative; sha_ when hk
    bool    hk  = false;
    quint64 pln = 0;                                        // the length of its first bytes hashed apart (the old version's size), 0 none
    h256    psh{};                                          //   their SHA-256: equal to the old version's, the file only grew
    qint64  ctm = 0;                                        // R1c: when it last changed in any way
};
using ftr = std::map<QByteArray, fen>;

// The tree under root, links not followed; what is excluded, and what is neither file, folder nor
// link, left out (skp counts the latter). 1.2.1: what it cannot keep is left out and said, into
// lf, one line each, its name escaped: a name that is not UTF-8 (every path passes through QString
// on its way to the coder and to extraction, so such a name would not name its file again), a
// folder it cannot open for a reason other than its being gone (refused, or past the system's path
// limit), an entry it cannot look at. Each goes into ex.lft too, so its paths are left alone.
// M1a-2: the folder's names a folding file system would take for one, said at the source.
void fldset(const ftr& F, QStringList& l, int& n) {
    std::vector<QByteArray> ps;
    ps.reserve(F.size());
    for (const auto& kv : F) ps.push_back(kv.first);
    l = Z::fldprs(ps, stratazip::plt::fldall, 5, &n);
}

// R1a: each line ends with its code's tag; a file it cannot read is left out (named) too; a mount
// inside the folder is entered or not by mnw (S::opt::mnw_), said into nt.
QString scan(const QString& root, const exs& ex, ftr& out, int& skp, QStringList* lf = nullptr, QStringList* nt = nullptr, int mnw = 0, bool own = false, bool hln = false, bool byt = true) {
    out.clear();
    ex.lft.clear();
    if (own) Z::ownfgt();                                   // R1e-2: a name given or changed since the last pass
    const QByteArray rb = nat(root);
    struct stat rs;
    if (::stat(rb.constData(), &rs) != 0 || !S_ISDIR(rs.st_mode)) return stratazip::cod::cer("srckndrfs", "not a folder: " + root);
    auto lft = [&](const QByteArray& rel, const QByteArray& shw, const QString& why, const char* c) { ex.lft.insert(rel); if (lf) lf->append(Z::escnam(shw) + ": " + why + stratazip::cod::tag(c)); };
    auto nte = [&](const QByteArray& shw, const QString& why, const char* c) { if (nt) nt->append(Z::escnam(shw) + ": " + why + stratazip::cod::tag(c)); };
    std::vector<std::pair<QByteArray, dev_t>> dirs{{QByteArray(), rs.st_dev}};
    while (!dirs.empty()) {
        const QByteArray d = dirs.back().first;
        const dev_t dv = dirs.back().second;
        dirs.pop_back();
        const QByteArray da = d.isEmpty() ? rb : rb + "/" + d;
        DIR* dp = ::opendir(da.constData());
        if (!dp) {
            const int en = errno;
            if (d.isEmpty()) return stratazip::cod::cer("srcunrrfs", "cannot read " + root + ": " + stratazip::plt::errwhy(en, da));   // R1a-3: with its reason, as -c gives
            if (en != ENOENT && en != ENOTDIR) lft(d, d + "/", QString("a folder it cannot open (%1), its contents not synced").arg(stratazip::plt::errwhy(en, da)), "dirunromt");
            continue;                                       // gone meanwhile: as if never seen
        }
        while (struct dirent* de = ::readdir(dp)) {
            const QByteArray nm(de->d_name);
            if (nm == "." || nm == "..") continue;
            const QByteArray rel = d.isEmpty() ? nm : d + "/" + nm;
            if (ex.hit(rel)) {
                // a temporary name of ours left by a pass that was killed: the archive's lock is
                // held, so no pass is writing it now
                if (ex.swp && nm.contains(".stz-tmp-")) ::unlink((rb + "/" + rel).constData());
                continue;
            }
            if (!byt && !stratazip::plt::utf(nm)) {                 // --strict, and an archive that holds no such name yet
                struct stat ls;
                const bool isd = ::lstat((rb + "/" + rel).constData(), &ls) == 0 && S_ISDIR(ls.st_mode);
                lft(rel, rel + (isd ? "/" : ""), (nm.startsWith("\xEF\xBB\xBF") ? QStringLiteral("a name that begins with a byte order mark; an archive that holds it is one an older StrataZip refuses") : QStringLiteral("a name that is not UTF-8; an archive that holds it is one an older StrataZip refuses"))
                                              + (isd ? QStringLiteral(" (a folder: none of it synced)") : QString()), "namutfomt");
                continue;
            }
            fen f;
            if (!stt(rb + "/" + rel, f.m, own, hln, &f.ctm)) {
                const int en = errno;
                if (en != ENOENT) lft(rel, rel, QString("an entry it cannot look at (%1)").arg(stratazip::plt::errwhy(en, rb + "/" + rel)), en == ENAMETOOLONG ? "pthlngomt" : "filunromt");
                continue;                                   // gone meanwhile: as if never seen
            }
            if (f.m.knd_ == 0xFF) { ++skp; continue; }
            if (f.m.knd_ == Z::mfil && !f.m.spc_) {         // R1a: a file it cannot read: left out, named, its old version kept
                const int fd = ::open((rb + "/" + rel).constData(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC);
                if (fd < 0) {
                    const int en = errno;
                    if (en == ENOENT) continue;
                    if (en == EACCES || en == EPERM) { lft(rel, rel, QString("a file it cannot read (%1)").arg(stratazip::plt::errwhy(en, rb + "/" + rel)), "filunromt"); continue; }
                } else ::close(fd);
            }
            f.m.pth_ = rel;
            if (f.m.knd_ == Z::mdir) {                       // R1a: a mount inside the folder, as the archiver's scan
                struct stat ds;
                const dev_t ddv = ::stat((rb + "/" + rel).constData(), &ds) == 0 ? ds.st_dev : dv;
                bool in = true;
                if (ddv != dv) {
                    const int cl = stratazip::plt::cloud(rb + "/" + rel);
                    if (mnw == 2) { in = false; ex.lft.insert(rel); nte(rel + "/", QStringLiteral("a mount point, not entered (--one-file-system)"), "mntstpnte"); }
                    else if (mnw == 0 && cl == 1) { in = false; lft(rel, rel + "/", QStringLiteral("a network or FUSE file system mounted here, not entered (--cross-mounts enters it)"), "mntnetomt"); }
                    else nte(rel + "/", cl == 1 ? QStringLiteral("a network or FUSE file system mounted here, entered") : QStringLiteral("another file system mounted here, entered"), "mntentnte");
                }
                if (in) dirs.push_back({rel, ddv});
                else continue;                              // its archived paths left alone (ex.lft), as a folder it cannot open
            }
            out.emplace(rel, std::move(f));
        }
        ::closedir(dp);
    }
    return {};
}

// The SHA-256 of the files named, read on every core; a file that cannot be read whole (gone, cut
// short) is put in bad and left for the next pass.
void hshall(const QString& root, ftr& t, const std::vector<QByteArray>& who, std::set<QByteArray>& bad, S::sts& s, int thr) {
    std::vector<fen*> v;
    for (const QByteArray& p : who) v.push_back(&t[p]);
    std::vector<char> ok(v.size(), 0);
    std::atomic<quint64> red{0};
    QThreadPool pol;
    pol.setMaxThreadCount(thr > 0 ? thr : std::max(1, QThread::idealThreadCount()));
    std::vector<size_t> ix(v.size());
    for (size_t i = 0; i < ix.size(); ++i) ix[i] = i;
    QtConcurrent::blockingMap(&pol, ix, [&](size_t i) {
        fen& f = *v[i];
        QFile q(rdpath(jn(root, f.m.pth_), f.m));
        if (!stratazip::plt::opn(q, QIODevice::ReadOnly)) return;
        stratazip::cryprm::sha256ctx c;
        std::vector<char> b(size_t(1) << 20);
        quint64 n = 0;
        const quint64 pl = f.pln;                           // its first pl bytes' hash taken on the way
        bool pd = pl == 0;
        for (qint64 r; (r = q.read(b.data(), qint64(b.size()))) > 0;) {
            if (!pd && n + quint64(r) >= pl) {
                const size_t k = size_t(pl - n);
                c.add(b.data(), k);
                stratazip::cryprm::sha256ctx c2 = c;
                f.psh = c2.fin();
                c.add(b.data() + k, size_t(r) - k);
                pd = true;
            } else c.add(b.data(), size_t(r));
            n += quint64(r);
        }
        if (!pd) f.pln = 0;
        red += n;
        if (n != f.m.siz_) return;                          // changed while read
        f.m.sha_ = c.fin();
        f.hk = true;
        ok[i] = 1;
    });
    for (size_t i = 0; i < v.size(); ++i) if (!ok[i]) bad.insert(v[i]->m.pth_);
    s.hsh_ += int(v.size());
    s.red_ += red;
}

// ==============================================================================
// The archive, as a sync sees it
// ==============================================================================

struct arv {
    QFile                                       f;
    Z::idx                                      x;
    std::vector<int>                            trs{-1};    // the plain tree, then each open lock
    bool                                        pok = false;    // R1e-1: --plain-ok
    int                                         nam = -1;       //   --lock's, in lks_
    bool                                        clmall = false; //   every lock says what it is for: what goes in clear was meant to

    void trees() {
        trs = {-1};
        for (size_t i = 0; i < x.lks_.size(); ++i) if (x.lks_[i].opn_) trs.push_back(int(i));
    }
    const std::map<QByteArray, size_t>& lay(int T) const {
        static const std::map<QByteArray, size_t> none;
        if (T >= 0) { const auto i = x.lyr_.find(T); return i == x.lyr_.end() ? none : i->second.byp_; }
        return x.lyo_ ? x.pln_.byp_ : x.byp_;
    }
    const std::map<QByteArray, size_t>& byc(int T) const {
        static const std::map<QByteArray, size_t> none;
        if (T >= 0) { const auto i = x.lyr_.find(T); return i == x.lyr_.end() ? none : i->second.byc_; }
        return x.lyo_ ? x.pln_.byc_ : x.byc_;
    }
    // The tree a path of the merged view comes from; -2 not in it.
    int own(const QByteArray& p) const {
        const auto m = x.byp_.find(p);
        if (m == x.byp_.end()) return -2;
        for (const auto& [li, L] : x.lyr_) {
            if (!x.lks_[size_t(li)].opn_) continue;
            const auto j = L.byp_.find(p);
            if (j != L.byp_.end() && j->second == m->second) return li;
        }
        return -1;
    }
    // A tree with something at p or under it (an implicit folder); -2 none.
    int holds(const QByteArray& p) const {
        const int o = own(p);
        if (o != -2) return o;
        const QByteArray pre = p + "/";
        for (int T : trs) {
            if (T < 0) continue;
            const auto& L = lay(T);
            const auto i = L.lower_bound(pre);
            if (i != L.end() && i->first.startsWith(pre)) return T;
        }
        const auto& P = lay(-1);
        const auto i = P.lower_bound(pre);
        if (i != P.end() && i->first.startsWith(pre)) return -1;
        return -2;
    }
    // The tree a new path goes to: its nearest folder's (a sealed folder seals what is written
    // under it), else the plain tree.
    // R1e-1: or the lock that is for it, everything's too: until then a new path at the top of an archive
    // sealed whole went in clear. -4, -5: not known (lckfor).
    int trkof(const QByteArray& p) const {
        const int o = own(p);
        return o != -2 ? o : Z::lckfor(x, p, pok, nam);
    }
    // Every lock that holds anything says what it is for.
    void setcla() {
        int n = 0, y = 0;
        for (size_t i = 0; i < x.lks_.size(); ++i) { const auto& L = x.lks_[i]; if (L.hcl_) ++y; else if (!L.opn_ || !lay(int(i)).empty()) ++n; }
        clmall = y > 0 && n == 0;
    }
    // A new path, counted by where it goes, for the pass's last lines (newsay); T made a tree.
    void newp(const QByteArray& p, int& T, S::sts& s) const {
        if (x.lks_.empty()) return;
        if (T >= 0 && !p.contains('/')) { ++s.tsl_; s.tsn_ = trknam(T); }
        if (T < -1 || (T == -1 && !pok && !clmall)) { ++s.npl_; if (s.npn_.size() < 5) s.npn_ << Z::escnam(p); }
        T = std::max(T, -1);
    }
    QString trknam(int T) const { return T < 0 ? QString() : QString::fromUtf8(x.lks_[size_t(T)].nam_); }
    QByteArray trkid(int T) const { return T < 0 ? QByteArray() : QByteArray(reinterpret_cast<const char*>(x.lks_[size_t(T)].id_.data()), 16); }
    int trkby(const QByteArray& id) const {
        if (id.isEmpty()) return -1;
        for (int T : trs) if (T >= 0 && trkid(T) == id) return T;
        return -3;                                          // a lock not open here
    }
    bool closed() const { for (const auto& L : x.lks_) if (!L.opn_) return true; return false; }
    // R1f: a lock the archive has, not open here (one gone from it, given a new key and compacted, hides nothing)
    bool shutid(const QByteArray& id) const { for (const auto& L : x.lks_) if (!L.opn_ && QByteArray(reinterpret_cast<const char*>(L.id_.data()), 16) == id) return true; return false; }
    QStringList shut() const { QStringList l; for (const auto& L : x.lks_) if (!L.opn_) l << QString::fromUtf8(L.nam_); return l; }
};

// The whole content of a member, through sink in pieces, its SHA-256 checked at the end.
QString arcrd(const Z& z, QIODevice& f, const Z::idx& x, const Z::ient& e, Z::bcache& c, const std::function<bool(const quint8*, size_t)>& sink) {
    stratazip::cryprm::sha256ctx h;
    std::vector<quint8> d;
    for (quint64 q = 0; q < e.m_.siz_;) {
        d.clear();
        const Z::rsl r = z.dirread(f, x, e, q, std::min<quint64>(e.m_.siz_ - q, quint64(4) << 20), d, c);
        if (!r.oky_) return stratazip::cod::txt(r);
        if (d.empty()) return stratazip::cod::cer("arcunrfal", "a short read of " + Z::escnam(e.m_.pth_));
        h.add(d.data(), d.size());
        if (!sink(d.data(), d.size())) return stratazip::cod::cer("outunwfal", "cannot write " + Z::escnam(e.m_.pth_));
        q += d.size();
    }
    if (h.fin() != e.m_.sha_) return stratazip::cod::cer("mbrdmgfal", Z::escnam(e.m_.pth_) + ": its content is not its SHA-256");
    return {};
}

QString arcall(const Z& z, QIODevice& f, const Z::idx& x, const Z::ient& e, Z::bcache& c, QByteArray& out) {
    out.clear();
    return arcrd(z, f, x, e, c, [&](const quint8* p, size_t n) { out.append(reinterpret_cast<const char*>(p), qsizetype(n)); return true; });
}

// A view of the first lim bytes of a file: an archive as it stood at an earlier commit.
class pfx : public QIODevice {
public:
    pfx(QIODevice& f, qint64 lim) : f_(f), lim_(lim) {}
    bool    isSequential() const override { return false; }
    qint64  size() const override { return lim_; }
protected:
    qint64 readData(char* d, qint64 n) override {
        const qint64 p = pos();
        if (p >= lim_) return 0;
        if (!f_.seek(p)) return -1;
        return f_.read(d, std::min(n, lim_ - p));
    }
    qint64 writeData(const char*, qint64) override { return -1; }
private:
    QIODevice&  f_;
    qint64      lim_;
};

// ==============================================================================
// An entry being built: members by tree, each with where its bytes come from
// ==============================================================================

struct msr {                                                // a member's source
    int         how = 0;                                    // 0 none (a tombstone, a folder, a link, same data); 1 a file in the folder; 2 bytes in memory; 3 another archive
    QString     abs;
    Z::mbr      st;                                         // its state when scanned (1), checked again as it is read
    QByteArray  mem;
    const Z::ient* ae = nullptr;                            // 3: in that archive
};

struct bld {
    std::map<int, std::vector<Z::jmbr>> prt;
    std::map<int, std::vector<msr>>     src;
    size_t size() const { size_t n = 0; for (const auto& [k, v] : prt) n += v.size(); return n; }
    void add(int T, Z::jmbr j, msr m = {}) { prt[T].push_back(std::move(j)); src[T].push_back(std::move(m)); }
    void dropall(const std::set<QByteArray>& bad) {
        for (auto& [T, v] : prt) {
            std::vector<Z::jmbr> nv; std::vector<msr> ns;
            for (size_t i = 0; i < v.size(); ++i) if (!bad.count(v[i].m_.pth_)) { nv.push_back(std::move(v[i])); ns.push_back(std::move(src[T][i])); }
            v = std::move(nv); src[T] = std::move(ns);
        }
    }
};

// an attic member written with an entry (a replica's record, a base): its tree (-1 the plain
// attic, else an open lock's), its name, its bytes; or tombstoned.
struct atw { int T = -1; QByteArray nam; QByteArray dat; bool del = false; };

// The entries bld makes: one, or several of at most 65,536 members a part.
size_t nslc(const bld& b) {
    size_t most = 0;
    for (const auto& [T, v] : b.prt) most = std::max(most, v.size());
    return (most + 65535) / 65536;
}

// The commit: the parts of bld as entries, each committed through the index the caller keeps, the
// attic members atc in the last (a record and the changes it agrees with, one commit). bad
// gets the paths of the folder's files that changed while they were read (the commit is then
// retried without them). Not signed: the command signs once, after its last commit (sgnend).
QString commit(const Z& jz, arv& A, bld& b, const S::opt& o, S::sts& s, std::set<QByteArray>& bad, Z::sgrun* srn, const Z* oz = nullptr, QIODevice* of = nullptr, const Z::idx* ox = nullptr, const std::vector<atw>* atc = nullptr) {
    (void)o;
    size_t most = 0;
    for (const auto& [T, v] : b.prt) most = std::max(most, v.size());
    const bool hat = atc && !atc->empty();
    const size_t lst = most ? (most - 1) / 65536 * 65536 : 0;   // the last slice's start
    for (size_t at = 0; at < most || (hat && at == 0); at += 65536) {
        Z::jent e;
        std::vector<int> pk;                                // e's sealed part k -> tree
        std::map<int, size_t> base;                         // tree -> the first member of this slice
        for (auto& [T, v] : b.prt) {
            if (at >= v.size()) continue;
            const size_t z = std::min(v.size(), at + 65536);
            std::vector<Z::jmbr> sl(v.begin() + qptrdiff(at), v.begin() + qptrdiff(z));
            if (T < 0) e.pln_ = std::move(sl);
            else { Z::jsel js; js.lck_ = A.x.lks_[size_t(T)].id_; js.ent_ = std::move(sl); e.sel_.push_back(std::move(js)); pk.push_back(T); }
            base[T] = at;
        }
        // the attic members, in the last entry; a lock's under that lock, sealed as its other
        // segments are (a jsel of the lock made for them when the entry has none)
        std::vector<std::pair<int, size_t>> asrc;           // attic part -> its member in atc: plain -2, -3 - k the k-th sealed part
        std::map<std::pair<int, size_t>, size_t> aix;       // (part, i) -> index in atc
        if (hat && at == lst) {
            for (size_t q = 0; q < atc->size(); ++q) {
                const atw& w = (*atc)[q];
                Z::jmbr j;
                j.m_.pth_ = w.nam; j.m_.knd_ = Z::mfil; j.m_.mod_ = 0600;
                if (w.del) j.jk_ = Z::jdel;
                else { j.jk_ = Z::jwrt; j.m_.siz_ = quint64(w.dat.size()); j.m_.sha_ = shaof(w.dat); j.m_.mtm_ = QDateTime::currentMSecsSinceEpoch() * 1000000; }
                if (w.T < 0) { aix[{-2, e.atc_.size()}] = q; e.atc_.push_back(std::move(j)); continue; }
                size_t k = 0;
                while (k < pk.size() && pk[k] != w.T) ++k;
                if (k == pk.size()) { Z::jsel js; js.lck_ = A.x.lks_[size_t(w.T)].id_; e.sel_.push_back(std::move(js)); pk.push_back(w.T); }
                aix[{-3 - int(k), e.sel_[k].atc_.size()}] = q;
                e.sel_[k].atc_.push_back(std::move(j));
            }
        }
        if (e.pln_.empty() && e.sel_.empty() && e.atc_.empty()) continue;
        std::map<std::pair<int, size_t>, quint64> acur;
        std::map<std::pair<int, size_t>, quint64> cur;
        std::map<std::pair<int, size_t>, std::unique_ptr<QFile>> fh;
        Z::bcache oc(quint64(64) << 20);
        const Z::jsrc srcf = [&](int pt, size_t i, quint8* out, qint64 want) -> qint64 {
            if (pt <= -2) {                                 // an attic member, from memory
                const auto q = aix.find({pt, i});
                if (q == aix.end()) return -1;
                const QByteArray& d = (*atc)[q->second].dat;
                quint64& c = acur[{pt, i}];
                const qint64 n = std::min<qint64>(want, d.size() - qint64(c));
                if (n > 0) std::memcpy(out, d.constData() + c, size_t(n));
                c += quint64(std::max<qint64>(n, 0));
                return std::max<qint64>(n, 0);
            }
            const int T = pt < 0 ? -1 : pk[size_t(pt)];
            const size_t m = base[T] + i;
            const Z::jmbr& j = b.prt[T][m];
            const msr& ms = b.src[T][m];
            const auto key = std::make_pair(T, m);
            quint64& c = cur[key];
            // where the next bytes come from in the member's own content
            quint64 off = c, len = quint64(want);
            if (j.jk_ == Z::jpat) {
                quint64 r = c;
                bool f = false;
                for (const Z::jrun& rn : j.run_) {
                    if (r < rn.len_) { off = rn.off_ + r; len = std::min<quint64>(rn.len_ - r, quint64(want)); f = true; break; }
                    r -= rn.len_;
                }
                if (!f) return 0;
            }
            qint64 got = 0;
            if (ms.how == 1) {
                auto& q = fh[key];
                if (!q) {
                    Z::mbr now;
                    if (!stt(nat(ms.abs), now) || !samestat(now, ms.st)) { bad.insert(j.m_.pth_); return -1; }
                    q = std::make_unique<QFile>(ms.abs);
                    if (!stratazip::plt::opn(*q, QIODevice::ReadOnly)) { bad.insert(j.m_.pth_); return -1; }
                }
                if (!q->seek(qint64(off))) { bad.insert(j.m_.pth_); return -1; }
                got = q->read(reinterpret_cast<char*>(out), qint64(len));
                if (got < 0) { bad.insert(j.m_.pth_); return -1; }
                c += quint64(got);
                // at the member's end, the file checked again: a patch's bytes are not hashed by
                // the journal, so a file changed while read must not be committed
                quint64 tot = j.jk_ == Z::jpat ? 0 : j.m_.siz_;
                if (j.jk_ == Z::jpat) for (const Z::jrun& rn : j.run_) tot += rn.len_;
                if (c >= tot) {
                    // its last byte given: closed at once (an entry of thousands of files must not hold
                    // thousands open; the test machine limit is 1,024)
                    fh.erase(key);
                    Z::mbr now;
                    if (!stt(nat(ms.abs), now) || !samestat(now, ms.st)) { bad.insert(j.m_.pth_); return -1; }
                }
            } else if (ms.how == 2) {
                const qint64 n = std::min<qint64>(qint64(len), ms.mem.size() - qint64(off));
                if (n > 0) std::memcpy(out, ms.mem.constData() + off, size_t(n));
                got = std::max<qint64>(n, 0);
                c += quint64(got);
            } else if (ms.how == 3 && oz && of && ox) {
                std::vector<quint8> d;
                if (off < ms.ae->m_.siz_ && (!oz->dirread(*of, *ox, *ms.ae, off, std::min<quint64>(len, ms.ae->m_.siz_ - off), d, oc).oky_ || d.empty())) return -1;
                if (!d.empty()) std::memcpy(out, d.data(), d.size());
                got = qint64(d.size());
                c += quint64(got);
            } else return -1;
            s.byt_ += quint64(got);
            return got;
        };
        // (item 6): a member's first bytes, read apart from srcf's stream, so the
        // entry is cut by the plan a base's segment is (kinds, likeness, stored files' blocks of
        // their own). An attic member or a patch gives none and rides with its neighbours.
        e.pek_ = [&](int pt, size_t i, quint8* out, qint64 want) -> qint64 {
            if (pt <= -2) return 0;
            const int T = pt < 0 ? -1 : pk[size_t(pt)];
            const size_t m = base[T] + i;
            const Z::jmbr& j = b.prt[T][m];
            const msr& ms = b.src[T][m];
            if (j.jk_ != Z::jwrt) return 0;
            if (ms.how == 1) {
                QFile q(rdpath(ms.abs, ms.st));
                if (!stratazip::plt::opn(q, QIODevice::ReadOnly)) { bad.insert(j.m_.pth_); return -1; }
                qint64 got = 0;
                while (got < want) { const qint64 r = q.read(reinterpret_cast<char*>(out) + got, want - got); if (r <= 0) break; got += r; }
                return got;
            }
            if (ms.how == 2) {
                const qint64 n = std::min<qint64>(want, ms.mem.size());
                if (n > 0) std::memcpy(out, ms.mem.constData(), size_t(n));
                return std::max<qint64>(n, 0);
            }
            if (ms.how == 3 && oz && of && ox) {
                std::vector<quint8> d;
                if (!oz->dirread(*of, *ox, *ms.ae, 0, std::min<quint64>(quint64(want), ms.ae->m_.siz_), d, oc).oky_) return -1;
                if (!d.empty()) std::memcpy(out, d.data(), d.size());
                return qint64(d.size());
            }
            return 0;
        };
        Z::jcmt c;
        if (A.x.fmt_ < 11 && srn) srn->at_ = 0;               // the header is rewritten: a signature hashes from the start
        const Z::rsl r = jz.jrnent(A.f, A.x, e, srcf, &c);
        if (!r.oky_) {
            if (c.num_) return stratazip::cod::dft("arcunwfal", "committed, but the index could not take it: " + stratazip::cod::txt(r));
            return stratazip::cod::txt(r);
        }
        if (!c.num_) continue;                            // nothing left to write (a wrong commit index's tombstones left out)
        s.cmt_ = c.num_;
        s.icm_ = !A.x.cmt_.empty() && A.x.cmt_.back().num_ > c.num_ ? A.x.cmt_.back().num_ : 0;   // R1a-3: the search index brought up to date in a commit of its own
        ++s.ncm_;
    }
    return {};
}

// signed once, after the command's last commit, not after each: a
// signature covers everything before it, and is 3,441 bytes. record entries are commits of
// the same command, so a pass is still signed once.
QString sgnend(const Z& jz, arv& A, const S::opt& o, const S::sts& s, Z::sgrun* srn) {
    if (!o.sgk_ || !s.ncm_) return {};
    qint64 end = 0;
    const Z::rsl g = jz.arcsgn(A.f, *o.sgk_, &end, srn);
    if (!g.oky_) return stratazip::cod::cer("sgnunwfal", "committed, but not signed: " + stratazip::cod::cln(stratazip::cod::txt(g)));   // batch 3
    A.x.end_ = end;
    return {};
}

// the second guard. A sync that would delete more than half of the tree's files (and at
// least five) stops and asks for --confirm-deletions: a folder emptied by mistake, a drive not
// mounted under it, must not empty the archive.
// R1c: the archive a writer holds open, as wid says it; and the check of one that must be the archive it was.
stratazip::stt::cnts cntof(arv& A, size_t n = size_t(-1)) { return stratazip::stt::cntof(A.f, A.x, n); }   //
// was: the archive as it was known; where it ends there still, its counts are taken from it, not read again.
S::wid whomak(arv& A, const S::wid* was = nullptr) {
    S::wid w;
    w.set_ = true;
    w.hid_ = A.x.prp_.hid_;
    if (w.hid_) std::memcpy(w.id_.data(), A.x.prp_.id_.data(), 16);
    w.sid_ = S::sid(A.f, A.x);
    w.gen_ = A.x.prp_.gen_;
    w.cmt_ = A.x.cmt_.size();
    w.tps_ = std::make_shared<std::set<QByteArray>>();
    w.tip_ = w.sid_;
    w.tps_->insert(w.tip_);
    for (const Z::jcmt& c : A.x.cmt_) { w.tip_ = w.sid_ + shk(c.sha_); w.tps_->insert(w.tip_); }
    w.cnt_ = was && was->set_ && was->tip_ == w.tip_ && !was->cnt_.empty() ? was->cnt_ : cntof(A);
    return w;
}
QString memday(qint64 ns) { return stratazip::stt::day(ns); }
// A change time a day ahead of the clock is not one: the clock was wrong when it was set, and it would be read at every pass from then on.
bool ctmok(qint64 c) { return c <= (QDateTime::currentMSecsSinceEpoch() + 86400000) * 1000000; }
QString whochk(arv& A, const S::opt& o, S::sts& s) {
    const S::wid& w = o.who_;
    if (!w.set_) return {};
    if (A.x.dmg_) return Z::jrnbad(A.x, stratazip::plt::nam(A.f));     // its last commits are past damage: that is what is wrong, not that it went back
    const QString arc = stratazip::plt::nam(A.f);
    const QByteArray sd = S::sid(A.f, A.x);
    if (w.hid_ ? !A.x.prp_.hid_ || std::memcmp(w.id_.data(), A.x.prp_.id_.data(), 16) != 0 : !A.x.prp_.hid_ && sd != w.sid_)   // one with no id gets it when it is compacted
        return stratazip::cod::cer("arcrplrfs", w.mem_ ? QString("another archive stands at %1 than the one this folder synced with on %2: nothing was written into it. Put the right one back (or mount its disk), or --new to go on with this one").arg(arc, memday(w.mem_))
                                                 : "another archive stands at " + arc + " than the one written there until now: nothing was written into it");
    const quint64 g = A.x.prp_.gen_, n = A.x.cmt_.size();
    const QByteArray tip = n ? sd + shk(A.x.cmt_.back().sha_) : sd;
    if (tip == w.tip_) return {};
    // by each writer's count, which a compaction keeps: behind where none is past what is known and some are short of it; written
    // elsewhere where some of each. An archive that names no writers: by its compactions and commits.
    const stratazip::stt::cnts c = w.cnt_.empty() ? stratazip::stt::cnts() : cntof(A);
    const bool low = g < w.gen_ || (g == w.gen_ && n < w.cmt_);
    const int r = w.tps_ && w.tps_->count(tip) ? -1 : w.tps_ && g == w.gen_ && low ? 2   // a run that saw every commit of it: an end it never saw is no older one
        : !c.empty() ? stratazip::stt::rel(c, w.cnt_) : low ? (w.mem_ ? -1 : 2) : 0;
    if (r < 0 && !o.old_)
        return stratazip::cod::cer("cmtoldrfs", QString("%1 went back: it had come to commit #%2%3, and %4. %6; nothing was written into it%5")
            .arg(arc).arg(w.cmt_).arg(w.mem_ ? " on " + memday(w.mem_) : QString())
            .arg(g < w.gen_ ? QString("is as it was before %1 compaction(s), at commit #%2").arg(w.gen_ - g).arg(n) : QString("ends at #%1").arg(n))
            .arg(w.mem_ ? ". Put the newer one back, or --accept-older to go on from this one" : "", stratazip::stt::wold(A.f.size(), A.x)));
    s.rpl_ = r == 2 || (r >= 0 && g == w.gen_ && w.cmt_ && (n < w.cmt_ || sd + shk(A.x.cmt_[size_t(w.cmt_ - 1)].sha_) != w.tip_));
    s.rsc_ = s.rpl_ || r < 0;                               // the bound on change times is by what went in here, and some of that is not in this one
    return {};
}

// R1c, the change guard (the thirteenth pass): files rewritten in place as noise, which is what a program that
// encrypts them leaves. A sample of a file's bytes is noise where its byte counts are as even as chance makes them (chi-square
// over 256 values: 255 give or take 23 for random bytes, whatever the length; any text, table or picture is far above).
bool nzbyt(const quint8* p, size_t n) {
    if (n < 32) return false;
    std::array<double, 256> c{};
    for (size_t i = 0; i < n; ++i) c[p[i]] += 1;
    double q = 0;
    for (double v : c) q += v * v;
    return q * 256 / double(n) - double(n) < 360;
}
// Held where more than half of the archive's files change in one pass, five at least, and most of those looked at were
// something and are noise now. At most 32 are looked at, spread over them all: the new one's first 16 KiB, then the old one's.
QString chggrd(const Z& z, arv& A, const QString& dir, const std::vector<std::pair<QByteArray, const Z::ient*>>& chg, const S::opt& o) {
    if (o.cfc_ || chg.size() < 5) return {};
    size_t fil = 0;
    for (int T : A.trs) for (const auto& [p, i] : A.lay(T)) if (A.x.ent_[i].m_.knd_ == Z::mfil) ++fil;
    if (chg.size() * 2 <= fil) return {};
    const size_t n = std::min<size_t>(chg.size(), 32), cap = 16384;
    size_t trn = 0;
    QStringList nms;
    Z::bcache cc(quint64(32) << 20);
    for (size_t k = 0; k < n; ++k) {
        if (trn + (n - k) <= n / 2) return {};             // most of them can no longer be
        const auto& [p, e] = chg[k * chg.size() / n];
        QFile f(jn(dir, p));
        if (!stratazip::plt::opn(f, QIODevice::ReadOnly)) continue;
        const QByteArray b = f.read(qint64(cap));
        if (!nzbyt(reinterpret_cast<const quint8*>(b.constData()), size_t(b.size()))) continue;
        std::vector<quint8> d;
        if (!z.dirread(A.f, A.x, *e, 0, std::min<quint64>(e->m_.siz_, cap), d, cc).oky_ || d.size() < 32 || nzbyt(d.data(), d.size())) continue;
        ++trn;
        if (nms.size() < 3) nms << Z::escnam(p);
    }
    if (trn * 2 <= n) return {};
    return stratazip::cod::cer("filchgrfs", QString("%1 of the archive's %2 files changed at once, and %3 of the %4 looked at turned to noise (%5, ...), as files do that a program has encrypted: nothing was done, "
                   "and the archive holds them as they were. If that is meant, run it again with --confirm-changes").arg(chg.size()).arg(fil).arg(trn).arg(n).arg(nms.join(", ")));
}

QString delgrd(int del, const arv& A, const S::opt& o) {
    if (o.cfd_ || del < 5) return {};
    int fil = 0;
    for (int T : A.trs) for (const auto& [p, i] : A.lay(T)) if (A.x.ent_[i].m_.knd_ == Z::mfil) ++fil;
    if (del * 2 <= fil) return {};
    return stratazip::cod::cer("delmnyrfs", QString("this sync would delete %1 of the archive's %2 files, more than half; nothing was done. If that is meant, "
                   "run it again with --confirm-deletions").arg(del).arg(fil));
}

// The bytes of a file at the same offsets differ from its old version where? Runs, nearby ones
// joined (a run costs 16 bytes of header); the old content read through the index.
bool patrun(const Z& z, arv& A, const Z::ient& old, const QString& abs, quint64 nsz, Z::bcache& c, std::vector<Z::jrun>& run, quint64& rb, h256& nsh) {
    QFile q(abs);
    if (!stratazip::plt::opn(q, QIODevice::ReadOnly)) return false;
    stratazip::cryprm::sha256ctx h;
    const quint64 osz = old.m_.siz_, cmn = std::min(osz, nsz), gap = 64;
    std::vector<quint8> od;
    QByteArray nd;
    run.clear(); rb = 0;
    bool in = false; quint64 rs = 0, last = 0;
    const quint64 stp = quint64(4) << 20;
    for (quint64 p = 0; p < nsz; p += stp) {
        const quint64 n = std::min(stp, nsz - p);
        nd = q.read(qint64(n));
        if (quint64(nd.size()) != n) return false;
        h.add(nd.constData(), size_t(n));
        if (p >= cmn) continue;
        od.clear();
        const quint64 on = std::min(n, cmn - p);
        if (!z.dirread(A.f, A.x, old, p, on, od, c).oky_ || od.size() != on) return false;
        for (quint64 i = 0; i < on; ++i) {
            if (quint8(nd[qsizetype(i)]) != od[i]) {
                const quint64 at = p + i;
                if (in && at - last <= gap) { last = at + 1; continue; }
                if (in) { run.push_back({rs, last - rs}); rb += last - rs; }
                in = true; rs = at; last = at + 1;
            }
        }
        if (run.size() > 65536) return false;
    }
    if (in) { run.push_back({rs, last - rs}); rb += last - rs; }
    if (nsz > cmn) {                                        // grown: everything past the old size
        if (!run.empty() && run.back().off_ + run.back().len_ + gap >= cmn) { rb -= run.back().len_; run.back().len_ = nsz - run.back().off_; rb += run.back().len_; }
        else { run.push_back({cmn, nsz - cmn}); rb += nsz - cmn; }
    }
    nsh = h.fin();
    return true;
}

// ==============================================================================
// the archive remembers. A folder synced two ways is a replica,
// named by 16 bytes; its record in the attic says the tree it last agreed with (a commit of this
// generation) and where its agreement differs from that tree (the overlay): a conflict left, a
// file it could not read, a time the folder keeps apart. The base of the three-way comparison is
// then the archive's own tree at that commit. Nothing is written in the folder but its files.
// ==============================================================================

// A path's agreed state: kind, mode, size, the folder's time, content and link; its lock's id.
struct cre {
    quint8      knd = 0;
    quint32     mod = 0;
    quint64     siz = 0;
    qint64      mtm = 0;                                    // the folder's time for it
    h256        sha{};
    QByteArray  lnk;
    QByteArray  trk;                                        // its lock's id (16 bytes), empty plain
};
bool creeq(const cre& a, const cre& b) {
    return a.knd == b.knd && a.mod == b.mod && a.siz == b.siz && a.mtm == b.mtm && a.sha == b.sha && a.lnk == b.lnk;
}
cre creof(const Z::mbr& m, qint64 fmt, const QByteArray& trk) {
    cre r;
    r.knd = m.knd_; r.mod = m.mod_; r.siz = m.siz_; r.mtm = fmt; r.sha = m.sha_; r.lnk = m.lnk_; r.trk = trk;
    return r;
}
// The agreed state and an archive's member the same, for the comparison and its quick check: a
// file by content, mode, size and time (the time is what spares it from hashing), a link by its
// target, a folder by its mode (its time moves with what is put in it).
bool cresame(const cre& c, const Z::mbr& m) {
    if (c.knd != m.knd_) return false;
    if (c.knd == Z::mfil) return c.siz == m.siz_ && (c.siz == 0 || c.sha == m.sha_) && c.mod == m.mod_ && c.mtm == m.mtm_;
    if (c.knd == Z::mlnk) return c.lnk == m.lnk_;
    return c.mod == m.mod_;
}

// The overlay: a path where the agreement differs from the tree the record names; abs, agreed
// absent where the tree has it.
struct ove {
    bool        abs = false;
    cre         c;
};
bool oveq(const std::map<QByteArray, ove>& a, const std::map<QByteArray, ove>& b) {
    if (a.size() != b.size()) return false;
    for (auto i = a.begin(), j = b.begin(); i != a.end(); ++i, ++j)
        if (i->first != j->first || i->second.abs != j->second.abs || (!i->second.abs && !creeq(i->second.c, j->second.c))) return false;
    return true;
}

// A replica's record. One in the plain attic (snc/rep/<name>), and one in each open lock's attic
// (snc/rep/<name>.<lock id>), sealed under the lock, for that lock's paths: what it says about
// them is as hidden as they are.
struct rep {
    bool                        ok  = false;
    QByteArray                  nam;                        // the replica's name, 16 bytes
    QByteArray                  lab;                        // the folder (its path, or --replica's name), UTF-8
    QByteArray                  mch;                        // the machine (its host name), UTF-8
    quint64                     gen = 0;                    // the archive's generation when written
    quint64                     num = 0;                    // the commit it agreed with: 0 the base
    QByteArray                  sha;                        // that commit's SHA-256; empty: the commit that holds this record
    qint64                      tim = 0;                    // when (ns since the epoch, UTC)
    quint64                     ino = 0, dev = 0;           // the folder: its inode, its device
    qint64                      btm = 0;                    //   and its birth time, where the file system gives it (0 not)
    std::map<QByteArray, ove>   ovl;
    std::set<QByteArray>        lks;                        // plain record: the locks (their ids) this folder had paths under
    quint64                     flg = 0;
    std::vector<Z::cel>         cel;                        // a later version's fields, kept by their rule
};
// the test hook's cells in the records (STRATAZIP_CELLS's "snc:<rule>"; the test feature, 63).
std::vector<int> snchk() {
    static const QByteArray v = stratazip::tst::env("STRATAZIP_CELLS");
    std::vector<int> o;
    for (const QByteArray& i : v.split(',')) if (i.size() == 5 && i.startsWith("snc:")) { const char k = i[4]; const int r = k == 'c' ? 0 : k == 'd' ? 1 : k == 'k' ? 2 : k == 'r' ? 3 : -1; if (r >= 0) o.push_back(r); }
    return o;
}
// what the records' cells forbid a writer of them: the first keep-out or must-read field, named.
QString repcel(const rep& r, const QByteArray& nm) {
    const Z::cel* c = nullptr;
    if (Z::celmax(r.cel, &c) < 2) return {};
    return stratazip::cod::cer("arcnewrfs", "the sync's record " + QString::fromUtf8(nm) + " holds a " + (Z::celrul(c->tag_) == 3 ? "must-read" : "keep-out") + " field of a later version (" + Z::celnam(c->tag_)
           + "): this version cannot write it faithfully: the tree reads, and a later version can sync or compact");
}
const quint64 rflstz = 1;                                   // an old .stratazip folder reported

// Varints and tagged fields, as the properties have them: an unknown tag is stepped over.
void vput(QByteArray& b, quint64 v) { while (v >= 0x80) { b += char(quint8(v) | 0x80); v >>= 7; } b += char(quint8(v)); }
bool vget(const QByteArray& b, qsizetype& at, quint64& v) {
    v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (at >= b.size()) return false;
        const quint8 c = quint8(b[at++]);
        v |= quint64(c & 0x7F) << s;
        if (!(c & 0x80)) return true;
    }
    return false;
}
void tput(QByteArray& b, quint64 tag, const QByteArray& v) { vput(b, tag); vput(b, quint64(v.size())); b += v; }
QByteArray vb(quint64 v) { QByteArray b; vput(b, v); return b; }
quint64 zz(qint64 v) { return (quint64(v) << 1) ^ quint64(v >> 63); }
qint64 uz(quint64 v) { return qint64(v >> 1) ^ -qint64(v & 1); }

QByteArray repput(const rep& r) {
    QByteArray b;
    tput(b, 1, vb(1));                                      // the record's version
    tput(b, 2, r.nam);
    if (!r.lab.isEmpty()) tput(b, 3, r.lab);
    if (!r.mch.isEmpty()) tput(b, 4, r.mch);
    tput(b, 5, vb(r.gen));
    tput(b, 6, vb(r.num));
    if (!r.sha.isEmpty()) tput(b, 7, r.sha);
    tput(b, 8, vb(zz(r.tim)));
    if (r.ino || r.btm) tput(b, 9, vb(r.ino) + vb(r.dev) + vb(zz(r.btm)));
    for (const auto& [p, o] : r.ovl) {
        QByteArray v = vb(quint64(p.size())) + p;
        v += char(o.abs ? 1 : 0);
        if (!o.abs) {
            v += char(o.c.knd);
            v += vb(o.c.mod) + vb(o.c.siz) + vb(zz(o.c.mtm));
            if (o.c.knd == Z::mfil) v += shk(o.c.sha);
            v += vb(quint64(o.c.lnk.size())) + o.c.lnk;
        }
        tput(b, 10, v);
    }
    for (const QByteArray& l : r.lks) tput(b, 11, l);
    if (r.flg) tput(b, 12, vb(r.flg));
    // a later version's fields this record carries (a writer that rewrites it keeps the carry ones
    // and leaves the drop ones out: the caller passes only what goes on), and the test hook's.
    for (const auto& c : r.cel) tput(b, c.tag_, c.val_);
    for (const int k : snchk()) { bool d = false; for (const auto& c : r.cel) d = d || c.tag_ == quint64(128 + 4 * 63 + k); if (!d) tput(b, quint64(128 + 4 * 63 + k), QByteArrayLiteral("replica")); }
    return b;
}

bool repget(const QByteArray& b, rep& r, const QByteArray& trk = {}) {
    r = rep{};
    qsizetype at = 0;
    while (at < b.size()) {
        quint64 tag = 0, len = 0;
        if (!vget(b, at, tag) || !vget(b, at, len) || len > quint64(b.size() - at)) return false;
        const QByteArray v = b.mid(at, qsizetype(len));
        at += qsizetype(len);
        qsizetype k = 0;
        quint64 x = 0, y = 0, z2 = 0;
        switch (tag) {
        case 2:  r.nam = v; break;
        case 3:  r.lab = v; break;
        case 4:  r.mch = v; break;
        case 5:  if (!vget(v, k, r.gen)) return false; break;
        case 6:  if (!vget(v, k, r.num)) return false; break;
        case 7:  r.sha = v; break;
        case 8:  if (!vget(v, k, x)) return false; r.tim = uz(x); break;
        case 9:  if (!vget(v, k, x) || !vget(v, k, y) || !vget(v, k, z2)) return false; r.ino = x; r.dev = y; r.btm = uz(z2); break;
        case 10: {
            quint64 pl = 0;
            if (!vget(v, k, pl) || pl > quint64(v.size() - k)) return false;
            const QByteArray p = v.mid(k, qsizetype(pl));
            k += qsizetype(pl);
            if (k >= v.size()) return false;
            ove o;
            o.abs = v[k++] & 1;
            if (!o.abs) {
                if (k >= v.size()) return false;
                o.c.knd = quint8(v[k++]);
                quint64 md = 0, sz = 0, mt = 0, ll = 0;
                if (!vget(v, k, md) || !vget(v, k, sz) || !vget(v, k, mt)) return false;
                o.c.mod = quint32(md); o.c.siz = sz; o.c.mtm = uz(mt);
                if (o.c.knd == Z::mfil) { if (v.size() - k < 32) return false; std::memcpy(o.c.sha.data(), v.constData() + k, 32); k += 32; }
                if (!vget(v, k, ll) || ll > quint64(v.size() - k)) return false;
                o.c.lnk = v.mid(k, qsizetype(ll));
                o.c.trk = trk;
            }
            r.ovl[p] = std::move(o);
            break;
        }
        case 11: if (v.size() == 16) r.lks.insert(v); break;
        case 12: if (!vget(v, k, r.flg)) return false; break;
        case 1:  break;                                     // the version (1)
        default: { Z::cel c; c.tag_ = tag; c.val_ = v; r.cel.push_back(std::move(c)); break; }   // a later version's: stepped over, kept
        }
    }
    r.ok = r.nam.size() == 16;
    return r.ok;
}

QByteArray repnam(const QByteArray& nm, const QByteArray& lk = {}) { return "snc/rep/" + nm.toHex() + (lk.isEmpty() ? QByteArray() : "." + lk.toHex()); }
QByteArray basnam(const h256& h, const QByteArray& lk = {}) { return "snc/bas/" + (lk.isEmpty() ? QByteArray() : lk.toHex() + "/") + shk(h).toHex(); }
QByteArray lidb(const stratazip::sel::lid& l) { return QByteArray(reinterpret_cast<const char*>(l.data()), 16); }

// This machine: /etc/machine-id (systemd's, D-Bus's), a Mac's platform UUID (M1a), else its
// host name.
QByteArray machid() {
    const QByteArray d = stratazip::plt::machid();
    return d.isEmpty() ? QSysInfo::machineHostName().toUtf8() : d;
}

// A replica's name: a hash of the archive's id, this machine and the folder's path; or of the name
// --replica gives (a folder that moves keeps it).
QByteArray repid(const Z::idx& x, const QString& dir, const QString& name) {
    stratazip::cryprm::sha256ctx h;
    const char tag[] = "stratazip replica";
    h.add(tag, sizeof tag);
    h.add(x.prp_.id_.data(), 16);
    if (!name.isEmpty()) { const QByteArray n = "name:" + name.toUtf8(); h.add(n.constData(), size_t(n.size())); }
    else {
        const QByteArray m = machid(), d = nat(stratazip::plt::cnp(dir).isEmpty() ? stratazip::plt::abp(dir) : stratazip::plt::cnp(dir));
        h.add(m.constData(), size_t(m.size()));
        h.add("", 1);
        h.add(d.constData(), size_t(d.size()));
    }
    const h256 r = h.fin();
    return QByteArray(reinterpret_cast<const char*>(r.data()), 16);
}

// What the folder is: its inode, device and birth time (statx; a Mac's st_birthtimespec). A
// folder deleted and made again, or another at its path, is another inode, or another birth.
bool dirid(const QString& dir, quint64& ino, quint64& dev, qint64& btm) { return stratazip::plt::dirid(nat(dir), ino, dev, btm); }
bool idsame(const rep& r, quint64 ino, qint64 btm) {
    if (r.ino && ino && r.ino != ino) return false;
    if (r.btm && btm && r.btm != btm) return false;
    return true;
}

// An attic member, whole, by name (lk: its lock's index in x.lks_, -1 the plain attic's).
bool atcget(const Z& z, QIODevice& f, const Z::idx& x, const QByteArray& nm, int lk, QByteArray& out, size_t* ent = nullptr) {
    const auto i = x.atl_.byp_.find(nm);
    if (i == x.atl_.byp_.end() || x.ent_[i->second].alk_ != lk) return false;
    Z::bcache c(quint64(16) << 20);
    if (!arcall(z, f, x, x.ent_[i->second], c, out).isEmpty()) return false;
    if (ent) *ent = i->second;
    return true;
}

// R1f: --rotate makes another lock by the same name and leaves the old one no paths. What a folder agreed on of them is still in
// the old one's attic: the lock that took li's place, or -1.
int tookby(const Z::idx& x, int li) {
    if (li < 0 || !x.lks_[size_t(li)].opn_) return -1;
    if (const auto i = x.lyr_.find(li); i != x.lyr_.end() && !i->second.byp_.empty()) return -1;
    for (size_t k = x.lks_.size(); k-- > size_t(li) + 1;) if (x.lks_[k].opn_ && x.lks_[k].nam_ == x.lks_[size_t(li)].nam_) return int(k);
    return -1;
}

// Where commit k's entry ends (k commits kept): the next entry's start, or the good end.
qint64 cendx(const Z::idx& x, size_t k) {
    if (k < x.cmt_.size()) return x.cmt_[k].at_ - qint64(x.cmt_[k].len_);
    return x.end_;
}
// The commit an offset is in (0: the base).
quint64 cmtof(const Z::idx& x, qint64 at) {
    for (const Z::jcmt& c : x.cmt_) if (c.at_ > at) return c.num_;
    return x.cmt_.empty() ? 0 : x.cmt_.back().num_ + 1;
}
// Nothing after offset at changed a tree: only attic and search segments follow.
bool treesame(const Z::idx& x, qint64 at) {
    for (const Z::isg& g : x.sgs_) if (g.hat_ >= at && !g.atc_ && !g.srh_) return false;
    return true;
}
// A record's commit is this archive's: its generation, the commit there, its hash (or, named as
// the commit that holds the record, the record in it).
bool refok(const Z::idx& x, const rep& r, size_t ri) {
    if (!r.ok || r.gen != x.prp_.gen_ || r.num > x.cmt_.size()) return false;
    if (r.num == 0) return true;
    if (x.cmt_[size_t(r.num - 1)].num_ != r.num) return false;
    if (!r.sha.isEmpty()) return r.sha.size() == 32 && shk(x.cmt_[size_t(r.num - 1)].sha_) == r.sha;
    const Z::ient& e = x.ent_[ri];
    return e.sg_ >= 0 && cmtof(x, x.sgs_[size_t(e.sg_)].hat_) == r.num;
}

// The tree a record names: x itself when nothing since changed a tree, else the archive as it
// stood at that commit (an index of the file's first bytes; the journal still holds it).
struct tvw {
    const Z::idx*                   x = nullptr;
    std::unique_ptr<pfx>            pv;
    std::unique_ptr<Z::idx>         own;
};
QString viewof(const Z& zr, QIODevice& f, const Z::idx& x, quint64 num, tvw& v) {
    const qint64 at = cendx(x, size_t(num));
    if (treesame(x, at)) { v.x = &x; return {}; }
    v.pv = std::make_unique<pfx>(f, at);
    if (!stratazip::plt::opn(*v.pv, QIODevice::ReadOnly)) return stratazip::cod::cer("arcunrfal", "cannot read the archive as it stood");
    v.own = std::make_unique<Z::idx>();
    const Z::rsl r = zr.idxopn(*v.pv, *v.own);
    if (!r.oky_) return stratazip::cod::dft("arcunrfal", "the archive at commit #" + QString::number(num) + ": " + stratazip::cod::txt(r));
    v.x = v.own.get();
    return {};
}
// A tree of an index by its lock's id (empty: the plain tree); none if the lock is not open.
const std::map<QByteArray, size_t>& layx(const Z::idx& x, const QByteArray& lid, bool byc = false) {
    static const std::map<QByteArray, size_t> none;
    if (lid.isEmpty()) return byc ? (x.lyo_ ? x.pln_.byc_ : x.byc_) : (x.lyo_ ? x.pln_.byp_ : x.byp_);
    stratazip::sel::lid l;
    std::memcpy(l.data(), lid.constData(), 16);
    const int li = x.lkof(l);
    if (li < 0 || !x.lks_[size_t(li)].opn_) return none;
    const auto i = x.lyr_.find(li);
    return i == x.lyr_.end() ? none : (byc ? i->second.byc_ : i->second.byp_);
}

// The agreement of a record, path by path, against a tree: the overlay that makes the tree say it.
// ag: the agreed paths of one tree; L: the tree (its members in x); pred: what an entry not yet
// written does to it (a path written, or tombstoned: knd 0xFF). Paths skip() names are not looked at.
std::map<QByteArray, ove> ovlof(const std::map<QByteArray, cre>& ag, const Z::idx& x, const std::map<QByteArray, size_t>& L,
                               const std::map<QByteArray, Z::mbr>& pred, const std::function<bool(const QByteArray&)>& skip) {
    std::map<QByteArray, ove> o;
    auto mof = [&](const QByteArray& p) -> const Z::mbr* {
        const auto q = pred.find(p);
        if (q != pred.end()) return q->second.knd_ == 0xFF ? nullptr : &q->second;
        const auto i = L.find(p);
        return i == L.end() ? nullptr : &x.ent_[i->second].m_;
    };
    for (const auto& [p, c] : ag) {
        const Z::mbr* m = mof(p);
        if (!m || !cresame(c, *m)) o[p] = ove{false, c};
    }
    auto absent = [&](const QByteArray& p) { if (!ag.count(p) && !skip(p) && mof(p)) o[p] = ove{true, {}}; };
    for (const auto& [p, i] : L) absent(p);
    for (const auto& [p, m] : pred) absent(p);
    return o;
}

// The compaction's settings (--replica-age, --forget-replicas), and its keeper of records.
int         cmpage = 180;
bool        cmpfgt = false;

// Run by every compaction (registered below): each record is rebased onto the new base, which is
// the live tree: its overlay becomes the paths where its agreement differs from that tree, and the
// texts a merge would need that the new base will not hold stay in the attic as bases. A replica
// not seen for --replica-age days goes, with its bases; --forget-replicas lets them all go.
QString keeper(const Z& z, QIODevice& in, const Z::idx& x, std::vector<Z::atced>& out) {
    struct rr { QByteArray nam; int li; size_t ent; rep r; };
    std::vector<rr> recs;
    std::map<std::pair<int, QByteArray>, size_t> bases;
    for (const auto& [p, i] : x.atl_.byp_) {
        const int li = x.ent_[i].alk_;
        if (p.startsWith("snc/rep/")) {
            rr a{p, li, i, {}};
            QByteArray d;
            Z::bcache c(quint64(16) << 20);
            const QByteArray lid = li < 0 ? QByteArray() : lidb(x.lks_[size_t(li)].id_);
            if (!arcall(z, in, x, x.ent_[i], c, d).isEmpty() || !repget(d, a.r, lid)) { out.push_back({p, li, true, {}}); continue; }
            recs.push_back(std::move(a));
        } else if (p.startsWith("snc/bas/")) bases[{li, p}] = i;
    }
    if (recs.empty() && bases.empty()) return {};
    // STRATAZIP_P14SKEW=<days>: a test hook, the compaction run as if that many days later (--replica-age's check)
    const qint64 nowns = QDateTime::currentMSecsSinceEpoch() * 1000000 + stratazip::tst::ival("STRATAZIP_P14SKEW") * qint64(86400) * 1000000000;
    std::set<QByteArray> live;                              // replicas whose plain record stays
    for (const rr& a : recs)
        if (a.li < 0 && !cmpfgt && !(cmpage > 0 && nowns - a.r.tim > qint64(cmpage) * 86400 * 1000000000)) live.insert(a.r.nam);
    // R1e-1 (and 1.2.3): a path a lock took from the plain tree (--seal, or sealed on the drive) leaves the plain records too, with the
    // text a merge would need of it: they kept its name, and up to 1 MiB of its text, in clear after the compaction that
    // drops the plain copy. Taken: a lock open here holds it, or held it in the commit that deleted it from the plain tree;
    // or that commit has data of a lock not open here.What the folder agreed on goes with it, into its record under that
    // lock, where that is open: left out, the folder met the path as one both sides have, and its old permissions won over
    // the ones another folder had given it since. (A lock not open: left out.)
    std::map<QByteArray, size_t> lst;                       // a path the journal's plain part names -> the last commit that does
    std::map<size_t, std::map<QByteArray, int>> sin;        // a commit -> the paths open locks' segments name in it, and the lock
    std::set<size_t> sop;                                   //   with data of a lock not open
    if (!x.lks_.empty())
        for (const Z::isg& g : x.sgs_) {
            if (g.hat_ < x.bse_ || g.srh_ || g.atc_) continue;
            const size_t k = size_t(std::upper_bound(x.cmt_.begin(), x.cmt_.end(), g.hat_, [](qint64 at, const Z::jcmt& c) { return at < c.at_; }) - x.cmt_.begin());
            if (g.lck_ < 0) { for (const Z::mbr& m : g.mbr_) lst[m.pth_] = k; }
            else if (g.opq_) sop.insert(k);
            else for (const Z::mbr& m : g.mbr_) sin[k][m.pth_] = g.lck_;
        }
    // A path gone before the folder it lay in was sealed goes with that folder (stories.py 8249, in every release since 1.2.0): kept in clear for a
    // folder that has not synced since, it named the sealed folder and itself.
    std::function<int(const QByteArray&)> taken = [&](const QByteArray& p) -> int {   // the lock that took it; -2: one not open here; -1: none
        if (x.lks_.empty() || layx(x, {}).count(p)) return -1;
        for (const auto& [li, L] : x.lyr_) if (x.lks_[size_t(li)].opn_ && L.byp_.count(p)) return li;
        if (const auto i = lst.find(p); i != lst.end()) {
            const auto j = sin.find(i->second);
            if (j != sin.end()) if (const auto q = j->second.find(p); q != j->second.end()) return q->second;
            if (sop.count(i->second)) return -2;
        }
        if (const int f = Z::lckfor(x, p); f >= 0) return x.lks_[size_t(f)].opn_ ? f : -2;   // where it would go, made now
        const QByteArray up = parent(p);
        return up.isEmpty() ? -1 : taken(up);
    };
    std::set<std::pair<int, QByteArray>> need;
    std::map<std::pair<int, QByteArray>, QByteArray> add;
    // the texts a merge would need of what a record says, that the new base will not hold: src, the tree they are read from
    auto basof = [&](int li, const std::map<QByteArray, ove>& ov, const Z::idx& vx, const QByteArray& src) {
        const QByteArray lid = li < 0 ? QByteArray() : lidb(x.lks_[size_t(li)].id_);
        // what the new base will hold is the live tree's content, not every version the old file held
        std::set<QByteArray> LC;
        for (const auto& [p, i] : layx(x, lid)) if (x.ent_[i].m_.knd_ == Z::mfil) LC.insert(shk(x.ent_[i].m_.sha_));
        for (const auto& [p, o] : ov) {
            if (o.abs || o.c.knd != Z::mfil || o.c.siz == 0 || o.c.siz > (1 << 20) || LC.count(shk(o.c.sha))) continue;
            // R1f: a plain file moved into a sealed folder: its text isn't kept in clear for a folder that hasn't synced since. Neither where the path is gone
            // (gone on one side and changed on the other is no merge: nothing would read it), nor where a lock holds it now (that conflict keeps both).
            if (li < 0 && !layx(x, lid).count(p)) continue;
            const QByteArray sk = shk(o.c.sha);
            if (li < 0 && std::any_of(x.lks_.begin(), x.lks_.end(), [&](const auto& K) { return K.opn_ && layx(x, lidb(K.id_), true).count(sk); })) continue;
            const QByteArray bn = basnam(o.c.sha, lid);
            if (need.count({li, bn})) continue;
            if (bases.count({li, bn})) { need.insert({li, bn}); continue; }
            const auto& OC = layx(vx, src, true);
            const auto j = OC.find(shk(o.c.sha));
            const auto k = bases.find({-1, basnam(o.c.sha)});   // or one an earlier compaction kept beside the plain record
            if (j == OC.end() && (li < 0 || k == bases.end())) continue;   // not held: that conflict keeps both, as any without a base
            QByteArray d;
            Z::bcache c(quint64(16) << 20);
            if (arcall(z, in, j == OC.end() ? x : vx, j == OC.end() ? x.ent_[k->second] : vx.ent_[j->second], c, d).isEmpty() && S::istxt(d)) { need.insert({li, bn}); add[{li, bn}] = d; }
        }
    };
    std::stable_sort(recs.begin(), recs.end(), [](const rr& a, const rr& b) { return (a.li < 0) > (b.li < 0); });   // the plain ones first
    std::map<std::pair<QByteArray, int>, std::pair<qint64, std::map<QByteArray, cre>>> mov;   // (replica, lock) -> when, and what its plain record said of paths that lock took
    for (const rr& a : recs) {
        if (!live.count(a.r.nam) || !refok(x, a.r, a.ent)) { out.push_back({a.nam, a.li, true, {}}); continue; }
        const QByteArray lid = a.li < 0 ? QByteArray() : lidb(x.lks_[size_t(a.li)].id_);
        const int tk = tookby(x, a.li);                     // R1f: its lock given a new key: what it says goes on under the new one, unless a newer word is there
        if (tk >= 0 && std::any_of(recs.begin(), recs.end(), [&](const rr& b) { return b.li == tk && b.r.nam == a.r.nam; })) { out.push_back({a.nam, a.li, true, {}}); continue; }
        tvw v;
        if (!viewof(z, in, x, a.r.num, v).isEmpty()) { out.push_back({a.nam, a.li, true, {}}); continue; }
        const auto& L = layx(x, lid);
        std::map<QByteArray, ove> nov;
        if (tk >= 0) {
            const QByteArray ln = lidb(x.lks_[size_t(tk)].id_);
            std::map<QByteArray, cre> ag;
            for (const auto& [p, i] : layx(*v.x, lid)) ag[p] = creof(v.x->ent_[i].m_, v.x->ent_[i].m_.mtm_, ln);
            for (const auto& [p, o] : a.r.ovl) { if (o.abs) ag.erase(p); else { cre c = o.c; c.trk = ln; ag[p] = c; } }
            basof(tk, ovlof(ag, x, layx(x, ln), {}, [](const QByteArray&) { return false; }), *v.x, lid);
            auto& w = mov[{a.r.nam, tk}];
            w.first = std::max(w.first, a.r.tim);
            for (const auto& [p, c] : ag) w.second.insert({p, c});
            out.push_back({a.nam, a.li, true, {}});
            continue;
        }
        if (v.x == &x) nov = a.r.ovl;                       // nothing changed the trees since: its overlay holds
        else {
            std::map<QByteArray, cre> ag;                   // its agreement, path by path
            const auto& O = layx(*v.x, lid);
            for (const auto& [p, i] : O) ag[p] = creof(v.x->ent_[i].m_, v.x->ent_[i].m_.mtm_, lid);
            for (const auto& [p, o] : a.r.ovl) { if (o.abs) ag.erase(p); else ag[p] = o.c; }
            // a path new since then is new to the folder too: agreed absent (it must not read as deleted)
            nov = ovlof(ag, x, L, {}, [](const QByteArray&) { return false; });
        }
        std::map<int, std::map<QByteArray, ove>> tl;        // the locks its record now goes on under, and what goes
        if (a.li < 0) for (auto i = nov.begin(); i != nov.end();) {
            const int li = taken(i->first);
            if (li == -1) { ++i; continue; }
            if (li >= 0 && !i->second.abs) {
                cre c = i->second.c; c.trk = lidb(x.lks_[size_t(li)].id_);
                tl[li][i->first] = ove{false, c};
                auto& w = mov[{a.r.nam, li}]; w.first = a.r.tim; w.second[i->first] = c;
            }
            i = nov.erase(i);
        }
        else if (const auto w = mov.find({a.r.nam, a.li}); w != mov.end()) {   // what its plain record handed over
            for (const auto& [p, c] : w->second.second) {
                const auto m = L.find(p);
                if (m != L.end() && cresame(c, x.ent_[m->second].m_)) nov.erase(p); else nov[p] = ove{false, c};
            }
            mov.erase(w);
        }
        for (const auto& [li, o] : tl) basof(li, o, *v.x, {});
        basof(a.li, nov, *v.x, lid);
        rep n = a.r;
        { const QString ce = repcel(n, a.nam); if (!ce.isEmpty()) return ce; }   //
        { std::vector<Z::cel> k; for (const auto& c : n.cel) if (Z::celrul(c.tag_) == 0) k.push_back(c); n.cel = std::move(k); }   // rebased, so rewritten
        n.ovl = std::move(nov);
        n.gen = x.prp_.gen_ + 1;
        n.num = 1;                                          // the compaction's first commit, which carries the attic
        n.sha.clear();
        for (const auto& [li, o] : tl) n.lks.insert(lidb(x.lks_[size_t(li)].id_));
        out.push_back({a.nam, a.li, false, repput(n)});
    }
    for (const auto& [k, w] : mov) {                        // a folder that had no record under that lock (it had not synced since)
        const QByteArray lid = lidb(x.lks_[size_t(k.second)].id_), nm = repnam(k.first, lid);
        rep n;
        n.nam = k.first; n.gen = x.prp_.gen_ + 1; n.num = 1; n.tim = w.first;
        n.ovl = ovlof(w.second, x, layx(x, lid), {}, [](const QByteArray&) { return false; });
        out.erase(std::remove_if(out.begin(), out.end(), [&, li = k.second](const Z::atced& o) { return o.lk_ == li && o.pth_ == nm; }), out.end());
        out.push_back({nm, k.second, false, repput(n)});
    }
    for (const auto& [k, d] : add) out.push_back({k.second, k.first, false, d});
    for (const auto& [k, i] : bases) if (!need.count(k)) out.push_back({k.second, k.first, true, {}});
    return {};
}
const bool atkreg = (Z::setatk(keeper), true);

// ==============================================================================
// Into the folder: atomic writes, each target checked again just before it is replaced
// ==============================================================================

// The target as it was scanned (or absent) still? Unison's rule.
bool still(const QByteArray& abs, const fen* was) {
    Z::mbr now;
    const bool is = stt(abs, now);
    if (!was) return !is;
    if (was->m.knd_ == Z::mdir) return is && now.knd_ == Z::mdir;   // a folder's time moves with what is put in it
    return is && samestat(now, was->m);
}

void setmt(const QByteArray& abs, const Z::mbr& m) {
    if (m.knd_ != Z::mlnk) ::chmod(abs.constData(), mode_t(m.mod_ & 07777));
    struct timespec ts[2];
    ts[0].tv_sec = ts[1].tv_sec = time_t(m.mtm_ / 1000000000);
    ts[0].tv_nsec = ts[1].tv_nsec = long(m.mtm_ % 1000000000);
    ::utimensat(AT_FDCWD, abs.constData(), ts, AT_SYMLINK_NOFOLLOW);
}

QByteArray tmpnam(const QByteArray& abs) {
    const int i = abs.lastIndexOf('/');
    return abs.left(i + 1) + "." + abs.mid(i + 1).left(100) + ".stz-tmp-" + QByteArray::number(QRandomGenerator::global()->generate(), 16);
}

// Make the folders above rel (and record them in made).
bool mkparents(const QString& root, const QByteArray& rel) {
    const QByteArray p = parent(rel);
    if (p.isEmpty()) return true;
    return stratazip::plt::mkp(jn(root, p));
}

// A file, link or folder of the archive written at rel: through a temporary name and a rename. 0
// done, 1 left (the target changed since the scan), -1 an error (why).
int putent(const Z& z, arv& A, Z::bcache& c, const QString& root, const QByteArray& rel, const Z::ient& e, const fen* was, bool fsy, const QByteArray* mem, quint64& pby, QString& why) {
    const QByteArray abs = nat(jn(root, rel));
    if (!mkparents(root, rel)) { why = stratazip::cod::cer("outunwfal", "cannot make the folders above " + Z::escnam(rel)); return -1; }
    if (e.m_.knd_ == Z::mdir) {
        Z::mbr w = e.m_;
        w.mod_ |= 0700;                                    // its own permissions once what goes in it is in (two()'s last step): a read-only folder's would keep it out
        if (was && was->m.knd_ == Z::mdir) { setmt(abs, w); return 0; }
        if (!still(abs, was)) return 1;
        if (was && ::unlink(abs.constData()) != 0) { why = stratazip::cod::cer("outunwfal", "cannot replace " + Z::escnam(rel)); return -1; }
        if (::mkdir(abs.constData(), mode_t(e.m_.mod_ & 07777) | 0700) != 0 && errno != EEXIST) { why = stratazip::cod::cer("outunwfal", "cannot make " + QString::fromUtf8(rel)); return -1; }
        setmt(abs, w);
        return 0;
    }
    const QByteArray tmp = tmpnam(abs);
    if (e.m_.knd_ == Z::mlnk) {
        if (::symlink(e.m_.lnk_.constData(), tmp.constData()) != 0) { why = stratazip::cod::cer("outunwfal", "cannot make a link at " + QString::fromUtf8(rel)); return -1; }
    } else if (e.m_.spc_ && e.m_.spc_ <= 4 && ::mknod(tmp.constData(), (e.m_.spc_ == 1 ? S_IFIFO : e.m_.spc_ == 2 ? S_IFSOCK : e.m_.spc_ == 3 ? S_IFCHR : S_IFBLK) | 0600,
                                                       e.m_.spc_ >= 3 ? dev_t(e.m_.dev_) : 0) == 0) {
        // a special file made as it was kept; where mknod is refused (a device, not
        // root), the empty file it is kept as, below, as -d does
    } else {
        const int fd = ::open(tmp.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) { why = stratazip::cod::cer("outunwfal", "cannot write beside " + Z::escnam(rel)); return -1; }
        bool ok = true;
        auto put = [&](const quint8* p, size_t n) {
            for (size_t w = 0; w < n;) { const ssize_t k = ::write(fd, p + w, n - w); if (k <= 0) { ok = false; return false; } w += size_t(k); }
            pby += n;
            return true;
        };
        if (mem) {
            if (shaof(*mem) != e.m_.sha_ && !mem->isEmpty()) ok = false;
            else put(reinterpret_cast<const quint8*>(mem->constData()), size_t(mem->size()));
        } else {
            const QString er = arcrd(z, A.f, A.x, e, c, put);
            if (!er.isEmpty()) { why = er; ok = false; }
        }
        if (ok && fsy) ok = fsyncfd(fd);
        ::close(fd);
        if (!ok) { ::unlink(tmp.constData()); if (why.isEmpty()) why = stratazip::cod::cer("outunwfal", "cannot write " + Z::escnam(rel)); return -1; }
    }
    setmt(tmp, e.m_);
    // checked again just before it replaces anything (Unison's rule): a target changed meanwhile is
    // left, and the change taken by the next pass
    if (!still(abs, was)) { ::unlink(tmp.constData()); return 1; }
    if (was && was->m.knd_ == Z::mdir) {
        if (::rmdir(abs.constData()) != 0) { ::unlink(tmp.constData()); return 1; }
    }
    if (::rename(tmp.constData(), abs.constData()) != 0) { ::unlink(tmp.constData()); why = stratazip::cod::cer("outunwfal", "cannot rename into " + QString::fromUtf8(rel)); return -1; }
    return 0;
}

// A path removed from the folder, if it is still as scanned; a folder only when empty. 0 done, 1
// left.
int rement(const QString& root, const QByteArray& rel, const fen& was) {
    const QByteArray abs = nat(jn(root, rel));
    if (!still(abs, &was)) return 1;
    if (was.m.knd_ == Z::mdir) return ::rmdir(abs.constData()) == 0 ? 0 : 1;
    return ::unlink(abs.constData()) == 0 ? 0 : 1;
}

// ==============================================================================
// Opening and making the archive
// ==============================================================================

// An archive made from nothing: an empty base (a fresh archive of an empty folder), then the
// first pass writes the tree as an entry and compacts it.
QString mkempty(const Z& z, const QString& arc) {
    const QString td = QDir::tempPath() + "/stz-snc-empty-" + QString::number(QRandomGenerator::global()->generate(), 16);
    if (!stratazip::plt::mkp(td)) return stratazip::cod::cer("arcunwrfs", "cannot make " + td);
    stratazip::plt::sav o(arc);
    QString why;
    if (!stratazip::plt::opn(o, QIODevice::WriteOnly)) why = stratazip::cod::cer("arcunwrfs", "cannot write " + arc + ": " + stratazip::plt::qtwhy(o));
    else {
        const Z::rsl r = z.direnc(td, o);
        if (!r.oky_) { why = r.msg_; o.cancelWriting(); }
        else if (!o.commit()) why = stratazip::cod::cer("arcunwfal", "cannot write " + arc + ": " + stratazip::plt::qtwhy(o));
    }
    QDir(td).removeRecursively();
    return why;
}

// The archive opened for a pass (read and write, locked; or read only for a plan) and indexed.
QString arcopn(const Z& z, const QString& arc, bool rw, arv& A) {
    A.f.setFileName(arc);
    if (!stratazip::plt::opn(A.f, rw ? QIODevice::ReadWrite | QIODevice::ExistingOnly : QIODevice::OpenMode(QIODevice::ReadOnly))) return stratazip::cod::cer(rw ? "arcunwrfs" : "arcunrrfs", "cannot open " + arc + ": " + stratazip::plt::qtwhy(A.f));
    if (Z::arckind(A.f) != 2) return stratazip::cod::cer("arckndrfs", arc + " is not a directory archive");
    if (rw && !Z::jrnlck(A.f)) return stratazip::cod::cer("arcbsyrfs", "another writer holds " + arc + " (a writable mount, a watch, a sync or a compaction)");
    Z::rsl r;
    { Z::ckpon on; r = z.idxopn(A.f, A.x); }                // a sync opens from the commit index
    if (!r.oky_) return stratazip::cod::txt(r);
    A.trees();
    return {};
}

// R1e-1: what a pass's options say of where new paths go, and each lock's own word.
QString arvopt(const Z& z, arv& A, const S::opt& o) {
    z.clmrd(A.f, A.x);
    A.pok = o.pok_;
    A.setcla();
    if (o.tlk_.isEmpty()) return {};
    for (size_t i = 0; i < A.x.lks_.size(); ++i) if (A.x.lks_[i].nam_ == o.tlk_ && (A.nam < 0 || A.x.lks_[i].sgn_)) A.nam = int(i);
    if (A.nam < 0) return stratazip::cod::cer("lckmisrfs", "no lock named " + QString::fromUtf8(o.tlk_) + " in the archive (--locks lists them). Nothing written");
    return {};
}

QString lkmsg(const arv& A) {
    return stratazip::cod::cer("lckclsrfs", "the archive has locks not open here (" + A.shut().join(", ") + "): a file of the folder could be at a path one of "
           "them holds, and would go into the plain tree. Give their keys (-p, --key), or --plain-ok to sync anyway");
}

// R1e-1: nothing in clear, several locks, none for everything, and new paths in no folder of theirs: not known where.
QString mnyrfs(const arv& A, const S::sts& s) {
    QStringList l;
    for (const auto& L : A.x.lks_) l << QString::fromUtf8(L.nam_);
    return stratazip::cod::cer("lckmnyrfs", QString("everything in the archive is under a lock, and %1 new path(s) of the folder are in no folder one of them is for (%2%3): which of its locks (%4) is meant is not "
                                              "known. Nothing written. --lock <name> says it, once; --seal <archive> . --lock <name> says it in the archive, for good; --plain-ok has them in clear")
                                          .arg(s.npl_).arg(s.npn_.join("; ")).arg(s.npl_ > s.npn_.size() ? "; ..." : "").arg(l.join(", ")));
}

// R1f: what a pass leaves out: what the archive remembers, with --exclude's added and --no-exclude's taken off; and
// what a change of it writes: the archive's properties (jz's next entry amends them), or, where everything is under a lock, a
// member of that lock's attic (w), the properties then saying only that there is one.
struct exl {
    std::vector<QByteArray>     was, nxt;                   // remembered; and after this pass
    bool                        chg = false;                // something to write
    std::vector<atw>            w;
    QStringList all() const { QStringList l; for (const QByteArray& p : nxt) l << stratazip::plt::dec(p); return l; }
};
bool exchas(const std::vector<QByteArray>& v, const QByteArray& p) { return std::find(v.begin(), v.end(), p) != v.end(); }

// What an open archive remembers (clmrd done); shut: a list is there that is not read here.
std::vector<QByteArray> excrd(const Z::idx& x, bool& shut) {
    std::vector<QByteArray> v = x.prp_.exc_;
    bool any = false;
    for (const auto& L : x.lks_) if (L.hex_) { any = true; for (const QByteArray& p : L.exc_) if (!exchas(v, p)) v.push_back(p); }
    shut = x.prp_.exs_ && !any;
    return v;
}
QString excshut(const arv& A) {
    return stratazip::cod::cer("excclsrfs", "the archive remembers what is to be left out of it, in a list under a lock not open here" + (A.closed() ? " (" + A.shut().join(", ") + ")" : QString())
                                          + ": a file it was told to keep out could go in. Nothing written. Give the key (-p, --key)");
}

// L.nxt is written where it goes; jz is the pass's writer. Empty, or why it cannot be.
QString excwrt(const arv& A, exl& L, Z& jz) {
    int T = Z::lckfor(A.x, QByteArrayLiteral("\x01"));      // the lock everything is under
    int at = -1;                                            // the lock that has the list now
    for (int t : A.trs) if (t >= 0 && A.x.lks_[size_t(t)].hex_) { at = t; break; }
    if (T < -1) T = at >= 0 ? at : A.trs.size() > 1 ? A.trs[1] : -2;
    if (T == -1 && at >= 0 && (!A.lay(at).empty() || !A.x.lks_[size_t(at)].clm_.empty())) T = at;   // once sealed, sealed: until its lock is for nothing
    bool mv = false;                                        // it is not where it goes
    for (int t : A.trs) if (t >= 0 && t != T && A.x.lks_[size_t(t)].hex_) mv = true;
    if (T >= 0 && !A.x.prp_.exc_.empty()) mv = true;
    if (!mv && L.nxt == L.was) return {};
    if (T == -2) return stratazip::cod::cer("excclsrfs", "what is to be left out cannot be remembered: everything in the archive is under a lock not open here (" + A.shut().join(", ") + "), and in clear it would say what is not to be seen. Nothing written. Give the key (-p, --key)");
    L.chg = true;
    for (int t : A.trs) {
        if (t < 0) continue;
        const auto& K = A.x.lks_[size_t(t)];
        if (t == T && !L.nxt.empty()) { if (!K.hex_ || K.exc_ != L.nxt) L.w.push_back({t, Z::excnam(K.id_), Z::excput(L.nxt)}); }
        else if (K.hex_) L.w.push_back({t, Z::excnam(K.id_), {}, true});
    }
    if (T >= 0) jz.setexm({}, !L.nxt.empty(), true); else jz.setexm(L.nxt, false, true);
    return {};
}

// The pass's exclusions made of the archive's and the options'; empty, or why it stops.
QString excset(const arv& A, const S::opt& o, S::sts& s, exl& L) {
    bool shut = false;
    L = exl{};
    L.was = excrd(A.x, shut);
    if (shut) return excshut(A);
    L.nxt = L.was;
    s.exa_.clear(); s.exr_.clear(); s.exb_ = false;
    for (const QString& p : o.exc_) if (const QByteArray b = nat(p); !exchas(L.nxt, b)) { L.nxt.push_back(b); s.exa_ << p; }
    for (const QString& p : o.nex_) {
        const QByteArray b = nat(p);
        if (!exchas(L.was, b)) {
            QStringList l;
            for (const QByteArray& q : L.was) l << Z::escnam(q);
            return stratazip::cod::cer("excmisrfs", "--no-exclude " + p + ": the archive remembers no such exclusion (" + (l.isEmpty() ? QStringLiteral("it remembers none") : "it remembers " + l.join(", ")) + "). Nothing written");
        }
        L.nxt.erase(std::remove(L.nxt.begin(), L.nxt.end(), b), L.nxt.end());
        s.exa_.removeAll(p);
        if (!s.exr_.contains(p)) s.exr_ << p;
    }
    s.exl_ = L.all();
    if (Z::excbig(L.nxt)) { s.exb_ = true; s.exa_.clear(); }
    return {};
}

Z jzmak(const Z& z, arv& A, const S::opt& o) {
    const int lv = o.lvl_ ? o.lvl_ : Z::arclvl(A.f, A.x);
    Z j(std::min(9, std::max(1, lv)), 4096, o.thr_, 0);
    if (o.rng_) j.setrng(o.rng_);
    j.setnown(z.getnown()); j.setyown(z.getyown());         // R1e-2: --no-owners, --owners
    j.setall(z.getall());                                   // R1a-3: --sync -F, dropped without a word past the first sync
    return j;
}

// ==============================================================================
// One way: the folder into the archive
// ==============================================================================

// R1a: the files that changed while they were read this pass, named and counted (one gone
// meanwhile is not: it is simply not there at the next pass).
void bsyset(const QString& dir, const std::set<QByteArray>& bad, S::sts& s) {
    const QByteArray rb = nat(dir);
    for (const QByteArray& p : bad) {
        struct stat st;
        if (::lstat((rb + "/" + p).constData(), &st) != 0) continue;
        s.lft_.append(Z::escnam(p) + ": changed while it was read; left for the next pass" + stratazip::cod::tag("filbsyomt"));
        ++s.skp_;
    }
}

QString one(const Z& z, const QString& dir, const QString& arc, const S::opt& o, S::sts& s, QStringList* pln) {
    std::set<QByteArray> bad;
    for (int tryn = 0; ; ++tryn) {
        arv A;
        QString er = arcopn(z, arc, !o.dry_, A);
        if (!er.isEmpty()) return er;
        if (er = whochk(A, o, s); !er.isEmpty()) return er;    // R1c
        if (er = arvopt(z, A, o); !er.isEmpty()) return er;   // R1e-1
        if (A.closed() && !o.pok_) return lkmsg(A);
        exl xl;                                             // R1f: with what the archive remembers
        if (er = excset(A, o, s, xl); !er.isEmpty()) return er;
        const exs ex = exsmak(dir, arc, xl.all());
        ftr F;
        int skp = 0;
        s.lft_.clear();
        // R1e-2: a one-way pass records owners, unless --no-owners, or the archive keeps them out. One that held none
        // gets them now, names included: said (onw_), unless it was asked for (--owners).
        const bool own = !z.nownof(A.x.prp_), yow = z.getyown() && A.x.prp_.now_;
        bool non = own && !z.getyown() && !A.x.ent_.empty();
        if (non) for (int T : A.trs) for (const auto& [p, i] : A.lay(T)) if (A.x.ent_[i].m_.own_) { non = false; break; }
        er = scan(dir, ex, F, skp, &s.lft_, &s.nte_, o.mnw_, own, true, !o.str_ || (A.x.prp_.ftr_[0] & Z::frbyt));
        if (!er.isEmpty()) return er;
        if (o.str_ && !s.lft_.isEmpty()) return stratazip::cod::cer("runstrrfs", QString("--strict, and %1 would be left out (named above); nothing committed").arg(s.lft_.size()));
        fldset(F, s.fld_, s.fln_);
        s.nod_ = int(F.size());
        for (const QByteArray& p : bad) F.erase(p);          // changed while read: left for the next pass
        // Which files must be hashed: those the quick check cannot spare.
        std::vector<QByteArray> todo;
        std::map<QByteArray, int> trk;
        s.tsl_ = s.npl_ = 0; s.npn_.clear();
        bool mny = false;                                   // R1e-1: a lock not known
        const auto again = [&](const fen& f) { const bool k = ctmok(f.ctm); if (k) s.ctm_ = std::max(s.ctm_, f.ctm); return o.rhs_ || s.rsc_ || (k && o.cts_ && f.ctm >= o.cts_); };   // R1c: read whatever its size and time say
        for (auto& [p, f] : F) {
            int T = A.own(p);
            if (T == -2) { T = A.trkof(p); mny = mny || T < -1; A.newp(p, T, s); }
            trk[p] = T;
            if (f.m.knd_ != Z::mfil) continue;
            const auto& L = A.lay(T);
            const auto i = L.find(p);
            const Z::ient* e = i == L.end() ? nullptr : &A.x.ent_[i->second];
            if (e && e->m_.knd_ == Z::mfil && e->m_.siz_ == f.m.siz_ && e->m_.mtm_ == f.m.mtm_ && !again(f)) { f.m.sha_ = e->m_.sha_; f.hk = true; ++s.qck_; }
            else {
                // a file larger than its old version: its first bytes hashed apart on the way,
                // so a file that only grew is seen without decoding the old one
                if (e && e->m_.knd_ == Z::mfil && e->m_.siz_ < f.m.siz_ && e->m_.siz_ >= std::min(o.gmn_, o.pmn_) && e->m_.siz_ > 0) f.pln = e->m_.siz_;
                todo.push_back(p);
            }
        }
        if (mny) return mnyrfs(A, s);
        std::set<QByteArray> hb;
        hshall(dir, F, todo, hb, s, o.thr_);
        for (const QByteArray& p : hb) { F.erase(p); bad.insert(p); }
        if (o.str_ && !bad.empty()) { bsyset(dir, bad, s); if (!s.lft_.isEmpty()) return stratazip::cod::cer("runstrrfs", QString("--strict, and %1 would be left out (named above); nothing committed").arg(s.lft_.size())); }
        // R1b-2: the hard links, as -c records them: which names are one file, here and in the archive, within one tree (a lock's or
        // the plain one). Where the two agree the archive's own number stays, so a copy of the folder, whose files have other
        // numbers, is no change; where they do not, the members that differ are written again with the folder's (no file data).
        std::set<QByteArray> hlc;
        {
            std::map<std::pair<int, quint64>, std::set<QByteArray>> fg, ag;
            const auto& G = std::as_const(F);
            auto arh = [&](const QByteArray& p, int T) -> quint64 { const auto& L = A.lay(T); const auto i = L.find(p); return i == L.end() ? 0 : A.x.ent_[i->second].m_.hln_; };
            for (const auto& [p, f] : G) if (f.m.knd_ == Z::mfil) {
                if (f.m.hln_) fg[{trk[p], f.m.hln_}].insert(p);
                if (const quint64 h = arh(p, trk[p])) ag[{trk[p], h}].insert(p);
            }
            std::map<std::tuple<int, quint64, quint64>, bool> alk;   // two groups compared once, not once a name in them
            const auto sam = [&](int T, quint64 h, quint64 n, const std::set<QByteArray>& x, const std::set<QByteArray>& y) { const auto k = alk.find({T, h, n}); return k != alk.end() ? k->second : alk[{T, h, n}] = x == y; };
            for (auto& [p, f] : F) if (f.m.knd_ == Z::mfil) {
                const int T = trk[p];
                const quint64 h = arh(p, T), n = f.m.hln_;
                const auto a = ag.find({T, h}), b2 = fg.find({T, n});
                const bool ia = h && a->second.size() > 1, ib = n && b2->second.size() > 1;
                if (ia ? ib && sam(T, h, n, a->second, b2->second) : !ib) f.m.hln_ = h;     // alike (one file here, one there; or a file by itself in both)
                else { hlc.insert(p); if (!ib) f.m.hln_ = 0; }
            }
        }
        bld b;
        Z jz = jzmak(z, A, o);
        if (!s.exb_) if (er = excwrt(A, xl, jz); !er.isEmpty()) return er;
        Z::bcache cc(quint64(64) << 20);
        std::vector<std::pair<QByteArray, const Z::ient*>> cgd;   // R1c: files whose content changed, for the guard
        for (const auto& [p, f] : F) {
            const int T = trk[p];
            const auto& L = A.lay(T);
            const auto i = L.find(p);
            const Z::ient* e = i == L.end() ? nullptr : &A.x.ent_[i->second];
            const Z::mbr& m = f.m;
            Z::jmbr j;
            j.m_ = m;
            msr ms;
            QString tag;
            if (e && e->m_.knd_ == m.knd_) {
                // R1e-2: its owner is another, or the archive has none for it; alone, a change of its own (no file data)
                // (or this machine has a name for a number the archive has none for)
                const bool ow = m.own_ && (!Z::ownsam(e->m_, m) || (e->m_.usr_.isEmpty() && !m.usr_.isEmpty()) || (e->m_.grp_.isEmpty() && !m.grp_.isEmpty()));
                if (m.knd_ == Z::mdir) { if (e->m_.mod_ == m.mod_) { if (!ow) continue; tag = "O"; } else tag = "M"; j.jk_ = Z::jwrt; }
                else if (m.knd_ == Z::mlnk) { if (e->m_.lnk_ == m.lnk_) { if (!ow) continue; tag = "O"; } else tag = "M"; j.jk_ = Z::jwrt; }
                else {
                    if (e->m_.sha_ == m.sha_) {
                        const bool st = e->m_.mod_ == m.mod_ && e->m_.mtm_ == m.mtm_ && e->m_.spc_ == m.spc_ && e->m_.dev_ == m.dev_;
                        const bool hl = hlc.count(p);       // R1b-2
                        if (st && !ow && !hl) continue;
                        j.m_.cel_ = e->m_.cel_;             // R1e-2: the same content at the same path: a later version's cells go with their member (sgxput writes the carry ones)
                        if (st) {                           // the content, the mode and the time as they are: the member again, with its owner
                            j.jk_ = m.siz_ ? Z::jsam : Z::jwrt; tag = ow ? "O" : "H";
                            if (m.siz_) { j.ref_ = m.sha_; j.m_.ref_ = 1; } else ms.how = 1;
                        }
                        else if (m.siz_ == 0) { j.jk_ = Z::jwrt; tag = "M"; ms.how = 1; }
                        else { j.jk_ = Z::jsam; j.ref_ = m.sha_; j.m_.ref_ = 1; tag = "S"; }
                    } else if (m.siz_ && A.byc(T).count(shk(m.sha_))) {
                        j.jk_ = Z::jsam; j.ref_ = m.sha_; j.m_.ref_ = 1; tag = "S";
                    } else {
                        j.jk_ = Z::jwrt; tag = "M"; ms.how = 1;
                        if (f.pln && f.pln == e->m_.siz_ && f.psh == e->m_.sha_ && m.siz_ > e->m_.siz_) {
                            // it only grew: the new bytes as one run, the old version not decoded
                            j.jk_ = Z::jpat; j.ref_ = e->m_.sha_; j.run_ = {{e->m_.siz_, m.siz_ - e->m_.siz_}}; tag = "P"; ++s.grw_;
                        } else if (m.siz_ >= o.pmn_ && e->m_.siz_ >= o.pmn_ && !o.dry_) {
                            std::vector<Z::jrun> run;
                            quint64 rb = 0;
                            h256 nsh{};
                            if (patrun(z, A, *e, jn(dir, p), m.siz_, cc, run, rb, nsh) && nsh == m.sha_ && rb < m.siz_ / 2) {
                                j.jk_ = Z::jpat; j.ref_ = e->m_.sha_; j.run_ = run; tag = "P";
                            }
                        }
                    }
                }
            } else {
                tag = e ? "M" : "A";
                j.jk_ = Z::jwrt;
                if (m.knd_ == Z::mfil) {
                    if (m.siz_ && A.byc(T).count(shk(m.sha_))) { j.jk_ = Z::jsam; j.ref_ = m.sha_; j.m_.ref_ = 1; tag = e ? "M" : "S"; }
                    else ms.how = 1;
                }
            }
            if (ms.how == 1) { ms.abs = jn(dir, p); ms.st = m; }
            if (e && e->m_.knd_ == Z::mfil && m.knd_ == Z::mfil && e->m_.siz_ && m.siz_ && e->m_.sha_ != m.sha_) cgd.push_back({p, e});
            if (tag == "A") ++s.add_; else if (tag == "S") ++s.sam_; else if (tag == "O") ++s.own_; else if (tag == "H") ++s.hln_; else { ++s.chg_; if (tag == "P") ++s.pat_; }
            if (pln) pln->append(tag + " " + Z::escnam(p) + (T >= 0 ? "  [" + A.trknam(T) + "]" : QString()));
            if (non && j.m_.own_) ++s.onw_;
            b.add(T, std::move(j), std::move(ms));
        }
        // Tombstones: what each tree holds that the folder no longer has. A plain path a lock holds
        // over, the folder having it, is left as it is. A kind changed needs none:
        // the later member wins.
        int fdel = 0;                                       // files tombstoned, for the guard
        for (int T : A.trs) {
            for (const auto& [p, i] : A.lay(T)) {
                if (ex.under(p) || bad.count(p) || F.count(p)) continue;
                Z::jmbr d; d.jk_ = Z::jdel; d.m_.pth_ = p; d.m_.knd_ = A.x.ent_[i].m_.knd_;
                if (d.m_.knd_ == Z::mfil) ++fdel;
                b.add(T, d);
                ++s.del_;
                if (pln) pln->append("D " + Z::escnam(p) + (T >= 0 ? "  [" + A.trknam(T) + "]" : QString()));
            }
        }
        if (o.dry_) {                                       // R1c: the plan says too that the run would be refused
            er = delgrd(fdel, A, o);
            if (er.isEmpty()) er = chggrd(jz, A, dir, cgd, o);
            if (!er.isEmpty()) return er;
        }
        if (o.dry_ || (b.size() == 0 && !yow && !xl.chg)) { bsyset(dir, bad, s); s.who_ = whomak(A, &o.who_); return {}; }   // R1a: a busy file named even when it was the only change
        er = delgrd(fdel, A, o);
        if (er.isEmpty()) er = chggrd(jz, A, dir, cgd, o);  // R1c
        if (!er.isEmpty()) return er;
        std::set<QByteArray> nb;
        Z::sgrun srn;
        if (b.size() == 0 && xl.w.empty()) {                // R1e-2: --owners, R1f: or what is left out, and nothing else to write: the entry that says it
            Z::jcmt c;
            const Z::rsl r = jz.jrnent(A.f, A.x, Z::jent{}, {}, &c);
            if (!r.oky_) return stratazip::cod::txt(r);
            s.cmt_ = c.num_; ++s.ncm_;
        }
        er = commit(jz, A, b, o, s, nb, o.sgk_ ? &srn : nullptr, nullptr, nullptr, nullptr, &xl.w);
        if (er.isEmpty()) { bsyset(dir, bad, s); s.who_ = whomak(A, &o.who_); return sgnend(jz, A, o, s, o.sgk_ ? &srn : nullptr); }
        if (nb.empty() || tryn >= 3) return er;
        // A file changed while it was read: the commit was undone; again without it.
        bad.insert(nb.begin(), nb.end());
        s = S::sts{};
        if (pln) pln->clear();
    }
}

// ==============================================================================
// Two ways: the folder and the archive against their context
// ==============================================================================

enum class flw : quint8 { non, unc, nw, chg, del };

// Same content, kind and mode (snc's ent::same): a folder's entry or an archive's member against
// the context.
bool samec(const Z::mbr& m, const cre& c) {
    if (m.knd_ != c.knd) return false;
    if (m.knd_ == Z::mfil) return m.sha_ == c.sha && m.mod_ == c.mod;
    if (m.knd_ == Z::mlnk) return m.lnk_ == c.lnk;
    return m.mod_ == c.mod;
}
bool samem(const Z::mbr& a, const Z::mbr& b) {
    if (a.knd_ != b.knd_) return false;
    if (a.knd_ == Z::mfil) return a.sha_ == b.sha_ && a.mod_ == b.mod_ && a.spc_ == b.spc_ && a.dev_ == b.dev_;
    if (a.knd_ == Z::mlnk) return a.lnk_ == b.lnk_;
    return a.mod_ == b.mod_;
}
flw flwof(const Z::mbr* now, const cre* c) {
    if (!now) return c ? flw::del : flw::non;
    if (!c) return flw::nw;
    return samec(*now, *c) ? flw::unc : flw::chg;
}
QString two(const Z& z, const QString& dir, const QString& arc, const S::opt& o, S::sts& s, QStringList* pln) {
    arv A;
    QString er = arcopn(z, arc, !o.dry_, A);
    if (!er.isEmpty()) return er;
    if (er = whochk(A, o, s); !er.isEmpty()) return er;        // R1c
    if (er = arvopt(z, A, o); !er.isEmpty()) return er;     // R1e-1
    if (A.closed() && !o.pok_) return lkmsg(A);
    if (!A.x.prp_.hid_) return arc + " has no id of its own (an archive of an older format): --compact " + arc + " makes it format 11, with one";
    exl xl;                                                 // R1f: with what the archive remembers
    if (er = excset(A, o, s, xl); !er.isEmpty()) return er;
    exs ex = exsmak(dir, arc, xl.all());
    ex.swp = !o.dry_;
    Z jz = jzmak(z, A, o);
    if (!s.exb_) if (er = excwrt(A, xl, jz); !er.isEmpty()) return er;
    // the third view, what this folder and the archive last agreed on, is the archive's own
    // tree at the commit this replica's record names, with its overlay; a lock's paths by its record
    // under the lock. No record (a first pass), or one of another generation: no context, as a
    // first pass. A folder whose identity changed (deleted and made again, another at its path) is
    // met as new: never as a folder whose files were all deleted.
    const QByteArray rid = repid(A.x, dir, o.rpn_);
    quint64 ino = 0, dev = 0;
    qint64 btm = 0;
    dirid(dir, ino, dev, btm);
    rep PR;                                                 // the plain record, as read
    std::map<int, rep> LR;                                  // each open lock's, by its tree
    std::map<QByteArray, cre> crec;                         // the context: path -> agreed state
    std::map<QByteArray, std::pair<const Z::idx*, size_t>> bsrc;   // a path's base in the tree its record names
    std::vector<std::unique_ptr<tvw>> vws;
    auto load = [&](const rep& R, size_t ri, int T, int was = -1) -> bool {   // was: the lock it was written under, where T took its place
        if (!refok(A.x, R, ri)) return false;
        auto v = std::make_unique<tvw>();
        if (!viewof(jz, A.f, A.x, R.num, *v).isEmpty()) return false;
        const QByteArray lid = A.trkid(T), src = was < 0 ? lid : A.trkid(was);
        // Absent in this tree is no word on another's: a path that moved from one to the other keeps what was agreed there.
        for (const auto& [p, i] : layx(*v->x, src)) if (!R.ovl.count(p)) { crec[p] = creof(v->x->ent_[i].m_, v->x->ent_[i].m_.mtm_, lid); bsrc[p] = {v->x, i}; }
        for (const auto& [p, ov] : R.ovl) if (!ov.abs) { bsrc.erase(p); cre c = ov.c; c.trk = lid; crec[p] = c; }
        vws.push_back(std::move(v));
        return true;
    };
    {
        QByteArray d;
        size_t ri = 0;
        if (atcget(jz, A.f, A.x, repnam(rid), -1, d, &ri) && repget(d, PR)) {
            { const QString ce = repcel(PR, repnam(rid)); if (!ce.isEmpty()) return ce; }   //
            if (!idsame(PR, ino, btm)) { s.idc_ = true; PR = rep{}; }
            else if (!load(PR, ri, -1)) { const quint64 f0 = PR.flg; PR = rep{}; PR.flg = f0; }
        } else PR = rep{};
    }
    if (!s.idc_)
        for (int T : A.trs) {
            if (T < 0) continue;
            QByteArray d;
            size_t ri = 0;
            rep R;
            if (atcget(jz, A.f, A.x, repnam(rid, A.trkid(T)), T, d, &ri) && repget(d, R, A.trkid(T))) {
                { const QString ce = repcel(R, repnam(rid, A.trkid(T))); if (!ce.isEmpty()) return ce; }   //
                if (load(R, ri, T)) LR[T] = R;
            }
            else for (int t : A.trs) {                      // R1f: no word under this one: under the one whose place it took
                rep O;
                if (tookby(A.x, t) != T || !atcget(jz, A.f, A.x, repnam(rid, A.trkid(t)), t, d, &ri) || !repget(d, O, A.trkid(t))) continue;
                { const QString ce = repcel(O, repnam(rid, A.trkid(t))); if (!ce.isEmpty()) return ce; }
                load(O, ri, T, t);
            }
        }
    // A lock this folder had paths under is not open: its paths are unseen on both sides, so a file
    // of the folder that neither the plain tree nor the context knows may be one of them; it is left
    // alone (not sent plain) until the key is given.
    bool shutl = false;
    for (const QByteArray& l : PR.lks) shutl = shutl || A.shutid(l);
    if (ex.ost && !(PR.flg & rflstz)) s.ost_ = true;
    ftr F;
    int skp = 0;
    s.lft_.clear();
    er = scan(dir, ex, F, skp, &s.lft_, &s.nte_, o.mnw_, false, false, !o.str_ || (A.x.prp_.ftr_[0] & Z::frbyt));
    if (!er.isEmpty()) return er;
    fldset(F, s.fld_, s.fln_);
    s.nod_ = int(F.size());
    // The folder's flows: the quick check against the context's size and time (snc).
    const auto again = [&](const fen& f) { const bool k = ctmok(f.ctm); if (k) s.ctm_ = std::max(s.ctm_, f.ctm); return o.rhs_ || s.rsc_ || (k && o.cts_ && f.ctm >= o.cts_); };   // R1c
    std::vector<QByteArray> todo;
    for (auto& [p, f] : F) {
        if (f.m.knd_ != Z::mfil) continue;
        const auto c = crec.find(p);
        if (c != crec.end() && c->second.knd == Z::mfil && c->second.siz == f.m.siz_ && c->second.mtm == f.m.mtm_ && !again(f)) { f.m.sha_ = c->second.sha; f.hk = true; ++s.qck_; }
        else {
            const Z::ient* ea = A.x.find(p);                // grown? its first bytes hashed apart on the way
            if (ea && ea->m_.knd_ == Z::mfil && ea->m_.siz_ < f.m.siz_ && ea->m_.siz_ >= std::min(o.gmn_, o.pmn_) && ea->m_.siz_ > 0) f.pln = ea->m_.siz_;
            todo.push_back(p);
        }
    }
    std::set<QByteArray> bad;
    hshall(dir, F, todo, bad, s, o.thr_);
    // The archive's tree as this reader sees it, with each path's tree.
    std::set<QByteArray> all;
    for (const auto& [p, f] : F) all.insert(p);
    for (const auto& [p, i] : A.x.byp_) if (!ex.under(p)) all.insert(p);
    for (const auto& [p, r] : crec) all.insert(p);
    Z::bcache cc(quint64(64) << 20);
    bld b;
    struct fop {                                            // k: '>' write, 'x' remove, 'r' rename aside (to), 'm' its mode alone
        char k; QByteArray p; const Z::ient* e = nullptr; QByteArray mem; Z::mbr mm; QByteArray to;
        fop(char k0, const QByteArray& p0, const Z::ient* e0 = nullptr) : k(k0), p(p0), e(e0) {}
    };
    std::vector<fop> fo;
    std::map<QByteArray, cre> nc;                           // the new context (folder times filled after)
    std::set<QByteArray> keep;                              // paths left out this pass: their context kept
    auto plan = [&](const char* t, const QByteArray& p, int T) { if (pln) pln->append(QString(t) + " " + Z::escnam(p) + (T >= 0 ? "  [" + A.trknam(T) + "]" : QString())); };
    // The archive's member for a path, written from the folder's file.
    bool mny = false;                                       // R1e-1: a lock not known
    std::vector<std::pair<QByteArray, const Z::ient*>> cgd; // R1c: files whose content changed here, for the guard
    auto toarc = [&](const QByteArray& p, const fen& f, int T, const Z::ient* old, int md = -1) {   // md: R1e-2: its mode there, where it is not the file's
        mny = mny || T < -1;
        if (!old) A.newp(p, T, s);
        else if (old->m_.knd_ == Z::mfil && f.m.knd_ == Z::mfil && old->m_.siz_ && f.m.siz_ && old->m_.sha_ != f.m.sha_) cgd.push_back({p, old});   // R1c
        Z::jmbr j; j.m_ = f.m; msr ms;
        if (md >= 0) j.m_.mod_ = quint32(md);
        if (f.m.knd_ == Z::mfil && f.m.siz_ && A.byc(T).count(shk(f.m.sha_))) { j.jk_ = Z::jsam; j.ref_ = f.m.sha_; j.m_.ref_ = 1; ++s.sam_; }
        else {
            j.jk_ = Z::jwrt;
            if (f.m.knd_ == Z::mfil) { ms.how = 1; ms.abs = jn(dir, p); ms.st = f.m; }
            // a file that only grew: its new bytes as one run over the path's current version
            if (old && old->m_.knd_ == Z::mfil && f.m.knd_ == Z::mfil && f.pln && f.pln == old->m_.siz_ && f.psh == old->m_.sha_ && f.m.siz_ > old->m_.siz_ && A.own(p) == T) {
                j.jk_ = Z::jpat; j.ref_ = old->m_.sha_; j.run_ = {{old->m_.siz_, f.m.siz_ - old->m_.siz_}}; ++s.pat_; ++s.grw_;
            }
            if (old) ++s.chg_; else ++s.add_;
        }
        b.add(T, std::move(j), std::move(ms));
    };
    int fdel = 0;                                           // files this pass would delete, for the guard
    auto tombstone = [&](const QByteArray& p, int T, quint8 k) { Z::jmbr d; d.jk_ = Z::jdel; d.m_.pth_ = p; d.m_.knd_ = k; b.add(T, d); ++s.del_; if (k == Z::mfil) ++fdel; };
    // Folders deleted on one side wait until their contents are settled: a folder is removed only
    // if nothing is left under it (a change beats a deletion).
    std::vector<std::pair<QByteArray, int>> ddel;           // (path, 'F' folder side or 'A' archive side) folder deletions, done last
    std::set<QByteArray> live;                              // paths that will exist after the pass
    // What stays keeps its folders. Each path is settled on its own below; whether one stays is known before
    // that, from its two flows, and every folder above one that stays is needed: where a side put a file or a link in its place,
    // that is a conflict (the folder keeps the path), and where a side deleted it, it comes back as it was, permissions and all.
    std::set<QByteArray> need;
    for (const QByteArray& p : all) {
        if (ex.under(p)) continue;
        const auto fi = F.find(p);
        const fen* f = fi == F.end() ? nullptr : &fi->second;
        const auto ci = crec.find(p);
        const cre* c = ci == crec.end() ? nullptr : &ci->second;
        const Z::ient* e = A.own(p) == -2 ? nullptr : A.x.find(p);
        const flw ff = flwof(f ? &f->m : nullptr, c), fa = flwof(e ? &e->m_ : nullptr, c);
        const bool gone = (ff == flw::del && (fa == flw::unc || fa == flw::del || fa == flw::non)) || (fa == flw::del && (ff == flw::unc || ff == flw::non));
        if ((!f && !e) || (gone && !bad.count(p))) continue;
        for (QByteArray q = parent(p); !q.isEmpty() && need.insert(q).second;) q = parent(q);
    }
    for (const QByteArray& p : all) {
        if (ex.under(p)) continue;
        const auto fi = F.find(p);
        const fen* f = fi == F.end() ? nullptr : &fi->second;
        const auto ci = crec.find(p);
        const cre* c = ci == crec.end() ? nullptr : &ci->second;
        const int ow = A.own(p);
        const Z::ient* e = ow == -2 ? nullptr : A.x.find(p);
        // A path that may be a lock's not open here is left alone, on both sides.
        if (shutl && f && !c && !e) { keep.insert(p); ++s.lkd_; continue; }
        if (bad.count(p)) { keep.insert(p); bsyset(dir, {p}, s); plan("~", p, ow); continue; }   // R1a-1's sweep: named, as one() names them
        const int T = e ? ow : A.trkof(p);                  // R1e-1: < -1 only on the way to toarc, and to mnyrfs
        const QByteArray tid = A.trkid(T);
        const flw ff = flwof(f ? &f->m : nullptr, c), fa = flwof(e ? &e->m_ : nullptr, c);
        auto agree = [&](const Z::mbr& m) { nc[p] = creof(m, m.mtm_, tid); live.insert(p); };
        const bool fm = ff == flw::nw || ff == flw::chg || ff == flw::del, am = fa == flw::nw || fa == flw::chg || fa == flw::del;
        // Something stays under this path, and a side has no folder here: a conflict, whichever side it came from. The folder keeps
        // the path; the file or link goes beside it, on both sides. (An archive that holds both, as 1.2.4 and before could leave
        // one, is set right here too: neither side may have a folder with an entry then.)
        const bool fdr = f && f->m.knd_ == Z::mdir, edr = e && e->m_.knd_ == Z::mdir;
        const bool ned = need.count(p) && ((f && !fdr) || (e && !edr)), onf = !(fdr && e) && !(edr && f);
        const bool ovr = ned && (onf || (fdr ? fa : ff) == flw::nw || (fdr ? fa : ff) == flw::chg);   // where the file is what the two agreed on, the folder is the other side's change, and comes across
        if (ovr && onf) {            // a folder with no entry of its own on the side that has it
            const Z::mbr& w = e && !edr ? e->m_ : f->m;     // what goes aside: the archive's, or the folder's where it has none
            const QByteArray cn = S::cflnam(p, e && !edr ? "archive" : "local", [&](const QByteArray& q) { return A.x.find(q) || F.count(q) || nc.count(q) || all.count(q); });
            const bool both = e && !edr && f && !fdr;
            ++s.cfl_; plan("!", p, T);
            s.cfn_ << QString("%1 (the %2 as %3)").arg(Z::escnam(p), e && !edr ? QStringLiteral("archive's") : QStringLiteral("folder's"), Z::escnam(cn));
            { Z::jmbr j; msr ms; j.m_ = w; j.m_.pth_ = cn;
              if (w.knd_ == Z::mfil && w.siz_ && (e || A.byc(T).count(shk(w.sha_)))) { j.jk_ = Z::jsam; j.ref_ = w.sha_; j.m_.ref_ = 1; }
              else { j.jk_ = Z::jwrt; if (w.knd_ == Z::mfil && w.siz_) { ms.how = 1; ms.abs = jn(dir, p); ms.st = f->m; } }
              b.add(T, std::move(j), std::move(ms)); }
            if (e && !edr) { Z::jmbr d; d.jk_ = Z::jdel; d.m_.pth_ = p; d.m_.knd_ = e->m_.knd_; b.add(T, d); }
            if (f && !fdr) { fop r('r', p); r.to = cn; r.mm = f->m; fo.push_back(std::move(r)); }
            else fo.emplace_back('>', cn, e);
            nc[cn] = creof(w, f && !fdr ? f->m.mtm_ : 0, tid); live.insert(cn);
            if (both && !samem(f->m, e->m_)) {              // and the folder's own, where the two differ: beside it as well
                const QByteArray c2 = S::cflnam(p, "local", [&](const QByteArray& q) { return q == cn || A.x.find(q) || F.count(q) || nc.count(q) || all.count(q); });
                s.cfn_ << QString("%1 (the folder's as %2)").arg(Z::escnam(p), Z::escnam(c2));
                Z::jmbr j; msr ms; j.m_ = f->m; j.m_.pth_ = c2; j.jk_ = Z::jwrt;
                if (f->m.knd_ == Z::mfil) { ms.how = 1; ms.abs = jn(dir, p); ms.st = f->m; }
                b.add(T, std::move(j), std::move(ms));
                fo.back().to = c2; fo.emplace_back('>', cn, e);
                nc[cn] = creof(w, 0, tid); nc[c2] = creof(f->m, f->m.mtm_, tid); live.insert(c2);
            }
            if (fdr) { toarc(p, *f, T, nullptr); agree(f->m); }
            continue;
        }
        if (!fm && !am) { if (f) agree(f->m); continue; }
        if (ff == flw::del && fa == flw::del) continue;
        // One flow alone: it propagates.
        if (!ovr && fm && !am) {
            if (ff == flw::del) {
                if (e->m_.knd_ == Z::mdir) { ddel.push_back({p, 'A'}); nc[p] = *c; continue; }
                tombstone(p, T, e->m_.knd_); plan("D", p, T); continue;
            }
            toarc(p, *f, T, e); plan(e ? "M" : "A", p, T); agree(f->m); continue;
        }
        if (!ovr && !fm && am) {
            if (fa == flw::del) {
                if (!f) continue;
                if (f->m.knd_ == Z::mdir) { ddel.push_back({p, 'F'}); nc[p] = *c; continue; }
                fo.emplace_back('x', p); ++s.rmv_; plan("x", p, T); if (f->m.knd_ == Z::mfil) ++fdel; continue;
            }
            fo.emplace_back('>', p, e); ++s.put_; plan(">", p, T); nc[p] = creof(e->m_, 0, tid); live.insert(p); continue;
        }
        // Both moved.
        if (ff == flw::del) { fo.emplace_back('>', p, e); ++s.put_; plan(">", p, T); nc[p] = creof(e->m_, 0, tid); live.insert(p); continue; }   // a change beats a deletion
        if (fa == flw::del) { toarc(p, *f, T, nullptr); plan("A", p, T); agree(f->m); continue; }
        // Both new or changed: the same change converges.
        if (samem(f->m, e->m_)) {
            ++s.cnv_; plan("=", p, T);
            agree(f->m); continue;
        }
        // The same but for their modes (two folders, or two files with one content that no common state is known of): the folder's
        // stays, and the other is named.Where the two never agreed on one, the archive's stays if it lets fewer in: a folder
        // made private elsewhere is not opened by a machine that had not heard of it.
        const bool nca = !c && f->m.knd_ == Z::mfil && e->m_.knd_ == Z::mfil && !f->m.spc_ && !e->m_.spc_ && f->m.siz_ == e->m_.siz_ && (!f->m.siz_ || f->m.sha_ == e->m_.sha_) && f->m.mod_ != e->m_.mod_;
        if (nca || (f->m.knd_ == Z::mdir && e->m_.knd_ == Z::mdir)) {
            const quint32 fo7 = f->m.mod_ & 077, ao7 = e->m_.mod_ & 077;
            const bool arc = !c && ao7 != fo7 && !(ao7 & ~fo7);
            s.mkp_ << (arc ? QString("%1 (mode %2 kept, the folder's was %3)").arg(Z::escnam(p)).arg(e->m_.mod_, 0, 8).arg(f->m.mod_, 0, 8)
                           : QString("%1 (mode %2 kept, the archive's was %3)").arg(Z::escnam(p)).arg(f->m.mod_, 0, 8).arg(e->m_.mod_, 0, 8));
            if (!arc) { toarc(p, *f, T, e); plan("M", p, T); agree(f->m); continue; }
            if (nca) { Z::mbr m2 = f->m; m2.mod_ = e->m_.mod_; fop w2('m', p); w2.mm = m2; fo.push_back(std::move(w2)); plan(">", p, T); agree(m2); continue; }
            fo.emplace_back('>', p, e); ++s.put_; plan(">", p, T); nc[p] = creof(e->m_, 0, tid); live.insert(p); continue;
        }
        // R1e-2: a file's content and its mode are two things, each settled on its own: what one side alone gave stands (a file
        // set private there while it was edited here: the edit, private). Only two contents make a conflict; two modes, the
        // folder's stays and the other is named.
        const bool fls = f->m.knd_ == Z::mfil && e->m_.knd_ == Z::mfil && c && c->knd == Z::mfil && !f->m.spc_ && !e->m_.spc_;
        const bool fmd = fls && f->m.mod_ != c->mod, emd = fls && e->m_.mod_ != c->mod;
        auto con = [&](const Z::mbr& m) { return m.siz_ != c->siz || (m.siz_ && m.sha_ != c->sha); };   // another content than the two agreed on
        auto modkpt = [&]() { if (fmd && emd && f->m.mod_ != e->m_.mod_) s.mkp_ << QString("%1 (mode %2 kept, the archive's was %3)").arg(Z::escnam(p)).arg(f->m.mod_, 0, 8).arg(e->m_.mod_, 0, 8); };
        // the archive's version stays: into the folder, and written again where the mode is the folder's
        auto arcstays = [&](quint32 md) {
            Z::mbr m2 = e->m_; m2.mod_ = md;
            if (md != e->m_.mod_) {
                Z::jmbr j; j.m_ = m2; msr ms;
                if (m2.siz_) { j.jk_ = Z::jsam; j.ref_ = m2.sha_; j.m_.ref_ = 1; } else { j.jk_ = Z::jwrt; ms.how = 2; }
                b.add(T, std::move(j), std::move(ms));
            }
            fo.emplace_back('>', p, e); nc[p] = creof(m2, 0, tid); live.insert(p);
        };
        // the folder's stays: into the archive, and given the mode here where that is the archive's
        auto dirstays = [&](quint32 md) {
            toarc(p, *f, T, e, int(md));
            Z::mbr m2 = f->m; m2.mod_ = md;
            if (md != f->m.mod_) { fop w('m', p); w.mm = m2; fo.push_back(std::move(w)); }
            agree(m2);
        };
        if (fls && !(con(f->m) && con(e->m_))) {
            modkpt(); ++s.mrg_; plan("m", p, T);
            if (con(e->m_)) arcstays(fmd ? f->m.mod_ : e->m_.mod_); else dirstays(fmd ? f->m.mod_ : e->m_.mod_);
            continue;
        }
        // Two texts with their base held: diff3.
        if (o.mrg_ && f->m.knd_ == Z::mfil && e->m_.knd_ == Z::mfil && c && c->knd == Z::mfil && f->m.siz_ <= (1 << 20) && e->m_.siz_ <= (1 << 20)) {
            // The base, read from the archive: the tree now, if it holds that content; the
            // tree the record names, which the journal still holds; or what compaction kept in
            // the attic for a replica that was behind.
            const auto bi = A.byc(T).find(shk(c->sha));
            QByteArray bo;
            bool hb = c->siz == 0;
            if (!hb && bi != A.byc(T).end()) hb = arcall(jz, A.f, A.x, A.x.ent_[bi->second], cc, bo).isEmpty();
            if (!hb) {
                const auto si = bsrc.find(p);
                if (si != bsrc.end() && si->second.first->ent_[si->second.second].m_.sha_ == c->sha) {
                    Z::bcache oc(quint64(16) << 20);
                    hb = arcall(jz, A.f, *si->second.first, si->second.first->ent_[si->second.second], oc, bo).isEmpty();
                }
            }
            if (!hb) {
                for (const auto& v : vws) {
                    if (hb) break;
                    const auto& VC = layx(*v->x, A.trkid(T), true);
                    const auto j = VC.find(shk(c->sha));
                    if (j == VC.end()) continue;
                    Z::bcache oc(quint64(16) << 20);
                    hb = arcall(jz, A.f, *v->x, v->x->ent_[j->second], oc, bo).isEmpty();
                }
            }
            if (!hb) hb = atcget(jz, A.f, A.x, basnam(c->sha, A.trkid(T)), T, bo) && shaof(bo) == c->sha;
            if (hb) {
                QByteArray ba, bf;
                QFile q(rdpath(jn(dir, p), f->m));
                const bool rd = stratazip::plt::opn(q, QIODevice::ReadOnly) && (bf = q.readAll()).size() == qint64(f->m.siz_) && shaof(bf) == f->m.sha_;
                if (rd && arcall(jz, A.f, A.x, *e, cc, ba).isEmpty()
                    && S::istxt(bo) && S::istxt(ba) && S::istxt(bf)) {
                    QByteArray mo;
                    if (S::mrg3(bo, bf, ba, mo)) {
                        Z::mbr mm = f->m;
                        // R1e-2: the mode the archive's side gave it since the two agreed (a file set private there while its
                        // text was edited here had its mode dropped, and put back on both); both sides', the folder's stays, named
                        if (e->m_.mod_ != c->mod && f->m.mod_ == c->mod) mm.mod_ = e->m_.mod_;
                        else if (e->m_.mod_ != c->mod && e->m_.mod_ != f->m.mod_) s.mkp_ << QString("%1 (mode %2 kept, the archive's was %3)").arg(Z::escnam(p)).arg(f->m.mod_, 0, 8).arg(e->m_.mod_, 0, 8);
                        mm.siz_ = quint64(mo.size()); mm.sha_ = shaof(mo); mm.mtm_ = QDateTime::currentMSecsSinceEpoch() * 1000000;
                        Z::jmbr j; j.m_ = mm; msr ms;
                        if (mm.siz_ && A.byc(T).count(shk(mm.sha_))) { j.jk_ = Z::jsam; j.ref_ = mm.sha_; j.m_.ref_ = 1; }
                        else { j.jk_ = Z::jwrt; ms.how = 2; ms.mem = mo; }
                        b.add(T, std::move(j), std::move(ms));
                        fop w('>', p);
                        w.mem = mo; w.mm = mm;
                        fo.push_back(std::move(w));
                        ++s.mrg_; plan("m", p, T);
                        nc[p] = creof(mm, 0, tid); live.insert(p);
                        continue;
                    }
                }
            }
        }
        // A conflict: both kept, the winner in place on both sides, the other beside it on both.
        ++s.cfl_; plan("!", p, T);
        // A folder against a file or link: the folder keeps the path (other paths live under it),
        // the other goes beside it. Otherwise the newer, or the side --prefer names.
        const bool fw = f->m.knd_ == Z::mdir ? true : e->m_.knd_ == Z::mdir ? false : o.prf_ == 'l' || (o.prf_ == 'n' && f->m.mtm_ >= e->m_.mtm_);
        const QByteArray cn = S::cflnam(p, fw ? "archive" : "local", [&](const QByteArray& q) { return A.x.find(q) || F.count(q) || nc.count(q) || all.count(q); });
        s.cfn_ << QString("%1 (the %2 as %3)").arg(Z::escnam(p), fw ? QStringLiteral("archive's") : QStringLiteral("folder's"), Z::escnam(cn));   // batch 4
        if (fw) {
            // the folder's version stays and goes to the archive; the archive's copied aside on both
            if (e->m_.knd_ == Z::mfil && e->m_.siz_) { Z::jmbr j; j.jk_ = Z::jsam; j.m_ = e->m_; j.m_.pth_ = cn; j.ref_ = e->m_.sha_; j.m_.ref_ = 1; b.add(T, std::move(j)); }
            else { Z::jmbr j; j.jk_ = Z::jwrt; j.m_ = e->m_; j.m_.pth_ = cn; b.add(T, std::move(j)); }
            fo.emplace_back('>', cn, e); nc[cn] = creof(e->m_, 0, tid); live.insert(cn);
            dirstays(emd && !fmd ? e->m_.mod_ : f->m.mod_);   // R1e-2: with the mode the other side alone gave
        } else {
            // the archive's version stays and comes into the folder; the folder's moved aside, and
            // sent to the archive under that name
            fen g = *f; g.m.pth_ = cn;
            Z::jmbr j; j.m_ = g.m; msr ms;
            if (g.m.knd_ == Z::mfil && g.m.siz_ && A.byc(T).count(shk(g.m.sha_))) { j.jk_ = Z::jsam; j.ref_ = g.m.sha_; j.m_.ref_ = 1; }
            else { j.jk_ = Z::jwrt; if (g.m.knd_ == Z::mfil) { ms.how = 1; ms.abs = jn(dir, p); ms.st = f->m; } }
            b.add(T, std::move(j), std::move(ms));
            fop r('r', p); r.to = cn; r.mm = f->m;
            fo.push_back(std::move(r));
            nc[cn] = creof(g.m, g.m.mtm_, tid); live.insert(cn);
            arcstays(fmd && !emd ? f->m.mod_ : e->m_.mod_);
        }
    }
    // Folders deleted on one side: gone only if nothing will be left under them.
    std::sort(ddel.begin(), ddel.end(), [](const auto& a, const auto& b2) { return a.first > b2.first; });
    for (const auto& [p, side] : ddel) {
        const QByteArray pre = p + "/";
        const auto it = live.lower_bound(pre);
        if (it != live.end() && it->startsWith(pre)) {
            live.insert(p);
            if (side == 'A') {                              // the folder removed it, the archive keeps something under it: back into the folder
                const Z::ient* e = A.x.find(p);
                if (e) { fo.emplace_back('>', p, e); nc[p] = creof(e->m_, 0, A.trkid(A.own(p))); }
            } else {                                        // the archive removed it, the folder keeps something under it: back into the archive
                const auto fi = F.find(p);
                if (fi != F.end()) { const int T = A.trkof(p); toarc(p, fi->second, T, nullptr); nc[p] = creof(fi->second.m, fi->second.m.mtm_, A.trkid(T)); }
            }
            continue;
        }
        nc.erase(p);
        if (side == 'A') { const int T = A.own(p); tombstone(p, T, Z::mdir); plan("D", p, T); }
        else { fo.emplace_back('x', p); ++s.rmv_; plan("x", p, A.trkof(p)); }
    }
    if (mny) return mnyrfs(A, s);
    er = delgrd(fdel, A, o);
    if (er.isEmpty()) er = chggrd(jz, A, dir, cgd, o);      // R1c
    if (!er.isEmpty()) return er;                           //   the plan says so too
    if (o.dry_) return {};
    // What the archive may not take is refused before the folder is given anything: "nothing done" is said of both.
    if (!fo.empty()) if (const QString b = Z::jrnbad(A.x, stratazip::plt::nam(A.f)); !b.isEmpty()) return b;
    // The new context: what both now hold; a path left out keeps what the last context said of it.
    auto ctxN = [&]() {
        std::map<QByteArray, cre> N = nc;
        for (const QByteArray& p : keep) { const auto c = crec.find(p); if (c != crec.end()) N[p] = c->second; else N.erase(p); }
        for (auto& [p, r] : N) if (r.knd == Z::mdir || r.knd == Z::mlnk) { Z::mbr now; if (stt(nat(jn(dir, p)), now)) r.mtm = now.mtm_; }
        return N;
    };
    // the records of the new context, against the trees as commit num leaves them (pd: an entry
    // not yet written that the records go in with). Nothing when they would say what the records in
    // the archive already say (a pass that finds nothing to do writes nothing), unless a day has
    // passed since one was written: --replica-age counts from it.
    const qint64 nowns = QDateTime::currentMSecsSinceEpoch() * 1000000;
    auto recs = [&](const std::map<QByteArray, cre>& N, const bld* pd, quint64 num) -> std::vector<atw> {
        std::map<int, std::map<QByteArray, cre>> ag;
        for (const auto& [p, c] : N) { const int T = c.trk.isEmpty() ? -1 : A.trkby(c.trk); if (T != -3) ag[T][p] = c; }
        rep np;
        np.nam = rid;
        np.lab = (o.rpn_.isEmpty() ? stratazip::plt::abp(dir) : o.rpn_).toUtf8();
        np.mch = QSysInfo::machineHostName().toUtf8();
        np.gen = A.x.prp_.gen_;
        np.num = num;
        np.tim = nowns;
        np.ino = ino; np.dev = dev; np.btm = btm;
        np.flg = PR.flg | (s.ost_ ? rflstz : 0);
        for (const auto& c : PR.cel) if (Z::celrul(c.tag_) == 0) np.cel.push_back(c);   // rewritten: carry on, drop left out
        for (const auto& [T, m] : ag) if (T >= 0 && !m.empty()) np.lks.insert(A.trkid(T));
        for (const QByteArray& l : PR.lks) if (A.shutid(l)) np.lks.insert(l);
        bool same = !(pd && pd->size()) && s.ncm_ == 0;
        auto fresh = [&](const rep& r) { return r.ok && nowns - r.tim < qint64(86400) * 1000000000 && treesame(A.x, cendx(A.x, size_t(std::min<quint64>(r.num, A.x.cmt_.size())))); };
        std::vector<std::pair<int, rep>> out;
        for (int T : A.trs) {
            std::map<QByteArray, Z::mbr> pr;
            if (pd) { const auto i = pd->prt.find(T); if (i != pd->prt.end()) for (const Z::jmbr& j : i->second) { Z::mbr m = j.m_; if (j.jk_ == Z::jdel) m.knd_ = 0xFF; pr[j.m_.pth_] = m; } }
            const std::map<QByteArray, ove> ov = ovlof(ag[T], A.x, A.lay(T), pr, [&](const QByteArray& p) { return ex.under(p); });
            if (T < 0) {
                np.ovl = ov;
                same = same && fresh(PR) && oveq(PR.ovl, ov) && PR.lks == np.lks && PR.flg == np.flg && PR.ino == ino && PR.btm == btm && PR.lab == np.lab;
                out.push_back({-1, np});
                s.rpo_ = int(ov.size());
            } else {
                const auto li = LR.find(T);
                if (ag[T].empty() && ov.empty() && li == LR.end()) continue;   // a lock this folder has nothing of
                rep lr;
                lr.nam = rid; lr.gen = np.gen; lr.num = num; lr.tim = nowns; lr.ovl = ov;
                if (li != LR.end()) for (const auto& c : li->second.cel) if (Z::celrul(c.tag_) == 0) lr.cel.push_back(c);   //
                same = same && li != LR.end() && fresh(li->second) && oveq(li->second.ovl, ov);
                out.push_back({T, lr});
            }
        }
        std::vector<atw> w;
        if (same) return w;
        for (const auto& [T, r] : out) w.push_back({T, repnam(rid, A.trkid(T)), repput(r)});
        return w;
    };
    Z::sgrun srn;
    Z::sgrun* sr = o.sgk_ ? &srn : nullptr;
    auto done = [&](const QString& e) -> QString { s.who_ = whomak(A, &o.who_); const QString g = sgnend(jz, A, o, s, sr); return e.isEmpty() ? g : e; };
    auto last = [&]() -> quint64 { return A.x.cmt_.empty() ? 0 : A.x.cmt_.back().num_; };
    // The archive first: one commit. When the folder needs nothing, the records go in with it: they
    // agree with the trees that commit leaves. Otherwise the folder, then the records in an entry of
    // their own: a crash between leaves the two sides with the same content and the old records,
    // which the next pass finds converged.
    const bool fe = fo.empty();
    if (b.size() || fe || xl.chg) {
        std::vector<atw> rw = fe ? recs(ctxN(), &b, last() + std::max<size_t>(1, nslc(b))) : std::vector<atw>{};
        const bool rr = !rw.empty();
        rw.insert(rw.end(), xl.w.begin(), xl.w.end());
        if (b.size() || !rw.empty()) {
            std::set<QByteArray> nb;
            er = commit(jz, A, b, o, s, nb, sr, nullptr, nullptr, nullptr, &rw);
            if (!er.isEmpty()) {
                if (nb.empty()) return done(er);
                // a file changed while it was read: nothing was committed; the pass is left for the next
                bsyset(dir, nb, s);                     // R1a-1's sweep: named, as one() names them
                return done({});
            }
            s.rpw_ = rr;
        } else if (xl.chg) {                                // R1f: nothing else to write: the entry that says it
            Z::jcmt c;
            const Z::rsl r = jz.jrnent(A.f, A.x, Z::jent{}, {}, &c);
            if (!r.oky_) return done(stratazip::cod::txt(r));
            s.cmt_ = c.num_; ++s.ncm_;
        }
        if (fe) return done({});
    }
    // The index after the commit, for the reads into the folder.
    std::vector<fop> rm, lat;                               // lat: a file or link where the folder has a folder, once that is empty
    std::stable_sort(fo.begin(), fo.end(), [](const fop& a3, const fop& c2) { return a3.p < c2.p; });   // a folder before what goes in it
    std::map<QByteArray, quint32> fmd;                      // the folders written, or opened to write in, and their permissions, set last
    auto opn = [&](const QByteArray& p) {                   // a folder its owner may not write in, opened while something is put in or taken out
        const QByteArray q = parent(p);
        struct stat st;
        if (q.isEmpty() || ::lstat(nat(jn(dir, q)).constData(), &st) != 0 || !S_ISDIR(st.st_mode) || (st.st_mode & 0300) == 0300) return;
        if (::chmod(nat(jn(dir, q)).constData(), st.st_mode | 0700) == 0) fmd.emplace(q, quint32(st.st_mode & 07777));
    };
    // The folders above p that are not there. One the archive has an entry for was written before what goes in it; one it has none
    // for (an older version's merge dropped it, or a file stood in its place) is made for its owner alone, and taken into the
    // context as made here: its permissions are nobody's choice, so the machine that knows them gives them, and no guess spreads.
    auto abv = [&](const QByteArray& p) {
        std::vector<QByteArray> ms;
        struct stat st;
        for (QByteArray q = parent(p); !q.isEmpty() && ::lstat(nat(jn(dir, q)).constData(), &st) != 0; q = parent(q)) ms.push_back(q);
        for (auto i = ms.rbegin(); i != ms.rend(); ++i) {
            Z::mbr now;
            const QByteArray a2 = nat(jn(dir, *i));
            if (::mkdir(a2.constData(), 0700) != 0 || !stt(a2, now)) return;   // putent says why
            if (!nc.count(*i)) nc[*i] = creof(now, now.mtm_, A.trkid(A.trkof(*i)));
        }
    };
    auto shut = [&]() {                                     // deepest first: one may stand in another that is read-only
        for (auto i = fmd.rbegin(); i != fmd.rend(); ++i) {
            struct stat st;
            const QByteArray a2 = nat(jn(dir, i->first));
            if (::lstat(a2.constData(), &st) == 0 && S_ISDIR(st.st_mode) && quint32(st.st_mode & 07777) != i->second) ::chmod(a2.constData(), mode_t(i->second));
        }
        fmd.clear();
    };
    struct atx { std::function<void()> f; ~atx() { f(); } } atx{shut};   // whatever way the pass ends
    // M1a-2 (22.127, settled): a name this folder's file system folds onto another it holds is
    // refused before it is written: the pass stops, naming both (else the second replaces the
    // first, and the next pass records the first as deleted, everywhere).
    Z::xout wx;
    wx.odr = nat(dir);
    for (const auto& kv : F) wx.wrote.insert(kv.first);
    auto wrone = [&](fop& w) -> QString {                   // one of them; what stops the pass, or nothing
        const auto fi = F.find(w.p);
        const fen* was = fi == F.end() ? nullptr : &fi->second;
        QString why;
        if (w.k == 'm') {                                   // R1e-2: its mode alone
            const QByteArray a2 = nat(jn(dir, w.p));
            if (!still(a2, was) || ::chmod(a2.constData(), mode_t(w.mm.mod_ & 07777)) != 0) { ++s.skp_; nc.erase(w.p); keep.insert(w.p); }
            return {};
        }
        opn(w.p);
        abv(w.k == 'r' ? w.to : w.p);
        if (const QString c = wx.clash(w.k == 'r' ? w.to : w.p); !c.isEmpty()) return (stratazip::cod::cer("namfldfal", c));
        if (w.k == 'r') {
            const QByteArray a2 = nat(jn(dir, w.p)), t = nat(jn(dir, w.to));
            if (!still(a2, was) || ::rename(a2.constData(), t.constData()) != 0) { ++s.skp_; nc.erase(w.to); nc.erase(w.p); keep.insert(w.p); }
            else F.erase(w.p);                              // moved aside: the path is now free
            return {};
        }
        const Z::ient* e = w.e ? A.x.find(w.p) : nullptr;  // the index moved with the commit: look again
        if (w.e && !e) e = w.e;
        Z::ient tmp;
        const QByteArray* mem = nullptr;
        if (!w.e) { tmp.m_ = w.mm; tmp.m_.pth_ = w.p; e = &tmp; mem = &w.mem; }
        const auto fj = F.find(w.p);
        const fen* cur = fj == F.end() ? nullptr : &fj->second;
        const int r = putent(jz, A, cc, dir, w.p, *e, cur, o.fsy_, mem, s.pby_, why);
        if (r < 0) return why;
        if (r > 0) { ++s.skp_; nc.erase(w.p); keep.insert(w.p); if (s.put_) --s.put_; return {}; }
        if (e->m_.knd_ == Z::mdir) fmd[w.p] = quint32(e->m_.mod_ & 07777);
        wx.note(w.p);
        Z::mbr now;
        if (stt(nat(jn(dir, w.p)), now)) nc[w.p].mtm = now.mtm_;
        return {};
    };
    for (fop& w : fo) {
        const auto fi = F.find(w.p);
        if (w.k == 'x') { rm.push_back(w); continue; }
        if (w.k == '>' && fi != F.end() && fi->second.m.knd_ == Z::mdir && (w.e ? w.e->m_.knd_ : w.mm.knd_) != Z::mdir) { lat.push_back(w); continue; }
        if (const QString er2 = wrone(w); !er2.isEmpty()) return done(er2);
    }
    std::sort(rm.begin(), rm.end(), [](const fop& a3, const fop& c2) { return a3.p > c2.p; });
    std::set<QByteArray> kpd;                               // R1f: folders kept for what is left out in them
    for (const fop& w : rm) {
        const auto fi = F.find(w.p);
        if (fi == F.end()) continue;
        opn(w.p);
        if (rement(dir, w.p, fi->second) != 0) {
            // R1f: a folder that holds only what is left out: it stays for that, and that is no change made meanwhile
            int in = 0, no = 0;
            if (fi->second.m.knd_ == Z::mdir) for (const QByteArray& n : stratazip::plt::lst(nat(jn(dir, w.p)))) { const QByteArray q = w.p + "/" + n; ++(ex.hit(q) || kpd.count(q) ? in : no); }
            if (in && !no) { ++s.exd_; kpd.insert(w.p); } else ++s.skp_;
            if (s.rmv_) --s.rmv_;
            keep.insert(w.p);
        }
    }
    for (fop& w : lat) if (const QString er2 = wrone(w); !er2.isEmpty()) return done(er2);
    shut();
    // The records, in an entry of their own (the trees as they now stand).
    const std::vector<atw> rw = recs(ctxN(), nullptr, last() + 1);
    if (!rw.empty()) {
        bld e0;
        std::set<QByteArray> nb;
        er = commit(jz, A, e0, o, s, nb, sr, nullptr, nullptr, nullptr, &rw);
        if (!er.isEmpty()) return done(er);
        s.rpw_ = true;
    }
    return done({});
}

std::atomic<bool> quit{false};
void onsig(int) { quit = true; }

#if defined(__linux__)
// R1c (the fifth pass): how many folders it could not watch, and why (errno): the system lets a user watch so many.
struct wmis { int all = 0, mis = 0, why = 0; };
wmis addw(int fd, const QString& root, const exs& ex) {
    wmis w;
    std::vector<QByteArray> ds{QByteArray()};
    const QByteArray rb = nat(root);
    while (!ds.empty()) {
        const QByteArray d = ds.back();
        ds.pop_back();
        const QByteArray full = d.isEmpty() ? rb : rb + "/" + d;
        ++w.all;
        if (stratazip::tst::set("STRATAZIP_NOWCH") || inotify_add_watch(fd, full.constData(), IN_CREATE | IN_DELETE | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB | IN_DELETE_SELF | IN_MODIFY) < 0) {
            const int en = stratazip::tst::set("STRATAZIP_NOWCH") ? ENOSPC : errno;
            if (en != ENOENT && en != ENOTDIR) { ++w.mis; w.why = en; }   // gone meanwhile: nothing to watch
        }
        DIR* dp = ::opendir(full.constData());
        if (!dp) continue;
        while (struct dirent* de = ::readdir(dp)) {
            const QByteArray nm(de->d_name);
            if (nm == "." || nm == "..") continue;
            const QByteArray rel = d.isEmpty() ? nm : d + "/" + nm;
            if (ex.hit(rel)) continue;
            struct stat st;
            if (::lstat((rb + "/" + rel).constData(), &st) == 0 && S_ISDIR(st.st_mode)) ds.push_back(rel);
        }
        ::closedir(dp);
    }
    return w;
}
#endif

} // namespace

// ==============================================================================
// The public calls
// ==============================================================================

QString
S::ver() {
    return QStringLiteral("format 11 sync: the quick check, three views, diff3 and watcher, on the journal; each folder's agreement kept in the archive's attic");
}

void
S::cmpset(
     int                                                        days
    ,bool                                                       forget
) {
    cmpage = days;
    cmpfgt = forget;
}

QStringList
S::repinf(
     const Z&                                                   z
    ,const QString&                                             arc
    ,QJsonObject*                                               js
    ,qint64                                                     lim
) {
    QStringList l;
    QJsonArray ja;                                        // the same, for --info --json
    QFile f0(arc);
    Z::idx x;
    if (!stratazip::plt::opn(f0, QIODevice::ReadOnly)) return l;
    Z::lim f(f0, lim < 0 ? f0.size() : lim);             // --at
    if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !z.idxopn(f, x).oky_) return l;
    int nrep = 0, nbas = 0, nlr = 0;
    quint64 bby = 0;
    for (const auto& [p, i] : x.atl_.byp_) {
        const Z::ient& e = x.ent_[i];
        if (p.startsWith("snc/bas/")) { ++nbas; bby += e.m_.siz_; continue; }
        if (!p.startsWith("snc/rep/")) continue;
        const QByteArray lid = e.alk_ < 0 ? QByteArray() : lidb(x.lks_[size_t(e.alk_)].id_);
        QByteArray d;
        Z::bcache c(quint64(16) << 20);
        rep r;
        if (!arcall(z, f, x, e, c, d).isEmpty() || !repget(d, r, lid)) { l << "replica record " + QString::fromUtf8(p) + ": unreadable"; QJsonObject o; o["record"] = QString::fromUtf8(p); o["readable"] = false; ja.append(o); continue; }
        const QString when = QDateTime::fromMSecsSinceEpoch(r.tim / 1000000).toUTC().toString(Qt::ISODate);
        const QString at = r.gen != x.prp_.gen_ ? QString("generation %1 (stale: met as new)").arg(r.gen)
                         : r.num == 0 ? QStringLiteral("the base") : QString("commit #%1").arg(r.num);
        const bool cur = r.gen == x.prp_.gen_ && refok(x, r, i) && treesame(x, cendx(x, size_t(r.num)));
        {
            QJsonObject o;
            o["name"] = QString::fromLatin1(r.nam.toHex());
            o["record"] = QString::fromUtf8(p);
            o["readable"] = true;
            if (e.alk_ < 0) { o["label"] = QString::fromUtf8(r.lab); o["machine"] = QString::fromUtf8(r.mch); o["locks"] = int(r.lks.size()); }
            else o["lock"] = QString::fromUtf8(x.lks_[size_t(e.alk_)].nam_);
            o["generation"] = double(r.gen);
            o["stale"] = r.gen != x.prp_.gen_;
            o["commit"] = double(r.num);
            o["current"] = cur;
            o["last_synced_ns"] = double(r.tim);
            o["differs_at"] = int(r.ovl.size());
            ja.append(o);
        }
        if (e.alk_ < 0) {
            ++nrep;
            l << QString("replica %1: %2%3; agreed with %4%5, last synced %6; %7 path(s) where it knowingly differs%8")
                     .arg(QString::fromLatin1(r.nam.left(4).toHex()), QString::fromUtf8(r.lab), r.mch.isEmpty() ? QString() : " on " + QString::fromUtf8(r.mch))
                     .arg(at, cur ? QStringLiteral(" (the tree now)") : QStringLiteral(" (behind)"), when).arg(r.ovl.size())
                     .arg(r.lks.empty() ? QString() : QString("; paths under %1 lock(s)").arg(r.lks.size()));
            if (!r.cel.empty()) {                         // a later version's fields in the record, by their rule
                static const char* const rn[4] = {"carry", "drop", "keep-out", "must-read"};
                QStringList cl;
                for (const auto& c : r.cel) cl << QString("tag %1, %2").arg(c.tag_).arg(QString::fromLatin1(rn[Z::celrul(c.tag_)]));
                l.last() += "; fields of a later version: " + cl.join(", ");
            }
        } else {
            ++nlr;
            l << QString("replica %1: its record under the lock %2 (sealed): agreed with %3%4; %5 path(s) where it knowingly differs")
                     .arg(QString::fromLatin1(r.nam.left(4).toHex()), QString::fromUtf8(x.lks_[size_t(e.alk_)].nam_), at, cur ? QStringLiteral(" (the tree now)") : QStringLiteral(" (behind)")).arg(r.ovl.size());
        }
    }
    if (nbas) l << QString("bases kept for replicas that are behind: %1 text(s), %2 bytes").arg(nbas).arg(bby);
    // what the attic holds under locks not open: that it is there, nothing of what it says
    int shut = 0;
    QStringList sl;
    for (const Z::isg& g : x.sgs_)
        if (g.lck_ >= 0 && !x.lks_[size_t(g.lck_)].opn_ && g.opq_) { ++shut; const QString n = QString::fromUtf8(x.lks_[size_t(g.lck_)].nam_); if (!sl.contains(n)) sl << n; }
    if (shut && (nrep || nlr || !x.atl_.byp_.empty() || x.atn_))
        l << QString("sealed segments under locks not open (%1): %2; any replica records among them are sealed with them, unread").arg(sl.join(", ")).arg(shut);
    if (js) {
        (*js)["replicas"] = ja;
        QJsonObject b;
        b["texts"] = nbas;
        b["bytes"] = double(bby);
        (*js)["bases"] = b;
        if (shut && (nrep || nlr || !x.atl_.byp_.empty() || x.atn_)) (*js)["sealed_unread"] = shut;
    }
    return l;
}

QByteArray
S::sid(
     QIODevice&                                                 in
    ,const Z::idx&                                              x
) {
    stratazip::cryprm::sha256ctx h;
    const char tag[] = "stratazip sync id";
    h.add(tag, sizeof tag - 1);
    const qint64 n = x.bse_ - x.eor_;
    quint8 le[8];
    for (int i = 0; i < 8; ++i) le[i] = quint8(quint64(x.bse_) >> (8 * i));
    h.add(le, 8);
    if (n > 0 && n < (qint64(1) << 30) && in.seek(x.eor_)) {
        const QByteArray d = in.read(n);
        h.add(d.constData(), size_t(d.size()));
    }
    const h256 r = h.fin();
    return QByteArray(reinterpret_cast<const char*>(r.data()), 16);
}

bool
S::istxt(
     const QByteArray&                                          d
) {
    return d.size() <= (1 << 20) && !d.contains('\0');
}

QByteArray
S::cflnam(
     const QByteArray&                                          pth
    ,const char*                                                sd
    ,const std::function<bool(const QByteArray&)>&              taken
) {
    const QByteArray dir = parent(pth), nm = namof(pth);
    const int dot = nm.indexOf('.', 1);
    const QByteArray base = dot > 0 ? nm.left(dot) : nm, suf = dot > 0 ? nm.mid(dot) : QByteArray();
    const QByteArray ts = QDateTime::currentDateTime().toString("yyyyMMdd-HHmmss").toLatin1();
    // found by its kill loops, which count every line written: two conflicts on one path in one
    // second gave one name, and the second conflict's copy replaced the first's. A name taken is
    // never used again.
    for (int k = 1; ; ++k) {
        const QByteArray n = base + ".stz-conflict-" + ts + "-" + sd + (k > 1 ? "-" + QByteArray::number(k) : QByteArray()) + suf;
        const QByteArray r = dir.isEmpty() ? n : dir + "/" + n;
        if (!taken || !taken(r)) return r;
    }
}

qint64
S::dursec(
     const QString&                                             s
) {
    if (s.isEmpty()) return -1;
    qint64 k = 1;
    QString n = s;
    const QChar u = s.back();
    if (u == 's') { n.chop(1); }
    else if (u == 'm') { k = 60; n.chop(1); }
    else if (u == 'h') { k = 3600; n.chop(1); }
    else if (u == 'd') { k = 86400; n.chop(1); }
    bool ok = false;
    const qint64 v = n.toLongLong(&ok);
    return ok && v >= 0 ? v * k : -1;
}

QString
S::unit(
     const QString&                                             exe
    ,const QString&                                             dir
    ,const QString&                                             arc
    ,const QStringList&                                         extra
) {
    auto q = [](const QString& a) { QString b = a; b.replace('\\', "\\\\").replace('"', "\\\""); return a.contains(' ') || a.contains('"') ? "\"" + b + "\"" : b; };
    QStringList cmd{q(stratazip::plt::abp(exe)), "--watch"};
    for (const QString& e : extra) cmd << q(e);
    cmd << q(stratazip::plt::abp(dir)) << q(stratazip::plt::abp(arc));
    return QString(
        "# StrataZip: %1 kept in %2 as it changes\n"
        "# Save as ~/.config/systemd/user/stratazip-watch-<name>.service, then:\n"
        "#   systemctl --user daemon-reload && systemctl --user enable --now stratazip-watch-<name>\n"
        "[Unit]\n"
        "Description=StrataZip: %1 into %2\n"
        "After=default.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=%3\n"
        "Restart=on-failure\n"
        "RestartSec=30\n"
        "Nice=10\n"
        "IOSchedulingClass=idle\n"
        "KillSignal=SIGTERM\n"
        "TimeoutStopSec=300\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n").arg(stratazip::plt::abp(dir), stratazip::plt::abp(arc), cmd.join(' '));
}

Z::rsl
S::sync(
     const Z&                                                   z
    ,const QString&                                             dir
    ,const QString&                                             arc
    ,const opt&                                                 o
    ,sts*                                                       s
    ,QStringList*                                               pln
) {
    rsl res;
    sts loc;
    sts& st = s ? *s : loc;
    st = sts{};
    st.bgn_ = QDateTime::currentMSecsSinceEpoch() * 1000000;
    const double t0 = now();
    // two ways: a folder not there yet is made (it is to receive the archive's tree)
    if (o.two_ && !o.dry_ && !stratazip::plt::xst(dir) && !stratazip::plt::mkp(dir)) { res.cod_ = "outunwrfs"; stratazip::cod::put(res, "cannot make " + dir); return res; }
    if (!stratazip::plt::isd(dir)) { res.cod_ = "srckndrfs"; stratazip::cod::put(res, "not a folder: " + dir); return res; }
    // A missing archive is made: from the folder at once when nothing in it is left out, else an
    // empty base the pass then fills (and compacts).
    if (o.who_.set_ && !stratazip::plt::xst(arc)) {             // R1c: a watch's archive: never made afresh in its place
        res.cod_ = "arcmisrfs"; stratazip::cod::put(res, arc + " is not there any more (moved or deleted, or its disk is not mounted): no new archive is made in its place"
            + (o.who_.mem_ ? QString(". This folder last synced with it on %1, at commit #%2: put it back, or --new to make a new one").arg(memday(o.who_.mem_)).arg(o.who_.cmt_) : QString())); return res;
    }
    struct bse { bool w_ = Z::tldbse(); ~bse() { Z::tldbse() = w_; } } bse_;   // put back as it was
    if (!stratazip::plt::xst(arc)) {
        Z::tldbse() = true;                                 // what the run says is said of the archive it makes
        if (!o.nex_.isEmpty()) { stratazip::cod::put(res, stratazip::cod::cer("excmisrfs", "--no-exclude " + o.nex_.front() + ": " + arc + " is not there yet, and remembers nothing")); return res; }
        Z zn = z;                                         // R1f: made remembering what was left out of it
        zn.setexc(o.exc_);
        QStringList exn = o.exc_;
        exn.removeDuplicates();
        const bool exb = Z::excbig([&] { std::vector<QByteArray> v; for (const QString& p : exn) v.push_back(p.toUtf8()); return v; }());
        auto exsay = [&]() { st.exl_ = exn; st.exb_ = exb; if (!exb) st.exa_ = exn; };
        if (o.dry_) {
            if (pln) {
                ftr F; int skp = 0;
                const QString e = scan(dir, exsmak(dir, arc, o.exc_), F, skp, &st.lft_, &st.nte_, o.mnw_, false, false, !o.str_);
                if (!e.isEmpty()) { stratazip::cod::put(res, e); return res; }
                for (const auto& [p, f] : F) pln->append("A " + Z::escnam(p));
                st.add_ = int(F.size());
            }
            exsay();
            res.oky_ = true;
            return res;
        }
        const exs ex = exsmak(dir, arc, o.exc_);
        ftr F; int skp = 0;
        QStringList lf0;
        QString e = scan(dir, ex, F, skp, &lf0, nullptr, o.mnw_, false, false, !o.str_);
        if (!e.isEmpty()) { stratazip::cod::put(res, e); return res; }
        if (o.str_ && !lf0.isEmpty()) { st.lft_ = lf0; stratazip::cod::put(res, stratazip::cod::cer("runstrrfs", QString("--strict, and %1 would be left out (named above); no archive made").arg(lf0.size()))); return res; }
        // direnc takes the whole folder: only when the scan left nothing out
        int all = 0;
        {
            std::vector<QByteArray> ds{QByteArray()};
            const QByteArray rb = nat(dir);
            while (!ds.empty()) {
                const QByteArray d = ds.back(); ds.pop_back();
                DIR* dp = ::opendir((d.isEmpty() ? rb : rb + "/" + d).constData());
                if (!dp) continue;
                while (struct dirent* de = ::readdir(dp)) {
                    const QByteArray nm(de->d_name);
                    if (nm == "." || nm == "..") continue;
                    const QByteArray rel = d.isEmpty() ? nm : d + "/" + nm;
                    ++all;
                    struct stat ss;
                    if (::lstat((rb + "/" + rel).constData(), &ss) == 0 && S_ISDIR(ss.st_mode)) ds.push_back(rel);
                }
                ::closedir(dp);
            }
        }
        // (1.2.1: and nothing it cannot keep; else the pass below says what it left out)
        const bool whole = all == int(F.size()) + skp && lf0.isEmpty();
        if (whole) {
            stratazip::plt::sav f(arc);
            if (!stratazip::plt::opn(f, QIODevice::WriteOnly)) { res.cod_ = "arcunwrfs"; stratazip::cod::put(res, "cannot write " + arc + ": " + stratazip::plt::qtwhy(f)); return res; }
            Z::dsts d;
            const Z::rsl r = zn.direnc(dir, f, QString(), &d);
            if (!r.oky_) { f.cancelWriting(); stratazip::cod::put(res, r.msg_); res.cod_ = r.cod_; return res; }
            if (!f.commit()) { res.cod_ = "arcunwfal"; stratazip::cod::put(res, "cannot write " + arc + ": " + stratazip::plt::qtwhy(f)); return res; }
            st.add_ = d.fil_ + d.dir_ + d.lnk_;
            st.byt_ = d.byt_;
            fldset(F, st.fld_, st.fln_);                    // batch 4: the names that fold, said when the archive is made too (M1a-2 missed this path)
            if (pln) for (const auto& [p, f2] : F) pln->append("A " + Z::escnam(p));
        } else {
            e = mkempty(zn, arc);
            if (!e.isEmpty()) { stratazip::cod::put(res, e); return res; }
        }
        st.new_ = true;
        exsay();
        // 1.2.1: --sign-with signs what was made, the base included (a base is no commit, so
        // the pass's own signing never reached it); a compaction below would drop a signature
        // made before it, so the made archive is signed last, once.
        auto sgnmade = [&]() -> bool {
            if (!o.sgk_) return true;
            const Z::rsl g = z.arcsgn(arc, *o.sgk_);
            if (!g.oky_) { stratazip::cod::put(res, stratazip::cod::cer("sgnunwfal", "made, but not signed: " + g.msg_)); return false; }
            st.sgd_ = true;
            return true;
        };
        auto who = [&]() { arv Q; if (arcopn(z, arc, false, Q).isEmpty()) st.who_ = whomak(Q); };   // R1c
        if (whole && !o.two_) { for (const auto& [p, f] : F) if (ctmok(f.ctm)) st.ctm_ = std::max(st.ctm_, f.ctm); st.sec_ = now() - t0; if (!sgnmade()) return res; who(); res.oky_ = true; return res; }
        sts s2;
        const QString e2 = o.two_ ? two(z, dir, arc, o, s2, whole ? nullptr : pln) : one(z, dir, arc, o, s2, pln);
        if (!e2.isEmpty()) { stratazip::cod::put(res, e2); return res; }
        if (!whole) {                                         // the tree as a fresh archive's: compacted
            Z::cmps c;
            const Z::rsl r = z.arccmp(arc, 0, &c);
            if (!r.oky_) { stratazip::cod::put(res, stratazip::cod::cer("cmpunwfal", "made, but not compacted: " + stratazip::cod::cln(r.msg_))); return res; }   // batch 5: its own code (the archive was written)
            st.cmp_ = true;
            st.add_ = s2.add_; st.byt_ = s2.byt_;
        }
        st.qck_ = s2.qck_; st.hsh_ = s2.hsh_; st.red_ = s2.red_;
        st.lft_ = s2.lft_; st.nte_ = s2.nte_; st.skp_ = s2.skp_;
        st.fld_ = s2.fld_; st.fln_ = s2.fln_;
        st.ctm_ = s2.ctm_;
        if (!sgnmade()) return res;
        who();
        st.sec_ = now() - t0;
        res.oky_ = true;
        return res;
    }
    const QString e = o.two_ ? two(z, dir, arc, o, st, pln) : one(z, dir, arc, o, st, pln);
    if (!e.isEmpty()) { stratazip::cod::put(res, e); return res; }
    if (o.cmp_ && !o.dry_) {                              // R1a-3: --compact is kept though this pass changed nothing (it was dropped): with no commits to fold it does nothing
        Z::cmps c;
        Z cz = z;
        if (o.rng_) cz.setrng(o.rng_);
        { arv Q; Z::tldbse() = st.cmt_ && arcopn(z, arc, false, Q).isEmpty() && Q.x.lks_.empty(); }   // the commit just made is folded: what it says goes to the new base (in clear: not where there are locks)
        const Z::rsl r = cz.arccmp(arc, 0, &c);
        if (!r.oky_) { stratazip::cod::put(res, stratazip::cod::cer("cmpunwfal", "synced, but not compacted: " + stratazip::cod::cln(r.msg_))); return res; }   // batch 5
        st.cmp_ = !c.non_;
        st.sgx_ = c.sgx_;
        memnow(z, arc, st);                                 //
    }
    st.sec_ = now() - t0;
    res.oky_ = true;
    return res;
}

// R1e-1: the pass's lines about new paths of an archive with locks (sts' tsl_, npl_), each with its code but the first,
// which is the report's.
QStringList
S::newsay(
     const sts&                                                 s
) {
    QStringList l;
    if (s.tsl_) l << QString("%1 new path(s) at the top sealed under %2").arg(s.tsl_).arg(s.tsn_);
    if (s.onw_) l << stratazip::cod::cer("ownaddnte", QString("%1 path(s) get their owners recorded, user and group names included: the archive held none before. --compact --no-owners takes them out, and the archive then keeps them out").arg(s.onw_));   // R1e-2
    if (!s.mkp_.isEmpty()) l << stratazip::cod::cer("mbrkptwrn", QString("%1 path(s) given a mode or an owner on both sides, and not the same: one kept: %2%3").arg(s.mkp_.size()).arg(s.mkp_.mid(0, 20).join("; ")).arg(s.mkp_.size() > 20 ? "; ..." : ""));   // R1e-2
    if (s.npl_) l << stratazip::cod::cer("pthplnwrn", QString("%1 new path(s) in clear: the archive has locks, and none is for them: %2%3. --list with no key shows all that is in clear; --seal puts it under a lock")
                                                   .arg(s.npl_).arg(s.npn_.join("; ")).arg(s.npl_ > s.npn_.size() ? "; ..." : ""));
    // R1f: once, when it changes
    auto nms = [](const QStringList& v) { QStringList n; for (const QString& p : v.mid(0, 20)) n << Z::escnam(stratazip::plt::enc(p)); return n.join(", ") + (v.size() > 20 ? QString(" and %1 more").arg(v.size() - 20) : QString()); };
    if (!s.exa_.isEmpty()) l << stratazip::cod::cer("excchgnte", "the archive remembers to leave out " + nms(s.exa_) + ": every later sync of it keeps to that, from any folder (--info lists them, --no-exclude <glob> takes one back). What is in the archive already stays");
    if (!s.exr_.isEmpty()) l << stratazip::cod::cer("excchgnte", "the archive no longer leaves out " + nms(s.exr_));
    if (s.exb_) l << stratazip::cod::cer("exclimwrn", "the exclusions given are too long a list for the archive to remember (32 KiB is the most): this pass kept to them, and a later one does only if they are given again");
    return l;
}

// ----the machine's memory ----
QString
S::memunw(
     const QString&                                             why
) {
    return QString("what this folder synced with could not be remembered (%1): the next sync will not know its archive if it is missing, another or older. STRATAZIP_STATE=<folder> keeps the memory elsewhere, STRATAZIP_STATE=off keeps none").arg(why);
}
static bool memdir(const QString& dir, const stratazip::stt::prg& p) {
    quint64 ino = 0, dev = 0;
    qint64 btm = 0;
    return dirid(dir, ino, dev, btm) && ino == p.ino && (!btm || !p.btm || btm == p.btm);
}
void
S::memget(
     const QString&                                             dir
    ,const QString&                                             arc
    ,opt&                                                       o
) {
    stratazip::stt::prg p;
    if (o.new_ || !stratazip::stt::get(dir, arc, p) || p.id.size() != 17) return;
    wid& w = o.who_;
    w = wid();
    w.set_ = true;
    w.hid_ = p.id[0] == 'I';
    if (w.hid_) std::memcpy(w.id_.data(), p.id.constData() + 1, 16); else w.sid_ = p.id.mid(1);
    w.gen_ = p.gen; w.cmt_ = p.cmt; w.tip_ = p.tip; w.cnt_ = p.cnt; w.mem_ = std::max<qint64>(p.tim, 1);
    // another folder at its path (put back from a copy, say): its files' change times say nothing of what this archive took in, so all are read
    // once. Not on a network or FUSE mount, whose numbers may change at each mounting.
    o.cts_ = memdir(dir, p) || stratazip::plt::cloud(nat(dir)) == 1 ? p.ctm : 1;
}
static stratazip::stt::prg memof(const QString& dir, const QString& arc, const S::wid& w, qint64 cts) {
    stratazip::stt::prg p;
    p.dir = stratazip::stt::pth(dir); p.arc = stratazip::stt::pth(arc);
    p.id = w.hid_ ? "I" + QByteArray(reinterpret_cast<const char*>(w.id_.data()), 16) : "B" + w.sid_;
    p.gen = w.gen_; p.cmt = w.cmt_; p.tip = w.tip_; p.cnt = w.cnt_;
    p.tim = QDateTime::currentMSecsSinceEpoch() * 1000000;
    p.ctm = cts;
    quint64 dev = 0;
    dirid(dir, p.ino, dev, p.btm);
    return p;
}
bool
S::memput(
     const QString&                                             dir
    ,const QString&                                             arc
    ,const sts&                                                 s
    ,QString&                                                   why
) {
    if (!s.who_.set_ || stratazip::stt::dir().isEmpty()) return true;
    stratazip::stt::prg p = memof(dir, arc, s.who_, bound(s));
    if (!stratazip::stt::put(p, why)) return false;
    if (stratazip::stt::wrt().erase(arc) && s.who_.hid_) {        // and the archive's place, for the writers and readers that have no folder
        p.dir.clear(); p.tip = s.who_.tip_.mid(s.who_.sid_.size()); p.ino = 0; p.btm = 0; p.ctm = 0;
        return stratazip::stt::put(p, why);
    }
    return true;
}
void
S::memerr(
     const QString&                                             dir
    ,const QString&                                             arc
    ,const char*                                                cod
    ,const QString&                                             msg
) {
    stratazip::stt::prg p;
    if (!stratazip::stt::get(dir, arc, p)) return;                // only of a folder it knows
    p.err = (stratazip::cod::cln(msg) + (cod ? QString(" [%1]").arg(cod) : QString())).toUtf8().left(2000);
    p.ert = QDateTime::currentMSecsSinceEpoch() * 1000000;
    QString w;
    stratazip::stt::put(p, w);
}
void
S::memnow(
     const Z&                                                   z
    ,const QString&                                             arc
    ,sts&                                                       s
) {
    arv A;
    if (arcopn(z, arc, false, A).isEmpty()) s.who_ = whomak(A, &s.who_);
}
void
S::memnew(
     const Z&                                                   z
    ,const QString&                                             dir
    ,const QString&                                             arc
    ,qint64                                                     bgn
) {
    stratazip::stt::prg p;
    arv A;
    if (!stratazip::stt::get(dir, arc, p) || !arcopn(z, arc, false, A).isEmpty()) return;
    const qint64 b = bgn - 2000000000;
    QString w;
    stratazip::stt::put(memof(dir, arc, whomak(A), stratazip::plt::cloud(nat(dir)) == 1 ? std::min(b, p.ctm) : b), w);
}
std::vector<S::mst>
S::memlst(
     const Z&                                                   z
) {
    std::vector<mst> v;
    for (stratazip::stt::prg& p : stratazip::stt::all()) {
        mst m;
        const QString a = stratazip::plt::dec(p.arc), d = stratazip::plt::dec(p.dir);
        m.cmt_ = p.cmt;
        if (p.arc.startsWith("ssh://")) m.st_ = QStringLiteral("far, not looked at");
        else if (!stratazip::plt::xst(a)) m.st_ = QStringLiteral("not there");
        else {
            arv A;
            opt o;
            sts s;
            memget(d, a, o);
            if (!arcopn(z, a, false, A).isEmpty()) m.st_ = QStringLiteral("not readable");
            else {
                m.cmt_ = A.x.cmt_.size();
                QString e = whochk(A, o, s);
                const char* c = stratazip::cod::cut(e);
                m.st_ = c ? (std::strcmp(c, "cmtoldrfs") ? QStringLiteral("another archive") : QStringLiteral("went back")) : s.rpl_ ? QStringLiteral("another version") : whomak(A, &o.who_).tip_ == p.tip ? QStringLiteral("as it was left") : QStringLiteral("further on");
            }
        }
        m.p_ = std::move(p);
        v.push_back(std::move(m));
    }
    return v;
}

// what mended it says, for a report or a watch's log.
static QStringList mndsay(const QString& arc, const Z::inps& i, qint64 kep) {
    QStringList l{arc + ": mended in place, and read back whole: " + i.say_ + (i.kpt_.isEmpty() ? QStringLiteral("; the damaged one is not kept") : "; the damaged one is kept as " + i.kpt_ + QString(", %1 day(s)").arg(kep / 86400))};
    for (const QString& g : i.gon_) l << "removed, its time up: " + g;
    return l;
}
S::rsl
S::syncm(
     const Z&                                                   z
    ,const QString&                                             dir
    ,const QString&                                             arc
    ,const opt&                                                 o
    ,sts*                                                       s
    ,QStringList*                                               pln
    ,QStringList&                                               said
    ,int&                                                       sta
) {
    if ((!o.aut_ && !o.ask_) || o.dry_ || arc.startsWith("ssh://")) return sync(z, dir, arc, o, s, pln);
    quint64 d0 = 0, d1 = 0; int c0 = 0, c1 = 0;
    Z::jstget(d0, c0);
    rsl r = sync(z, dir, arc, o, s, pln);
    Z::jstget(d1, c1);
    static const char* const dc[] = {"jrndmgrfs", "jrndmgfal", "arcdmgrpr", "arcdmgfal", "mbrdmgfal"};
    const bool ref = !r.oky_ && r.cod_ && std::any_of(std::begin(dc), std::end(dc), [&](const char* c) { return !std::strcmp(c, r.cod_); });
    if (!ref && !(r.oky_ && (c1 > c0 || d1 > d0))) return r;
    Z::inps i;
    const rsl m = z.arcinp(arc, {}, o.kep_, i, o.aut_ ? std::function<bool(const QString&)>() : o.ask_);
    if (!m.oky_ && !m.cod_) return r;                      // answered no
    if (!m.oky_) { sta = std::max(sta, 1); said << stratazip::cod::cer(m.cod_ ? m.cod_ : "arcirrfal", "not mended: " + stratazip::cod::cln(m.msg_)); return r; }
    if (i.non_) return r;
    said << mndsay(arc, i, o.kep_);
    Z::jstclr();
    stratazip::stt::vfyput(stratazip::stt::pth(arc), {});
    return ref ? sync(z, dir, arc, o, s, pln) : r;
}
void
S::verify(
     const Z&                                                   z
    ,const QString&                                             arc
    ,const opt&                                                 o
    ,bool                                                       now_
    ,QStringList&                                               said
    ,int&                                                       sta
) {
    const QByteArray a = stratazip::stt::pth(arc);
    stratazip::stt::prg p;
    const qint64 t = QDateTime::currentMSecsSinceEpoch() * 1000000;
    if (!now_ && (o.vfe_ <= 0 || (stratazip::stt::vfyget(a, p) && p.tim > 0 && p.tim <= t && p.err.isEmpty() && t - p.tim < o.vfe_ * 1000000000))) return;
    const double t0 = now();
    QString e = z.arcsnd(arc);
    if (e.isEmpty()) {
        stratazip::stt::vfyput(a, {});
        said << QString("%1: checked, whole: all of its %2 bytes against its hashes, %3 s").arg(arc).arg(stratazip::plt::siz(arc)).arg(now() - t0, 0, 'f', 1);
        if (o.kep_ > 0) for (const QString& g : Z::dmgold(arc, o.kep_)) said << "removed, its time up: " + g;
        return;
    }
    const char* c = stratazip::cod::cut(e);
    if (c && !std::strcmp(c, "arcunrfal")) { sta = std::max(sta, 1); said << stratazip::cod::cer(c, "not checked: " + e); return; }
    if (o.aut_ || o.ask_) {
        Z::inps i;
        const rsl m = z.arcinp(arc, {}, o.kep_, i, o.aut_ ? std::function<bool(const QString&)>() : o.ask_);
        if (m.oky_) { stratazip::stt::vfyput(a, {}); if (!i.non_) said << mndsay(arc, i, o.kep_); return; }
        e += m.cod_ ? "; not mended: " + stratazip::cod::cln(m.msg_) : QStringLiteral("; left as it is");
        if (m.cod_ && !std::strcmp(m.cod_, "arcirrfal")) c = "arcirrfal";
    } else e += "; --repair --in-place " + arc + " mends what can be mended and keeps the damaged one (--auto-repair: a sync does it as it finds it)";
    stratazip::stt::vfyput(a, QByteArray(c) + " " + e.toUtf8());
    sta = sta == 1 || stratazip::cod::status(c) != 3 ? 1 : 3;
    said << stratazip::cod::cer(c, e);
}

int
S::watch(
     const Z&                                                   z
    ,const QString&                                             dir
    ,const QString&                                             arc
    ,const opt&                                                 o
    ,int                                                        ivl
    ,qint64                                                     cev
    ,const say&                                                 log
    ,const std::function<bool()>&                               stop
) {
    quit = false;
    std::signal(SIGINT, onsig);
    std::signal(SIGTERM, onsig);
    // R1f: with what the archive remembers, so a folder it leaves out is not watched; a pass that learns more says so
    QStringList exn = o.exc_;
    if (stratazip::plt::xst(arc)) {
        arv A;
        bool shut = false;
        if (arcopn(z, arc, false, A).isEmpty()) { z.clmrd(A.f, A.x); for (const QByteArray& p : excrd(A.x, shut)) if (!exn.contains(stratazip::plt::dec(p))) exn << stratazip::plt::dec(p); }
    }
    exs ex = exsmak(dir, arc, exn);
    double lcmp = now(), lvfy = -1e18, lvdn = 0;            // when a verify was last asked for, and done where the machine keeps no memory
    int bad = 0;
    QStringList llf;                                        // 1.2.1: what the last pass left out, said when it changes
    QStringList lfl;                                        // M1a-2: the pairs of folding names last said
    bool alf = false;                                       //   anything left out in this watch: it ends with status 4
    const char* lfc = nullptr;                              // batch 4: the last failed pass's code
    // R1c: what the first pass makes known, the later ones keep to: the archive it is (S::wid), and since when a file that
    // changed is read whatever its size and time say. ctime is the file system's own clock and no program can set it; the bound
    // past the latest one seen, or the pass's start less two seconds where that is earlier, so a file server's clock may differ.
    opt po = o;
    QString lmg;                                            //   the last failed pass's words: said once while they stay the same
    bool sgs = false;                                       //   that what is written is not signed: said once
    bool mws = false;                                       // that the memory cannot be written: said once
    // R1a-1's sweep, batch 4: a line that carries a code is said by it (the caller writes word, sentence, tag)
    auto pass = [&](const char* why) {
        sts s;
        QStringList md;
        int ms = 0;
        const rsl r = syncm(z, dir, arc, po, &s, nullptr, md, ms);
        if (!(!r.oky_ && r.msg_ == lmg)) for (const QString& l : md) log(l);   //
        if (r.oky_) {
            po.rhs_ = false;
            if (s.rpl_) log(stratazip::cod::cer("arcrplwrn", "another version of " + arc + " was put in its place, written elsewhere, without the last commits made here: this goes on with that one, and what the folder holds went into it again"));
            if (QString mw; !memput(dir, arc, s, mw) && !mws) { mws = true; log(stratazip::cod::cer("sttunwnte", memunw(mw))); }   //
            po.new_ = po.old_ = false;                       // meant for what was there at the start
            if (s.who_.set_) { if (po.who_.tps_) s.who_.tps_->insert(po.who_.tps_->begin(), po.who_.tps_->end()); po.who_ = s.who_; }
            po.cts_ = bound(s);
            if (!lmg.isEmpty()) log(lfc && !std::strcmp(lfc, "arcmisrfs") ? arc + " is there again: going on" : QStringLiteral("going on"));
            lmg.clear(); lfc = nullptr;
            if (const QString g = Z::sgntak(arc); !g.isEmpty() && !sgs) { sgs = true; alf = true; log(stratazip::cod::cer("sgnmisomt", arc + " was " + g + "; what is written since is not signed (--sign-with <key> signs each commit)")); }
        }
        if (r.oky_ && s.exl_ != exn) { exn = s.exl_; ex = exsmak(dir, arc, exn); }
        if (!r.oky_ && r.msg_ == lmg) return false;
        if (!r.oky_) { lfc = r.cod_; lmg = r.msg_; memerr(dir, arc, r.cod_, r.msg_); log(r.cod_ ? stratazip::cod::cer(r.cod_, QString("pass (%1): %2").arg(why, r.msg_)) : QString("pass (%1) failed: %2").arg(why, r.msg_)); if (std::strcmp(lfc ? lfc : "", "arcmisrfs") != 0) ++bad; return false; }
        if (s.lft_ != llf) {
            for (const QString& l : s.lft_) log("omitted: " + l);
            if (s.lft_.isEmpty() && !llf.isEmpty()) log(QStringLiteral("nothing omitted now"));
            else if (!s.lft_.isEmpty()) log(QString("%1 omitted (named above), and said again only when that changes").arg(s.lft_.size()));
            llf = s.lft_;
        }
        if (!s.lft_.isEmpty()) alf = true;
        for (const QString& l : S::newsay(s)) log(l);       // R1e-1
        if (s.fld_ != lfl) {                               // M1a-2: names that fold together, said when that changes
            if (s.fln_) log(stratazip::cod::cer("namfldnte", QString("%1 pair(s) of names here would be one name on a file system that ignores case, Unicode form or trailing dots: %2").arg(s.fln_).arg(s.fld_.join("; "))));
            lfl = s.fld_;
        }
        if (s.cmt_ || s.new_ || s.put_ || s.rmv_)
            log(QString("pass (%1): %2; %3 new, %4 changed (%5 patched), %6 same data, %7 deleted%8%9; %10 bytes in, %11 s")
                .arg(why).arg(s.new_ ? QStringLiteral("the archive made") : QString("commit #%1").arg(s.cmt_) + (s.icm_ ? QString(" (and #%1, the search index's)").arg(s.icm_) : QString())).arg(s.add_).arg(s.chg_).arg(s.pat_).arg(s.sam_).arg(s.del_)
                .arg((s.own_ ? QString(", %1 by their owner alone").arg(s.own_) : QString()) + (s.hln_ ? QString(", %1 by their hard links alone").arg(s.hln_) : QString()))   // R1e-2; R1b-2
                .arg(o.two_ ? QString("; into the folder %1 written, %2 removed, %3 merged, %4 conflicts").arg(s.put_).arg(s.rmv_).arg(s.mrg_).arg(s.cfl_) : QString())
                .arg(s.byt_).arg(s.sec_, 0, 'f', 2));
        if (r.oky_ && o.vfe_ > 0 && now() - lvfy >= std::min(3600.0, double(o.vfe_))) {   // goal 4: asked at the start and every hour; the memory says when it is due
            lvfy = now();
            md.clear();
            int vs = 0;
            opt vo = o;
            if (stratazip::stt::dir().isEmpty()) { if (lvdn > 0 && now() - lvdn < double(o.vfe_)) vo.vfe_ = 0; else lvdn = now(); }   // no memory: this watch's own clock
            verify(z, arc, vo, false, md, vs);
            for (const QString& l : md) log(l);
        }
        if (cev > 0 && now() - lcmp >= double(cev)) {
            Z::cmps c;
            Z cz = z;
            if (o.rng_) cz.setrng(o.rng_);
            const rsl k = cz.arccmp(arc, 0, &c);
            lcmp = now();
            if (k.oky_ && !c.non_) {
                log(QString("compacted: %1 -> %2 bytes, %3 commits folded in").arg(c.old_).arg(c.new_).arg(c.cmt_));
                if (!c.sgx_.isEmpty() && !o.sgk_ && !sgs) { sgs = true; log(stratazip::cod::cer("sgnmisomt", "the archive was " + c.sgx_ + "; the compaction folded what that covered, and the new archive is not signed (--sign-with signs it)")); alf = true; }   // R1a-3
                // a compaction makes a new base, unsigned; with --sign-with it is
                // signed at once, so the archive is never left unsigned until the next pass that commits.
                if (o.sgk_) {
                    const rsl g = cz.arcsgn(arc, *o.sgk_);
                    log(g.oky_ ? QStringLiteral("compacted archive signed") : stratazip::cod::cer("sgnunwfal", "compacted, but not signed: " + stratazip::cod::cln(g.msg_)));
                }
            }
            else if (!k.oky_) log(stratazip::cod::cer("cmpunwfal", "compaction failed: " + stratazip::cod::cln(k.msg_)));   // batch 5
        }
        return true;
    };
    // M1a: without inotify (a Mac, or --poll: a network or FUSE mount, whose remote changes the
    // kernel does not report), a pass every interval, its quick check (size and time) finding
    // what changed. A pass that finds nothing commits nothing.
    bool pol = o.pol_ || !stratazip::plt::hasinotify(), inf = false;
    (void)ex; (void)inf;                                    // the watches' exclusions: inotify's alone
    // Batch 4: a first pass refused ends the watch with its status (a folder not there, a stream archive),
    // unless another writer holds the archive, which the next pass may find gone.
    auto fin = [&]() { return lfc && stratazip::cod::status(lfc) == 2 && std::strcmp(lfc, "arcbsyrfs") != 0; };
    // R1c: another archive at the path, or an older copy of this one: not a thing the next pass mends; the watch ends (status 2).
    auto oth = [&]() { return lfc && (!std::strcmp(lfc, "arcrplrfs") || !std::strcmp(lfc, "cmtoldrfs")); };
    auto awy = [&]() { return lfc && !std::strcmp(lfc, "arcmisrfs"); };   //   its archive gone: it waits for it
    if (stratazip::plt::cloud(nat(dir)) == 1 && !o.pol_ && stratazip::plt::hasinotify())
        log(stratazip::cod::cer("wchnetnte", QString("%1 is on a network or FUSE file system: only what this machine changes there is seen as it happens; the rest by a pass every %2 s (--poll makes one every interval)").arg(dir).arg(std::max(ivl, o.two_ ? 60 : o.reg_))));
    auto fst = [&]() { return lfc && stratazip::cod::status(lfc) > 0 ? stratazip::cod::status(lfc) : 2; };
#if defined(__linux__)
    int fd = -1;
    if (!pol) {
        // Batch 4: inotify that cannot be started (its instances used up): polling, as a Mac does, said
        fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd < 0) { log(stratazip::cod::cer("wchpolnte", QString("inotify could not be started (%1): polling instead").arg(QString::fromLocal8Bit(std::strerror(errno))))); pol = inf = true; }
    }
#endif
    if (pol) {
        if (!pass("start") && (fin() || !stratazip::plt::xst(arc))) return fst();
        const int pev = std::max(ivl, 2);
        log(QString("watching %1 into %2 by polling%3: a pass every %4 s%5").arg(dir, arc)
            .arg(o.pol_ ? QString() : inf ? QStringLiteral(" (inotify could not be started)") : QString(" (%1 has no inotify)").arg(QString::fromLatin1(stratazip::plt::osname()))).arg(pev)
            .arg(cev > 0 ? QString("; compacted every %1 s").arg(cev) : QString()));
        double last = now();
        while (!quit && !(stop && stop())) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (now() - last >= double(pev)) { pass("poll"); last = now(); if (oth()) break; }
        }
        if (!oth()) pass("stop");
    } else {
#if defined(__linux__)
    // The watches first, then the first pass: a change made while it runs is not missed.
    wmis wm;
    bool wms = false;
    // R1c: folders not watched: said once, how many and what raises the limit; a pass every o.reg_ finds their changes
    auto wsy = [&]() {
        if (!wm.mis || wms) return;
        wms = true;
        QFile lf(QStringLiteral("/proc/sys/fs/inotify/max_user_watches"));
        const QString lm = stratazip::plt::opn(lf, QIODevice::ReadOnly) ? QString::fromLatin1(lf.readAll()).trimmed() : QString();
        log(stratazip::cod::cer("wchlimwrn", QString("%1 of %2 folders are not watched (%3): a change in them is found by the pass every %4 s, or with the next change elsewhere").arg(wm.mis).arg(wm.all)
            .arg(wm.why == ENOSPC ? QString("the system lets a user watch %1 in all: fs.inotify.max_user_watches raises it").arg(lm.isEmpty() ? QStringLiteral("so many") : lm) : QString::fromLocal8Bit(std::strerror(wm.why))).arg(std::max(ivl, o.two_ ? 60 : o.reg_))));
    };
    wm = addw(fd, dir, ex);
    if (!pass("start") && (fin() || !stratazip::plt::xst(arc))) { ::close(fd); return fst(); }
    wm = addw(fd, dir, ex);
    wsy();
    int afd = -1;
    if (o.two_) {
        afd = inotify_add_watch(fd, nat(stratazip::plt::abd(arc)).constData(), IN_CLOSE_WRITE | IN_MODIFY | IN_MOVED_TO | IN_CREATE);
    }
    log(QString("watching %1 into %2; a commit when it goes quiet, at most every %3 s%4").arg(dir, arc).arg(ivl)
        .arg(cev > 0 ? QString("; compacted every %1 s").arg(cev) : QString()));
    double last = now(), ev = 0;
    bool pend = false;
    alignas(struct inotify_event) char buf[65536];
    const QByteArray an = nat(QFileInfo(arc).fileName());
    while (!quit && !(stop && stop())) {
        struct pollfd pf{fd, POLLIN, 0};
        ::poll(&pf, 1, 200);
        if (pf.revents & POLLIN) {
            qint64 n;
            while ((n = ::read(fd, buf, sizeof buf)) > 0) {
                for (char* p = buf; p < buf + n;) {
                    const auto* e = reinterpret_cast<const struct inotify_event*>(p);
                    const QByteArray nm = e->len ? QByteArray(e->name) : QByteArray();
                    // the archive's own folder: only the archive itself counts
                    if (e->wd == afd) { if (nm == an) { pend = true; ev = now(); } }
                    else if (!nm.contains(".stz-tmp-") && !nm.endsWith(".stz-compact") && nm != an && !(nm.startsWith("." + an))) { pend = true; ev = now(); }
                    p += sizeof(struct inotify_event) + e->len;
                }
            }
        }
        const double t = now();
        if (awy() && t - last >= 1 && stratazip::plt::xst(arc)) { pend = true; ev = 0; last = 0; }   // R1c: back
        if ((pend && t - ev > 0.5 && t - last >= double(ivl)) || t - last > std::max(ivl, o.two_ ? 60 : o.reg_)) {
            pend = false;
            pass(t - ev > double(ivl) + 1 && !awy() ? "interval" : "changes");
            last = now();
            if (oth()) break;
            wm = addw(fd, dir, ex); wsy();                              // new folders get their watches
            // Events that came during the pass are kept: a change made meanwhile gets the next
            // pass. (Two ways, the pass's own writes into the folder cost one more pass, which
            // finds nothing.)
        }
    }
    if (!oth()) pass("stop");
    ::close(fd);
#endif
    }
    if (lfc && stratazip::cod::status(lfc) == 2) {                // R1c: it ends with its last pass refused: what changed since is not in the archive
        log(QString("stopped; the last pass was refused (said above): what changed since the last commit is not in the archive"));
        return 2;
    }
    log(bad ? stratazip::cod::cer("wchpasfal", QString("stopped; %1 pass(es) failed (named above)").arg(bad))
        : alf ? stratazip::cod::cer("runprtomt", QStringLiteral("stopped; something was omitted (named above)")) : QStringLiteral("stopped"));
    return bad ? 1 : alf ? 4 : 0;
}

// ==============================================================================
// Texts (the mrg.cpp, carried across)
// ==============================================================================

namespace {

QList<QByteArray> lns(const QByteArray& d) {
    QList<QByteArray> r;                                        // each line keeps its newline
    qsizetype s = 0;
    for (qsizetype i = 0; i < d.size(); ++i) if (d[i] == '\n') { r.append(d.mid(s, i + 1 - s)); s = i + 1; }
    if (s < d.size()) r.append(d.mid(s));
    return r;
}

// Myers' O(ND) diff on line numbers (lines mapped to integers first), after the common prefix and
// suffix are set aside: the matched pairs, in order. Above a limit on D it gives up on minimality
// and matches only the prefix and suffix.
std::vector<std::pair<int, int>> lcs(const QList<QByteArray>& x, const QList<QByteArray>& y) {
    QHash<QByteArray, int> id;
    std::vector<int> a, b;
    a.reserve(size_t(x.size())); b.reserve(size_t(y.size()));
    auto idof = [&](const QByteArray& l) {
        auto it = id.constFind(l);
        if (it != id.constEnd()) return it.value();
        const int n = int(id.size());
        id.insert(l, n);
        return n;
    };
    for (const QByteArray& l : x) a.push_back(idof(l));
    for (const QByteArray& l : y) b.push_back(idof(l));
    std::vector<std::pair<int, int>> pre, suf, mid;
    int n = int(a.size()), m = int(b.size()), p = 0;
    while (p < n && p < m && a[size_t(p)] == b[size_t(p)]) { pre.push_back({p, p}); ++p; }
    int s = 0;
    while (s < n - p && s < m - p && a[size_t(n - 1 - s)] == b[size_t(m - 1 - s)]) ++s;
    for (int k = s - 1; k >= 0; --k) suf.push_back({n - 1 - k, m - 1 - k});
    const int N = n - p - s, M = m - p - s;
    if (N > 0 && M > 0) {
        const int mx = N + M, off = mx + 1;
        const int lim = int(std::min<qint64>({qint64(mx), 4000, qint64(32000000) / (2 * mx + 3)}));
        std::vector<int> v(size_t(2 * mx + 3), 0);
        std::vector<std::vector<int>> tr;
        int dfound = -1;
        for (int d = 0; d <= lim && dfound < 0; ++d) {
            tr.push_back(v);
            for (int k = -d; k <= d; k += 2) {
                int xx = (k == -d || (k != d && v[size_t(off + k - 1)] < v[size_t(off + k + 1)])) ? v[size_t(off + k + 1)] : v[size_t(off + k - 1)] + 1;
                int yy = xx - k;
                while (xx < N && yy < M && a[size_t(p + xx)] == b[size_t(p + yy)]) { ++xx; ++yy; }
                v[size_t(off + k)] = xx;
                if (xx == N && yy == M) { dfound = d; break; }
            }
        }
        if (dfound >= 0) {
            int xx = N, yy = M;
            for (int d = dfound; d > 0; --d) {
                const std::vector<int>& vp = tr[size_t(d)];
                const int k = xx - yy;
                const bool down = (k == -d || (k != d && vp[size_t(off + k - 1)] < vp[size_t(off + k + 1)]));
                const int pk = down ? k + 1 : k - 1;
                const int px = vp[size_t(off + pk)], py = px - pk;
                const int sx = down ? px : px + 1;
                while (xx > sx && yy > sx - k) { --xx; --yy; mid.push_back({p + xx, p + yy}); }
                xx = px; yy = py;
            }
            while (xx > 0 && yy > 0) { --xx; --yy; mid.push_back({p + xx, p + yy}); }
            std::reverse(mid.begin(), mid.end());
        }
    }
    std::vector<std::pair<int, int>> r = pre;
    r.insert(r.end(), mid.begin(), mid.end());
    r.insert(r.end(), suf.begin(), suf.end());
    return r;
}

struct mtc { int o, x, n; };

std::vector<mtc> runs(const std::vector<std::pair<int, int>>& pr) {
    std::vector<mtc> r;
    for (const auto& q : pr) {
        if (!r.empty() && r.back().o + r.back().n == q.first && r.back().x + r.back().n == q.second) ++r.back().n;
        else r.push_back({q.first, q.second, 1});
    }
    return r;
}

bool eqrng(const QList<QByteArray>& p, int p0, int p1, const QList<QByteArray>& q, int q0, int q1) {
    if (p1 - p0 != q1 - q0) return false;
    for (int i = 0; i < p1 - p0; ++i) if (p[p0 + i] != q[q0 + i]) return false;
    return true;
}

} // namespace

bool
S::mrg3(
     const QByteArray&                                          o
    ,const QByteArray&                                          a
    ,const QByteArray&                                          b
    ,QByteArray&                                                out
    ,int*                                                       hnk
) {
    const QList<QByteArray> lo = lns(o), la = lns(a), lb = lns(b);
    const std::vector<mtc> ma = runs(lcs(lo, la)), mb = runs(lcs(lo, lb));
    struct syn { int z0, z1, a0, a1, b0, b1; };
    std::vector<syn> sy;
    size_t i = 0, j = 0;
    while (i < ma.size() && j < mb.size()) {
        const int s = std::max(ma[i].o, mb[j].o), e = std::min(ma[i].o + ma[i].n, mb[j].o + mb[j].n);
        if (s < e) sy.push_back({s, e, ma[i].x + (s - ma[i].o), ma[i].x + (e - ma[i].o), mb[j].x + (s - mb[j].o), mb[j].x + (e - mb[j].o)});
        if (ma[i].o + ma[i].n < mb[j].o + mb[j].n) ++i; else ++j;
    }
    sy.push_back({int(lo.size()), int(lo.size()), int(la.size()), int(la.size()), int(lb.size()), int(lb.size())});
    out.clear();
    int iz = 0, ia = 0, ib = 0, h = 0;
    auto put = [&](const QList<QByteArray>& l, int s, int e) { for (int k = s; k < e; ++k) out.append(l[k]); };
    for (const syn& r : sy) {
        if (r.a0 > ia || r.b0 > ib || r.z0 > iz) {
            const bool ea = eqrng(la, ia, r.a0, lo, iz, r.z0), eb = eqrng(lb, ib, r.b0, lo, iz, r.z0);
            if (eqrng(la, ia, r.a0, lb, ib, r.b0)) put(la, ia, r.a0);
            else if (ea) { put(lb, ib, r.b0); ++h; }
            else if (eb) { put(la, ia, r.a0); ++h; }
            else return false;
        }
        put(lo, r.z0, r.z1);
        iz = r.z1; ia = r.a1; ib = r.b1;
    }
    if (hnk) *hnk = h;
    return true;
}

// ==============================================================================
// Two copies of one archive: --merge
// ==============================================================================

namespace {

// Where commit k's entry ends in an archive (k commits kept): the start of the next entry, or the
// good end when there is no next.
qint64 cend(const arv& X, size_t k) { return cendx(X.x, k); }

bool fsyncf(QFile& f) { f.flush(); return stratazip::plt::syncfd(f.handle()); }

} // namespace

QStringList
S::forks(
     const Z&                                                   z
    ,const QString&                                             arc
) {
    QStringList r;
    const QFileInfo ai(stratazip::plt::abp(arc));
    const QString base = ai.completeBaseName(), suf = ai.suffix();
    const QDir d(ai.absolutePath());
    // the copies a sync service makes are looked for first, and the archive opened only if there
    // are any (it was opened, whole, before every sync); each open from the commit index (the id is the base's).
    QStringList cd;
    for (const QFileInfo& fi : d.entryInfoList(QDir::Files | QDir::Hidden)) {
        const QString n = stratazip::plt::nam(fi);
        if (n == stratazip::plt::nam(ai) || !n.startsWith(base) || n.contains(".stz-") || (!suf.isEmpty() && !n.endsWith("." + suf))) continue;
        const QString mid = n.mid(base.size(), n.size() - base.size() - (suf.isEmpty() ? 0 : suf.size() + 1));
        static const QRegularExpression cp(R"(^(\s*\(.*conflict.*\)|\.sync-conflict-.*|\s*\(\d+\)|.*conflicted copy.*)$)", QRegularExpression::CaseInsensitiveOption);
        if (cp.match(mid).hasMatch()) cd << fi.absoluteFilePath();
    }
    if (cd.isEmpty()) return r;
    Z::ckpon on;
    QFile af(arc);
    Z::idx ax;
    if (!stratazip::plt::opn(af, QIODevice::ReadOnly) || !z.idxopn(af, ax).oky_) return r;
    const QByteArray sd = sid(af, ax);
    for (const QString& c : cd) {
        QFile f(c);
        Z::idx x;
        if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !z.idxopn(f, x).oky_) continue;
        if (sid(f, x) == sd) r << c;
    }
    return r;
}

Z::rsl
S::merge(
     const Z&                                                   z
    ,const QString&                                             a
    ,const QString&                                             b
    ,const opt&                                                 o
    ,mgs*                                                       s
    ,QStringList*                                               pln
) {
    rsl res;
    mgs loc;
    mgs& ms = s ? *s : loc;
    ms = mgs{};
    const double t0 = now();
    Z zr = z;
    if (o.rng_) zr.setrng(o.rng_);
    arv A, B;
    QString er = arcopn(zr, a, !o.dry_, A);
    if (!er.isEmpty()) { stratazip::cod::put(res, er); return res; }
    er = arcopn(zr, b, false, B);
    if (!er.isEmpty()) { stratazip::cod::put(res, er); return res; }
    zr.clmrd(A.f, A.x);                                     // R1e-1
    zr.clmrd(B.f, B.x);
    A.pok = o.pok_;
    A.setcla();
    if (sid(A.f, A.x) != sid(B.f, B.x)) { res.cod_ = "arcdfrrfs"; res.msg_ = "not copies of one archive (their bases differ; a compaction makes a new one)"; return res; }
    size_t k = 0;
    while (k < A.x.cmt_.size() && k < B.x.cmt_.size() && A.x.cmt_[k].sha_ == B.x.cmt_[k].sha_ && A.x.cmt_[k].at_ == B.x.cmt_[k].at_) ++k;
    ms.com_ = k;
    ms.ta_ = A.x.cmt_.size() - k;
    ms.tb_ = B.x.cmt_.size() - k;
    if (!Z::jrnbad(A.x, a).isEmpty()) { stratazip::cod::put(res, Z::jrnbad(A.x, a)); return res; }   // no writer shortens a damaged journal
    if (ms.tb_ == 0) { ms.non_ = true; res.oky_ = true; return res; }
    const qint64 ae = cend(A, k), be = cend(B, k);
    // a prefix of b: b's tail appended byte for byte (its commits and signatures kept as they are)
    if (ms.ta_ == 0 && A.x.end_ == be) {
        ms.pfx_ = true;
        if (pln) for (size_t i = k; i < B.x.cmt_.size(); ++i) pln->append(QString("+ commit #%1").arg(B.x.cmt_[i].num_));
        if (Z::lckfor(A.x, QByteArrayLiteral("\x01")) != -1 && !A.x.lks_.empty()) for (const auto& [p, i] : B.lay(-1)) if (!A.lay(-1).count(p)) { ++ms.st_.npl_; if (ms.st_.npn_.size() < 5) ms.st_.npn_ << Z::escnam(p); }   // R1e-1: everything was under a lock, and now this is not
        if (o.dry_) { res.oky_ = true; return res; }
        { const QString pe = Z::jrnprp(A.f, A.x); if (!pe.isEmpty()) { stratazip::cod::put(res, pe); return res; } }   // a torn tail cut, as before
        if (A.x.fmt_ < 11) { res.cod_ = "arcoldrfs"; stratazip::cod::put(res, QString("%1 is format %2: a merge needs format 11 (an archive is no longer changed to it in place); --compact %1 makes it format 11").arg(a).arg(A.x.fmt_)); return res; }
        if (!A.f.seek(A.x.end_) || !B.f.seek(be)) { res.cod_ = "arcunrfal"; res.msg_ = "cannot seek"; return res; }
        for (qint64 p = be; p < B.x.end_;) {
            const QByteArray d = B.f.read(std::min<qint64>(qint64(4) << 20, B.x.end_ - p));
            if (d.isEmpty() || A.f.write(d) != d.size()) { A.f.resize(A.x.end_); fsyncf(A.f); res.cod_ = "arcunwfal"; stratazip::cod::put(res, "cannot append: " + A.f.errorString()); return res; }
            p += d.size();
        }
        if (!fsyncf(A.f)) { res.cod_ = "arcunwfal"; stratazip::cod::put(res, "cannot sync " + a); return res; }
        std::vector<Z::jcmt> cm;
        qint64 end = 0;
        if (!z.jrnwlk(A.f, cm, end).oky_ || end != B.x.end_ || cm.size() != B.x.cmt_.size()) { A.f.resize(A.x.end_); fsyncf(A.f); res.cod_ = "arcdmgfal"; res.msg_ = "the appended tail did not walk; undone"; return res; }
        Z::prvraw(A.f, &A.x);                               // R1b-2: what the tail put in clear
        ms.st_.cmt_ = cm.back().num_;
        ms.st_.sec_ = now() - t0;
        res.oky_ = true;
        return res;
    }
    // Locks: b's tail under a lock not open here cannot be fused (its paths are unknown).
    for (const auto& g : B.x.sgs_)
        if (g.hat_ >= be && g.lck_ >= 0 && !B.x.lks_[size_t(g.lck_)].opn_) { res.cod_ = "lckclsrfs"; stratazip::cod::put(res, "the second copy's changes include the lock " + QString::fromUtf8(B.x.lks_[size_t(g.lck_)].nam_) + ", not open here: give its key"); return res; }
    for (const auto& L : B.x.lks_) if (A.x.lkof(L.id_) < 0) { res.cod_ = "lckaddrfs"; stratazip::cod::put(res, "the second copy made a lock (" + QString::fromUtf8(L.nam_) + ") the first does not have: not merged by this version"); return res; }
    // The context: a as it stood at the common commit.
    pfx pv(A.f, ae);
    if (!stratazip::plt::opn(pv, QIODevice::ReadOnly)) { res.cod_ = "arcunrfal"; res.msg_ = "cannot read the common commit"; return res; }
    Z::idx O;
    const Z::rsl ro = zr.idxopn(pv, O);
    if (!ro.oky_) { res.cod_ = "arcunrfal"; stratazip::cod::put(res, "the common commit: " + stratazip::cod::txt(ro)); return res; }
    Z jz = jzmak(z, A, o);
    // what the second copy's own commits say, into the one that takes them in, after what this run was given to say. Not what was
    // said under a lock: this commit may be in clear.
    struct sdw { Z::tld w_ = Z::tldnow(); ~sdw() { Z::tldnow() = w_; } } sdw_;
    {
        std::map<quint64, Z::wtr> wt;
        QString we;
        if (!z.wtrtbl(B.f, B.x, wt, we)) wt.clear();
        QByteArrayList l;
        int lk = 0;
        std::set<QByteArray> as;
        const auto sb = Z::tlds(B.x);
        for (const auto& [i, q] : sb) {
            if (i < long(k)) continue;
            if (q.lck_) { ++lk; continue; }
            if (!q.aut_.isEmpty()) as.insert(q.aut_);
            if (q.not_.isEmpty()) continue;
            const Z::jcmt& c = B.x.cmt_[size_t(i)];
            l << (Z::cmtnm(c.wtr_, c.cnt_, &wt).toUtf8() + (q.aut_.isEmpty() ? QByteArray() : " (" + q.aut_ + ")") + ": " + q.not_);
        }
        if (lk) l << QByteArray::number(lk) + " commit(s) said something under a lock, not repeated here";
        Z::tld& s0 = Z::tldnow();
        if (!l.isEmpty()) {
            QByteArray t = (s0.not_.isEmpty() ? QByteArray() : s0.not_ + "\n") + "merged: " + l.join("\nmerged: ");
            if (t.size() > 65536) { t.truncate(65500); while (!t.isEmpty() && (quint8(t.back()) & 0xC0) == 0x80) t.chop(1); if (!t.isEmpty() && quint8(t.back()) >= 0xC0) t.chop(1); t += "\n..."; }
            s0.not_ = t;
        }
        if (s0.aut_.isEmpty() && as.size() == 1) s0.aut_ = *as.begin();
    }
    Z::bcache cc(quint64(64) << 20);
    bld bl;
    std::set<QByteArray> all;
    for (const auto& [p, i] : A.x.byp_) all.insert(p);
    for (const auto& [p, i] : B.x.byp_) all.insert(p);
    for (const auto& [p, i] : O.byp_) all.insert(p);
    std::set<QByteArray> used;
    auto planl = [&](const char* t, const QByteArray& p) { if (pln) pln->append(QString(t) + " " + Z::escnam(p)); };
    // R1e-2: the second's --owners, which only its journal says
    if (A.x.prp_.now_ && !B.x.prp_.now_) jz.setyown(true);
    // R1e-2: whose owner a merged path has: the one a copy gave it since the common commit; both, and not the same: the
    // first's, as with a folder's mode. A copy that has none for it (another version, a sync both ways, wrote it) says nothing.
    auto ownnew = [](const Z::ient* n, const Z::ient* c) { return n && n->m_.own_ && (!c || !Z::ownsam(c->m_, n->m_)); };
    auto ownkpt = [&](const Z::ient* a2, const Z::ient* b2, const Z::ient* c) {
        if (ownnew(a2, c) && ownnew(b2, c) && !Z::ownsam(a2->m_, b2->m_))
            ms.st_.mkp_ << QString("%1 (owner %2 kept, the second's was %3)").arg(Z::escnam(a2->m_.pth_), Z::ownstr(a2->m_), Z::ownstr(b2->m_));
    };
    auto ownmrg = [&](Z::mbr& m, const Z::ient* a2, const Z::ient* b2, const Z::ient* c) {
        const Z::ient* w = ownnew(a2, c) ? a2 : ownnew(b2, c) ? b2 : a2 && a2->m_.own_ ? a2 : b2;
        if (w) Z::owncpy(m, w->m_);
        ownkpt(a2, b2, c);
    };
    // The mode by the same rule, where a path's two versions become one: what the second gave it, unless the first gave one too
    auto modmrg = [&](const Z::ient* a2, const Z::ient* b2, const Z::ient* c) -> quint32 {
        if (!c || b2->m_.mod_ == c->m_.mod_ || b2->m_.mod_ == a2->m_.mod_) return a2->m_.mod_;
        if (a2->m_.mod_ == c->m_.mod_) return b2->m_.mod_;
        ms.st_.mkp_ << QString("%1 (mode %2 kept, the second's was %3)").arg(Z::escnam(a2->m_.pth_)).arg(a2->m_.mod_, 0, 8).arg(b2->m_.mod_, 0, 8);
        return a2->m_.mod_;
    };
    // b's member written into a's tree T at path q.
    auto put = [&](const Z::ient& be2, int T, const QByteArray& q, const Z::ient* a2 = nullptr, const Z::ient* c2 = nullptr, int md = -1) {
        Z::jmbr j; j.m_ = be2.m_; j.m_.pth_ = q; msr m;
        if (md >= 0) j.m_.mod_ = quint32(md);
        if (a2) ownmrg(j.m_, a2, &be2, c2);               // R1e-2
        if (be2.m_.knd_ == Z::mfil && be2.m_.siz_ && A.byc(T).count(shk(be2.m_.sha_))) { j.jk_ = Z::jsam; j.ref_ = be2.m_.sha_; j.m_.ref_ = 1; ++ms.st_.sam_; }
        else { j.jk_ = Z::jwrt; if (be2.m_.knd_ == Z::mfil) { m.how = 3; m.ae = &be2; } }
        bl.add(T, std::move(j), std::move(m));
    };
    auto fl = [](const Z::ient* n, const Z::ient* c) { if (!n) return c ? flw::del : flw::non; if (!c) return flw::nw; return samem(n->m_, c->m_) ? flw::unc : flw::chg; };
    // What stays keeps its folders, as in a sync both ways (two()): the folders above every path the result will hold.
    std::set<QByteArray> need;
    for (const QByteArray& p : all) {
        const Z::ient* ea = A.x.find(p), * eb = B.x.find(p);
        const flw fa = fl(ea, O.find(p)), fb = fl(eb, O.find(p));
        if ((!ea && !eb) || (fb == flw::del && fa == flw::unc) || (fa == flw::del && fb == flw::unc)) continue;
        for (QByteArray q = parent(p); !q.isEmpty() && need.insert(q).second;) q = parent(q);
    }
    for (const QByteArray& p : all) {
        const Z::ient* ea = A.x.find(p);
        const Z::ient* eb = B.x.find(p);
        const Z::ient* eo = O.find(p);
        const flw fa = fl(ea, eo), fb = fl(eb, eo);
        // R1e-2: the second's owner for a path of which nothing else is to be taken: the first's file as it is, with that
        // owner, unless the first gave it another itself
        // (and its mode, md, where their texts turned out to be the first's)
        auto owner = [&](bool md = false, bool nam = true) {   // nam: what both gave is named (not where both versions are kept)
            if (!ea) return;
            const quint32 mo = !md ? ea->m_.mod_ : nam ? modmrg(ea, eb, eo) : eo && ea->m_.mod_ == eo->m_.mod_ ? eb->m_.mod_ : ea->m_.mod_;
            const bool ow = ownnew(eb, eo) && !ownnew(ea, eo) && !Z::ownsam(ea->m_, eb->m_);
            if (!ow && nam) ownkpt(ea, eb, eo);
            if (!ow && mo == ea->m_.mod_) return;
            const int To = A.own(p);
            Z::jmbr j; j.m_ = ea->m_; msr m;
            j.m_.mod_ = mo;
            if (ow) Z::owncpy(j.m_, eb->m_);
            if (ea->m_.knd_ == Z::mfil && ea->m_.siz_) { j.jk_ = Z::jsam; j.ref_ = ea->m_.sha_; j.m_.ref_ = 1; }
            else { j.jk_ = Z::jwrt; if (ea->m_.knd_ == Z::mfil) m.how = 2; }
            bl.add(To, std::move(j), std::move(m));
            if (mo == ea->m_.mod_) { ++ms.st_.own_; planl("O", p); } else { ++ms.st_.chg_; planl("M", p); }
        };
        const bool ned = need.count(p), ovr = ned && ea && eb && (ea->m_.knd_ == Z::mdir) != (eb->m_.knd_ == Z::mdir) && [](flw x) { return x == flw::nw || x == flw::chg; }(ea->m_.knd_ == Z::mdir ? fb : fa);   // a folder needed, and one copy put a file or a link there: a conflict
        const bool bck = ned && !ea && eb && eb->m_.knd_ == Z::mdir;   // the first deleted it, and the second put something in it
        if (!ovr && ned && fb == flw::del && ea && ea->m_.knd_ == Z::mdir) continue;   // the second deleted it, and the first put something in it: it stays
        if (!ovr && fb == flw::unc) owner();
        if (!ovr && !bck && (fb == flw::unc || fb == flw::non)) continue;
        int T = ea ? A.own(p) : -2;
        if (T == -2) { const int bt = B.own(p); T = bt >= 0 ? A.trkby(B.trkid(bt)) : A.trkof(p); }   // R1e-1: a path the second has in clear, under the first's lock that is for it
        if (T == -3 && fb != flw::del) {                    // R1e-1: it went by the folder it is in, and at the top in clear
            stratazip::cod::put(res, stratazip::cod::cer("lckclsrfs", "the lock " + QString::fromUtf8(B.x.lks_[size_t(B.own(p))].nam_) + " opens in the second copy and not in the first (its ways in were changed there), so what the second put under it cannot be sealed here. Nothing written. Give a key that opens it in both"));
            return res;
        }
        if (T == -3) continue;
        if (!ovr && (fa == flw::unc || fa == flw::non || fa == flw::del)) {
            if (fb == flw::del) { if (ea) { Z::jmbr d; d.jk_ = Z::jdel; d.m_.pth_ = p; d.m_.knd_ = ea->m_.knd_; bl.add(T, d); ++ms.st_.del_; planl("D", p); } continue; }
            if (!ea) A.newp(p, T, ms.st_);                  // R1e-1
            put(*eb, T, p, ea, eo); if (ea) ++ms.st_.chg_; else ++ms.st_.add_; planl(ea ? "M" : "A", p); continue;
        }
        if (fb == flw::del) continue;                       // a changed it, b deleted it: a change beats a deletion
        if (samem(ea->m_, eb->m_)) { ++ms.st_.cnv_; owner(); continue; }
        if (ea->m_.knd_ == Z::mdir && eb->m_.knd_ == Z::mdir) { owner(true); continue; }   // folders apart in mode only: a's stays
        // R1e-2: a file's content and its mode, each on its own, as a sync both ways has it: only two contents make a conflict
        const bool fls = ea->m_.knd_ == Z::mfil && eb->m_.knd_ == Z::mfil && eo && eo->m_.knd_ == Z::mfil && !ea->m_.spc_ && !eb->m_.spc_;
        if (fls && (ea->m_.sha_ == eo->m_.sha_ || eb->m_.sha_ == eo->m_.sha_)) {
            if (eb->m_.sha_ == eo->m_.sha_) owner(true);
            else { const quint32 mo = modmrg(ea, eb, eo); put(*eb, T, p, ea, eo, int(mo)); ++ms.st_.chg_; planl("M", p); }
            continue;
        }
        if (o.mrg_ && ea->m_.knd_ == Z::mfil && eb->m_.knd_ == Z::mfil && eo && eo->m_.knd_ == Z::mfil && ea->m_.siz_ <= (1 << 20) && eb->m_.siz_ <= (1 << 20)) {
            QByteArray bo, ba, bb;
            Z::bcache oc(quint64(16) << 20);
            if (arcall(zr, pv, O, *eo, oc, bo).isEmpty() && arcall(zr, A.f, A.x, *ea, cc, ba).isEmpty() && arcall(zr, B.f, B.x, *eb, oc, bb).isEmpty()
                && istxt(bo) && istxt(ba) && istxt(bb)) {
                QByteArray mo;
                if (mrg3(bo, ba, bb, mo)) {
                    if (mo == ba) { ++ms.st_.cnv_; owner(true); continue; }   // b's edits are in a already
                    Z::jmbr j; j.m_ = ea->m_; ownmrg(j.m_, ea, eb, eo); j.m_.mod_ = modmrg(ea, eb, eo); j.m_.siz_ = quint64(mo.size()); j.m_.sha_ = shaof(mo); j.m_.mtm_ = std::max(ea->m_.mtm_, eb->m_.mtm_);
                    msr m;
                    if (j.m_.siz_ && A.byc(T).count(shk(j.m_.sha_))) { j.jk_ = Z::jsam; j.ref_ = j.m_.sha_; j.m_.ref_ = 1; }
                    else { j.jk_ = Z::jwrt; m.how = 2; m.mem = mo; }
                    bl.add(T, std::move(j), std::move(m));
                    ++ms.st_.mrg_; planl("m", p);
                    continue;
                }
            }
        }
        // A conflict: the newer in place, the other beside it.
        ++ms.st_.cfl_; planl("!", p);
        const bool bw = eb->m_.knd_ == Z::mdir ? true : ea->m_.knd_ == Z::mdir ? false : o.prf_ == 'a' ? false : o.prf_ == 'l' ? true : eb->m_.mtm_ > ea->m_.mtm_;
        auto tk = [&](const QByteArray& q) { return A.x.find(q) || B.x.find(q) || used.count(q); };
        if (!bw) { const QByteArray cc2 = cflnam(p, "copy", tk); used.insert(cc2); put(*eb, T, cc2); owner(fls, false); ms.st_.cfn_ << QString("%1 (the second's as %2)").arg(Z::escnam(p), Z::escnam(cc2)); continue; }
        const QByteArray cn = cflnam(p, "first", tk);
        ms.st_.cfn_ << QString("%1 (the first's as %2)").arg(Z::escnam(p), Z::escnam(cn));   // batch 4
        used.insert(cn);
        Z::jmbr j; j.m_ = ea->m_; j.m_.pth_ = cn;
        if (ea->m_.knd_ == Z::mfil && ea->m_.siz_) { j.jk_ = Z::jsam; j.ref_ = ea->m_.sha_; j.m_.ref_ = 1; } else j.jk_ = Z::jwrt;
        if (ea->m_.knd_ == Z::mfil && !ea->m_.siz_) { msr m; m.how = 2; bl.add(T, std::move(j), std::move(m)); } else bl.add(T, std::move(j));
        put(*eb, T, p, ea, eo, fls && eb->m_.mod_ == eo->m_.mod_ ? int(ea->m_.mod_) : -1);   // R1e-2: with the mode the first alone gave
    }
    // the second copy's replicas. A record b wrote after the common commit names b's trees;
    // rebased onto the common commit, which both copies hold, its agreement comes across: the
    // overlay where it differs from a's tree there, and the texts a merge would need that a lacks.
    // A record a holds of the same replica that is newer stands.
    std::vector<atw> aw;
    {
        Z::bcache rc(quint64(16) << 20);
        std::set<std::pair<int, QByteArray>> bsn;
        for (const auto& [nm, bi] : B.x.atl_.byp_) {
            if (!nm.startsWith("snc/rep/")) continue;
            const Z::ient& be2 = B.x.ent_[bi];
            if (be2.sg_ < 0 || B.x.sgs_[size_t(be2.sg_)].hat_ < be) continue;   // in the common part: a has it already
            const int bl2 = be2.alk_;
            const QByteArray lid = bl2 < 0 ? QByteArray() : lidb(B.x.lks_[size_t(bl2)].id_);
            const int T = lid.isEmpty() ? -1 : A.trkby(lid);
            if (T == -3) continue;
            QByteArray d;
            rep R;
            if (!arcall(zr, B.f, B.x, be2, rc, d).isEmpty() || !repget(d, R, lid) || !refok(B.x, R, bi)) continue;
            QByteArray ad;
            rep RA;
            if (atcget(zr, A.f, A.x, nm, T, ad) && repget(ad, RA, lid) && RA.tim >= R.tim) continue;
            tvw v;
            if (!viewof(zr, B.f, B.x, R.num, v).isEmpty()) continue;
            std::map<QByteArray, cre> ag;
            for (const auto& [p, i] : layx(*v.x, lid)) ag[p] = creof(v.x->ent_[i].m_, v.x->ent_[i].m_.mtm_, lid);
            for (const auto& [p, ov] : R.ovl) { if (ov.abs) ag.erase(p); else ag[p] = ov.c; }
            R.ovl = ovlof(ag, O, layx(O, lid), {}, [](const QByteArray&) { return false; });
            R.num = k ? A.x.cmt_[k - 1].num_ : 0;
            R.sha = k ? shk(A.x.cmt_[k - 1].sha_) : QByteArray();
            for (const auto& [p, ov] : R.ovl) {
                if (ov.abs || ov.c.knd != Z::mfil || !ov.c.siz || ov.c.siz > (1 << 20)) continue;
                if (layx(O, lid, true).count(shk(ov.c.sha)) || layx(A.x, lid, true).count(shk(ov.c.sha))) continue;
                const QByteArray bn = basnam(ov.c.sha, lid);
                if (A.x.atl_.byp_.count(bn) || !bsn.insert({T, bn}).second) continue;
                const auto& VC = layx(*v.x, lid, true);
                const auto j = VC.find(shk(ov.c.sha));
                QByteArray t;
                if ((j != VC.end() && arcall(zr, B.f, *v.x, v.x->ent_[j->second], rc, t).isEmpty()) || atcget(zr, B.f, B.x, bn, bl2, t))
                    if (shaof(t) == ov.c.sha && istxt(t)) aw.push_back({T, bn, t});
            }
            if (Z::celmax(R.cel) >= 2) continue;          // a record this version cannot write faithfully stays where it is
            { std::vector<Z::cel> k; for (const auto& c : R.cel) if (Z::celrul(c.tag_) == 0) k.push_back(c); R.cel = std::move(k); }
            aw.push_back({T, nm, repput(R)});
        }
    }
    // R1e-1: what a lock is for, by either copy: both
    for (size_t bi = 0; bi < B.x.lks_.size(); ++bi) {
        const auto& L = B.x.lks_[bi];
        const int T = L.hcl_ ? A.trkby(B.trkid(int(bi))) : -1;
        if (T < 0) continue;
        const std::set<QByteArray> c = Z::clmadd(A.x, T, std::vector<QByteArray>(L.clm_.begin(), L.clm_.end()));
        if (!A.x.lks_[size_t(T)].hcl_ || c != A.x.lks_[size_t(T)].clm_) aw.push_back({T, Z::clmnam(L.id_), Z::clmput(c)});
    }
    // R1f: what is left out: the first's list, with what the second added since the common commit, and without what it took back
    exl xl;
    {
        zr.clmrd(pv, O);
        bool sa = false, sb = false, so2 = false;
        const std::vector<QByteArray> eb = excrd(B.x, sb), eo = excrd(O, so2);
        xl.was = excrd(A.x, sa);
        if (!sa && !sb && !so2) {                         // (one that cannot be read did not change here: the second's commits under a lock not open were refused above)
            for (const QByteArray& p : xl.was) if (exchas(eb, p) || !exchas(eo, p)) xl.nxt.push_back(p); else ms.st_.exr_ << QString::fromUtf8(p);
            for (const QByteArray& p : eb) if (!exchas(xl.was, p) && !exchas(eo, p)) { xl.nxt.push_back(p); ms.st_.exa_ << QString::fromUtf8(p); }
            if (Z::excbig(xl.nxt)) { ms.st_.exb_ = true; ms.st_.exa_.clear(); ms.st_.exr_.clear(); }
            else if (er = excwrt(A, xl, jz); !er.isEmpty()) { stratazip::cod::put(res, er); return res; }
        }
    }
    if (o.dry_ || (bl.size() == 0 && aw.empty() && !xl.chg)) { ms.st_.sec_ = now() - t0; res.oky_ = true; return res; }
    std::set<QByteArray> nb;
    Z::sgrun srn;
    aw.insert(aw.end(), xl.w.begin(), xl.w.end());
    if (bl.size() == 0 && aw.empty()) {                    // R1f: only what is left out differs
        Z::jcmt c;
        const Z::rsl r = jz.jrnent(A.f, A.x, Z::jent{}, {}, &c);
        if (!r.oky_) { stratazip::cod::put(res, stratazip::cod::txt(r)); return res; }
        ms.st_.cmt_ = c.num_; ++ms.st_.ncm_;
    }
    er = commit(jz, A, bl, o, ms.st_, nb, o.sgk_ ? &srn : nullptr, &zr, &B.f, &B.x, &aw);
    if (er.isEmpty()) er = sgnend(jz, A, o, ms.st_, o.sgk_ ? &srn : nullptr);
    if (!er.isEmpty()) { stratazip::cod::put(res, er); return res; }
    ms.st_.sec_ = now() - t0;
    res.oky_ = true;
    return res;
}

// ==============================================================================
// Remote: --serve, and the client
// ==============================================================================

namespace {

// Frames: a 4-byte little-endian length, then the payload, its first byte the kind.
//   client: H hello; G get <from:8>; P push <expect:8><header:5>, then D frames, then E; Q quit
//   server: I info <sid:16><end:8><commits:8><last commit's SHA-256:32>[<id:16><generation:8>]; D data; E end;
//           K ok <end:8>; M moved <end:8>; X error <why>
const quint32 frmmax = quint32(8) << 20;

QByteArray le64(quint64 v) { QByteArray b(8, 0); for (int i = 0; i < 8; ++i) b[i] = char(quint8(v >> (8 * i))); return b; }
quint64 rd64(const char* p) { quint64 v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | quint8(p[i]); return v; }

// The server's side: raw descriptors (stdout carries nothing else).
bool fdw(int fd, const char* p, size_t n) { while (n) { const ssize_t k = ::write(fd, p, n); if (k <= 0) { if (errno == EINTR) continue; return false; } p += k; n -= size_t(k); } return true; }
bool fdr(int fd, char* p, size_t n) { while (n) { const ssize_t k = ::read(fd, p, n); if (k <= 0) { if (k < 0 && errno == EINTR) continue; return false; } p += k; n -= size_t(k); } return true; }
bool fput(int fd, const QByteArray& f) { const QByteArray l = le64(quint64(f.size())).left(4); return fdw(fd, l.constData(), 4) && fdw(fd, f.constData(), size_t(f.size())); }
bool fget(int fd, QByteArray& f) {
    char l[4];
    if (!fdr(fd, l, 4)) return false;
    const quint32 n = quint32(quint8(l[0])) | quint32(quint8(l[1])) << 8 | quint32(quint8(l[2])) << 16 | quint32(quint8(l[3])) << 24;
    if (n == 0 || n > frmmax) return false;
    f.resize(qsizetype(n));
    return fdr(fd, f.data(), n);
}

// The client's side: over a QProcess.
struct cpp {
    QProcess* p;
    bool put(const QByteArray& f) {
        const QByteArray l = le64(quint64(f.size())).left(4);
        if (p->write(l) != 4 || p->write(f) != f.size()) return false;
        while (p->bytesToWrite() > 0) if (!p->waitForBytesWritten(600000)) return false;
        return true;
    }
    bool rd(char* d, qint64 n) {
        while (n > 0) {
            if (p->bytesAvailable() == 0 && !p->waitForReadyRead(600000)) return false;
            const qint64 k = p->read(d, n);
            if (k < 0) return false;
            d += k; n -= k;
        }
        return true;
    }
    bool get(QByteArray& f) {
        char l[4];
        if (!rd(l, 4)) return false;
        const quint32 n = quint32(quint8(l[0])) | quint32(quint8(l[1])) << 8 | quint32(quint8(l[2])) << 16 | quint32(quint8(l[3])) << 24;
        if (n == 0 || n > frmmax) return false;
        f.resize(qsizetype(n));
        return rd(f.data(), n);
    }
};

QByteArray infof(const Z& z, const QString& arc) {
    QByteArray r("I");
    QFile f(arc);
    Z::idx x;
    if (!stratazip::plt::opn(f, QIODevice::ReadOnly) || Z::arckind(f) != 2 || !z.idxopn(f, x).oky_) return r + QByteArray(16, 0) + le64(0) + le64(0) + QByteArray(32, 0) + QByteArray(16, 0) + le64(0);
    r += S::sid(f, x) + le64(quint64(x.end_)) + le64(x.cmt_.size());
    r += x.cmt_.empty() ? QByteArray(32, 0) : shk(x.cmt_.back().sha_);
    // the archive's id and generation, which name the client's cache
    r += (x.prp_.hid_ ? QByteArray(reinterpret_cast<const char*>(x.prp_.id_.data()), 16) : QByteArray(16, 0)) + le64(x.prp_.gen_);
    return r;
}

// (item 6): the cache of a remote archive is named by the archive's id and
// generation (a compaction is a new generation, fetched whole once); an archive without an id by
// its sync id, as named them all.
QString cachenm(const QString& cdir, const QByteArray& id, quint64 gen, const QByteArray& sd) {
    if (id.size() == 16 && id != QByteArray(16, 0)) return cdir + "/" + id.toHex() + "-g" + QString::number(gen) + ".stz";
    return cdir + "/" + sd.toHex() + ".stz";
}
// Caches of older generations of the same archive, let go once a newer one is in hand.
void cachegc(const QString& cdir, const QByteArray& id, quint64 gen) {
    if (id.size() != 16 || id == QByteArray(16, 0)) return;
    const QString pre = QString::fromLatin1(id.toHex()) + "-g";
    for (const QString& n : QDir(cdir).entryList({pre + "*.stz"}, QDir::Files)) {
        bool ok = false;
        const quint64 g = n.mid(pre.size(), n.size() - pre.size() - 4).toULongLong(&ok);
        if (ok && g < gen) stratazip::plt::rmv(cdir + "/" + n);
    }
}

} // namespace

int
S::serve(
     const Z&                                                   z
    ,const QString&                                             arc
) {
    std::signal(SIGPIPE, SIG_IGN);
    const int in = 0, out = 1;
    QByteArray f;
    while (fget(in, f)) {
        const char k = f[0];
        if (k == 'H') { if (!fput(out, infof(z, arc))) return 1; continue; }
        if (k == 'Q') return 0;
        if (k == 'G' && f.size() == 9) {
            const quint64 from = rd64(f.constData() + 1);
            QFile a(arc);
            Z::idx x;
            if (!stratazip::plt::opn(a, QIODevice::ReadOnly) || !z.idxopn(a, x).oky_ || from > quint64(x.end_) || !a.seek(qint64(from))) { fput(out, "X" + stratazip::cod::cer("arcunrfal", "cannot read the archive from there").toUtf8()); continue; }
            for (qint64 p = qint64(from); p < x.end_;) {
                const QByteArray d = a.read(std::min<qint64>(qint64(4) << 20, x.end_ - p));
                if (d.isEmpty()) { fput(out, "X" + stratazip::cod::cer("arcunrfal", "a short read").toUtf8()); break; }
                if (!fput(out, "D" + d)) return 1;
                p += d.size();
            }
            if (!fput(out, "E" + le64(quint64(x.end_)))) return 1;
            continue;
        }
        if (k == 'P' && f.size() == 14) {
            const qint64 exp = qint64(rd64(f.constData() + 1));
            const QByteArray hdr = f.mid(9, 5);
            // the data first, into memory past what it may become (a push is a sync's tail)
            QByteArray dat, g;
            bool ok = true;
            while ((ok = fget(in, g)) && g[0] == 'D') dat += g.mid(1);
            if (!ok || g[0] != 'E') return 1;
            if (exp == 0 && !stratazip::plt::xst(arc)) {
                // nothing here yet: the whole archive sent, written beside and renamed in once it reads
                const QString tmp = stratazip::plt::abd(arc) + "/." + QFileInfo(arc).fileName() + ".stz-sync";
                QFile t(tmp);
                Z::idx x;
                if (!stratazip::plt::opn(t, QIODevice::WriteOnly | QIODevice::Truncate) || t.write(dat) != dat.size() || !fsyncf(t)) { stratazip::plt::rmv(tmp); fput(out, "X" + stratazip::cod::cer("arcunwfal", "cannot write " + tmp).toUtf8()); continue; }
                t.close();
                if (!stratazip::plt::opn(t, QIODevice::ReadOnly) || Z::arckind(t) != 2 || !z.idxopn(t, x).oky_ || x.end_ != dat.size()) { t.close(); stratazip::plt::rmv(tmp); fput(out, "X" + stratazip::cod::cer("rmtdmgfal", "what was sent is not a whole archive").toUtf8()); continue; }
                Z::prvraw(t, nullptr);                      // R1b-2
                t.close();
                if (stratazip::plt::xst(arc) || ::rename(nat(tmp).constData(), nat(arc).constData()) != 0) { stratazip::plt::rmv(tmp); fput(out, "M" + le64(0)); continue; }
                fput(out, "K" + le64(quint64(x.end_)));
                continue;
            }
            QFile a(arc);
            Z::idx x;
            if (!stratazip::plt::xst(arc) || !stratazip::plt::opn(a, QIODevice::ReadWrite)) { fput(out, "X" + stratazip::cod::cer("arcunwrfs", "cannot open the archive for writing").toUtf8()); continue; }
            if (!Z::jrnlck(a)) { fput(out, "X" + stratazip::cod::cer("arcbsyrfs", "another writer holds the archive; try again").toUtf8()); continue; }
            if (Z::arckind(a) != 2) { fput(out, "X" + stratazip::cod::cer("arckndrfs", "the archive is not a directory archive").toUtf8()); continue; }
            if (const Z::rsl ri = z.idxopn(a, x); !ri.oky_) { fput(out, "X" + stratazip::cod::dft("arcdmgfal", "cannot index the archive: " + stratazip::cod::txt(ri)).toUtf8()); continue; }
            { const QString pe = Z::jrnprp(a, x); if (!pe.isEmpty()) { fput(out, "X" + pe.toUtf8()); continue; } }   // refused on damage; a torn tail cut
            if (x.end_ != exp) { fput(out, "M" + le64(quint64(x.end_))); continue; }
            const qint64 old = a.size();
            QByteArray ohdr;
            a.seek(0); ohdr = a.read(5);
            auto undo = [&]() { a.resize(old > exp ? exp : old); if (ohdr.size() == 5) { a.seek(0); a.write(ohdr); } fsyncf(a); };
            if (old > exp && (!a.resize(exp) || !fsyncf(a))) { fput(out, "X" + stratazip::cod::cer("arcunwfal", "cannot cut the torn tail").toUtf8()); continue; }
            if (x.fmt_ < 11) { undo(); fput(out, "X" + stratazip::cod::cer("arcoldrfs", "the archive is format " + QString::number(x.fmt_) + ": a sync needs format 11, and --compact makes it so").toUtf8()); continue; }
            if (!a.seek(exp) || a.write(dat) != dat.size() || !fsyncf(a)) { undo(); fput(out, "X" + stratazip::cod::cer("arcunwfal", "cannot append: " + stratazip::plt::qtwhy(a)).toUtf8()); continue; }
            std::vector<Z::jcmt> cm;
            qint64 end = 0;
            if (!z.jrnwlk(a, cm, end).oky_ || end != exp + dat.size() || cm.size() <= x.cmt_.size()) { undo(); fput(out, "X" + stratazip::cod::cer("rmtchgfal", "the tail sent does not walk as commits after this archive's: refused (it changed since, or what crossed is damaged)").toUtf8()); continue; }
            Z::prvraw(a, &x);                               // R1b-2
            fput(out, "K" + le64(quint64(end)));
            continue;
        }
        fput(out, "X" + stratazip::cod::cer("rmtunkrfs", "a request not understood").toUtf8());
    }
    return 0;
}

Z::rsl
S::remote(
     const Z&                                                   z
    ,const QString&                                             dir
    ,const QString&                                             url
    ,const opt&                                                 o
    ,const QString&                                             ssh
    ,const QString&                                             rcmd
    ,rms*                                                       s
    ,QStringList*                                               pln
) {
    rsl res;
    rms loc;
    rms& rs = s ? *s : loc;
    rs = rms{};
    // ssh://[user@]host[:port]/path
    static const QRegularExpression ur(R"(^ssh://([^/:]+)(?::(\d+))?(/.*)$)");
    const auto m = ur.match(url);
    if (!m.hasMatch()) { res.cod_ = "rmtmlfusg"; stratazip::cod::put(res, "not a remote archive: " + url + " (ssh://[user@]host[:port]/path)"); return res; }
    // compacting here would compact the cached copy, a new base the far side does not have
    if (o.cmp_) { res.cod_ = "optcmbusg"; res.msg_ = "--compact with a remote archive: compact it on its own machine (ssh host stratazip --compact path)"; return res; }
    const QString host = m.captured(1), port = m.captured(2);
    QString path = m.captured(3);
    if (path.startsWith("/~/")) path = path.mid(3);         // ssh://host/~/x.stz: from the home folder
    QStringList sa = QProcess::splitCommand(ssh.isEmpty() ? (qEnvironmentVariableIsSet("STRATAZIP_SSH") ? qEnvironmentVariable("STRATAZIP_SSH") : QStringLiteral("ssh")) : ssh);
    const QString prog = sa.takeFirst();
    if (!port.isEmpty()) sa << "-p" << port;
    sa << host << (rcmd.isEmpty() ? QStringLiteral("stratazip") : rcmd) << "--serve" << path;
    QProcess p;
    p.setProcessChannelMode(QProcess::SeparateChannels);
    p.start(prog, sa);
    if (!p.waitForStarted(30000)) { res.cod_ = "rmtcnxrfs"; stratazip::cod::put(res, "cannot start " + prog + ": " + p.errorString()); return res; }
    cpp io{&p};
    auto fail = [&](const QString& why) { p.closeWriteChannel(); p.waitForFinished(5000); if (p.state() != QProcess::NotRunning) p.kill(); stratazip::cod::put(res, why + (p.readAllStandardError().isEmpty() ? QString() : " (" + QString::fromUtf8(p.readAllStandardError()).trimmed() + ")")); return res; };
    QByteArray f;
    if (!io.put("H") || !io.get(f) || (f.size() != 1 + 16 + 8 + 8 + 32 && f.size() != 1 + 16 + 8 + 8 + 32 + 24) || f[0] != 'I') return fail(stratazip::cod::cer("rmtcnxrfs", "the far side did not answer as stratazip --serve: ") + QString::fromUtf8(p.readAllStandardError()).trimmed());
    QByteArray rsid = f.mid(1, 16);
    const QByteArray rid = f.size() > 65 ? f.mid(65, 16) : QByteArray();   // the far archive's id and generation
    const quint64 rgen = f.size() > 65 ? rd64(f.constData() + 81) : 0;
    quint64 sncm = rd64(f.constData() + 25);
    QByteArray slast = f.mid(33, 32);
    qint64 rend = qint64(rd64(f.constData() + 17));
    // The cache.
    const QString cdir = qEnvironmentVariableIsSet("STRATAZIP_CACHE") ? qEnvironmentVariable("STRATAZIP_CACHE") : stratazip::plt::cachedir();   // M1a: ~/.cache/stratazip; a Mac's ~/Library/Caches/StrataZip
    const bool cnw = !stratazip::plt::xst(cdir);
    stratazip::plt::mkp(cdir);
    if (cnw || !qEnvironmentVariableIsSet("STRATAZIP_CACHE")) stratazip::plt::spr(cdir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);   // R1b-2: whole archives lie there
    // the far archive held to what this machine remembers of it, before anything is fetched or sent
    const wid& w0 = o.who_;
    if (w0.set_ && rend == 0) {
        const QString nr = cachenm(cdir, w0.hid_ ? QByteArray(reinterpret_cast<const char*>(w0.id_.data()), 16) : QByteArray(), w0.gen_, w0.sid_);
        return fail(stratazip::cod::cer("arcmisrfs", QString("%1 is not there any more (moved or deleted, or its disk is not mounted): no new archive is made in its place. This folder last synced with it on %2, at commit #%3.%4 --new makes a new one")
            .arg(url, memday(w0.mem_)).arg(w0.cmt_).arg(stratazip::plt::xst(nr) ? QString(" A whole copy of it as it was then is on this machine: %1. Copied to its place (scp), it goes on from there.").arg(nr) : QString())));
    }
    const QString oth = QString("another archive stands at %1 than the one this folder synced with on %2: nothing was written into it. Put the right one back, or --new to go on with this one").arg(url, memday(w0.mem_));
    if (w0.set_ && w0.hid_ && rid.size() == 16 && rid != QByteArray(reinterpret_cast<const char*>(w0.id_.data()), 16)) return fail(stratazip::cod::cer("arcrplrfs", oth));
    if (w0.set_ && !w0.hid_ && (rid.size() != 16 || rid == QByteArray(16, 0)) && rsid != w0.sid_) return fail(stratazip::cod::cer("arcrplrfs", oth));
    opt oi = o;                                             //   the near copy is held to nothing: what it has past the far end goes with this run
    oi.who_ = wid();
    if (rend == 0 && z.hasrng() && !o.dry_) return fail(stratazip::cod::cer("lckmisrfs", "there is no archive there yet, so it has no lock a password or key could open, and what the sync makes would be in clear. Nothing written. Make it sealed here (-c <folder> <archive> -p), copy it there, then sync"));   // R1a-3
    if (rend == 0) {
        // no archive there yet: made here from the folder, then sent whole
        const QString tmp = cdir + "/new-" + QString::number(QRandomGenerator::global()->generate(), 16) + ".stz";
        struct tmr { QString p; ~tmr() { if (!p.isEmpty()) stratazip::plt::rmv(p); } } tr{tmp};   // R1c (the tenth pass, item 7): whatever stops this, the copy goes with it
        const rsl r = sync(z, dir, tmp, oi, &rs.st_, pln);
        if (!r.oky_) return fail(stratazip::cod::txt(r));
        QFile t(tmp);
        Z::idx x;
        if (!stratazip::plt::opn(t, QIODevice::ReadOnly) || !z.idxopn(t, x).oky_) return fail(stratazip::cod::cer("cchunrfal", "cannot read what was made"));
        const QByteArray nsd = sid(t, x);
        const QByteArray nid = x.prp_.hid_ ? QByteArray(reinterpret_cast<const char*>(x.prp_.id_.data()), 16) : QByteArray();
        const quint64 ngen = x.prp_.gen_;
        t.seek(0);
        QByteArray hdr = t.read(5);
        // a push onto nothing: expect 0, the whole file as the tail
        if (!io.put("P" + le64(0) + hdr)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke"));
        t.seek(0);
        for (;;) { const QByteArray d = t.read(qint64(4) << 20); if (d.isEmpty()) break; if (!io.put("D" + d)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke")); rs.snt_ += quint64(d.size()); }
        if (!io.put("E") || !io.get(f)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke"));
        if (f[0] == 'M') return fail(stratazip::cod::cer("rmtchgfal", "another sync made the archive there while this one was sending its own; nothing of this one was written. Run it again: it will sync into the one there"));   // R1a-3 (the tenth pass, item 8): it printed the reply's bytes
        if (f[0] != 'K') return fail(stratazip::cod::dft("rmtoldrfs", "the far side refused: " + QString::fromUtf8(f.mid(1))));
        t.close();
        rs.kpc_ = cachenm(cdir, nid, ngen, nsd);
        if (stratazip::plt::rnm(tmp, rs.kpc_)) tr.p.clear(); else rs.kpc_.clear();
        io.put("Q"); p.closeWriteChannel(); p.waitForFinished(10000);
        res.oky_ = true;
        return res;
    }
    const QString cache = cachenm(cdir, rid, rgen, rsid);
    if (!stratazip::plt::xst(cache)) rs.kpc_ = cache;         // R1c: made below
    // Fetch: from the cache's good end when it is a prefix of the far archive, else whole.
    auto fetch = [&](qint64 from) -> QString {
        QFile c(cache);
        if (!stratazip::plt::opn(c, QIODevice::ReadWrite)) return stratazip::cod::cer("cchunwfal", "cannot write the cache " + cache + ": " + stratazip::plt::qtwhy(c));
        if (!c.resize(from) || !c.seek(from)) return stratazip::cod::cer("cchunwfal", "cannot write the cache");
        if (!io.put("G" + le64(quint64(from)))) return stratazip::cod::cer("rmtcnxfal", "the connection broke");
        for (;;) {
            if (!io.get(f)) return stratazip::cod::cer("rmtcnxfal", "the connection broke");
            if (f[0] == 'D') { if (c.write(f.constData() + 1, f.size() - 1) != f.size() - 1) return stratazip::cod::cer("cchunwfal", "cannot write the cache"); rs.got_ += quint64(f.size() - 1); continue; }
            if (f[0] == 'E') { rend = qint64(rd64(f.constData() + 1)); break; }
            return stratazip::cod::dft("rmtoldrfs", "the far side: " + QString::fromUtf8(f.mid(1)));
        }
        if (!fsyncf(c)) return stratazip::cod::cer("cchunwfal", "cannot sync the cache");
        return {};
    };
    // The cache as it stands: its good end, sync id, and commits.
    struct cst { qint64 end = 0; QByteArray sd; std::vector<Z::jcmt> cm; qint64 cnd = -1; int lkn = 0; };
    auto cachest = [&](cst& c, quint64 k) -> bool {       // cnd: where commit k's entry ends in it
        arv X;
        X.f.setFileName(cache);
        if (!stratazip::plt::opn(X.f, QIODevice::ReadOnly) || Z::arckind(X.f) != 2 || !z.idxopn(X.f, X.x).oky_) return false;
        c.end = X.x.end_; c.sd = sid(X.f, X.x); c.cm = X.x.cmt_; c.lkn = int(X.x.lks_.size());
        c.cnd = k <= X.x.cmt_.size() ? cend(X, size_t(k)) : -1;
        return true;
    };
    // The cache holds the far archive (and perhaps commits of its own after it)?
    auto holds = [&](const cst& c) { return c.sd == rsid && c.cm.size() >= sncm && (sncm == 0 || shk(c.cm[sncm - 1].sha_) == slast) && c.cnd == rend; };
    {
        cst c;
        const bool have = stratazip::plt::xst(cache) && cachest(c, sncm) && c.sd == rsid;
        if (have && holds(c)) {
            // nothing to fetch: the far archive is a prefix of ours
        } else if (have && c.end < rend) {
            // behind, probably: the far tail appended, then checked; not a prefix after all, and
            // ours goes aside to be merged
            QString e = fetch(c.end);
            if (!e.isEmpty()) return fail(e);
            cst d;
            if (!cachest(d, sncm) || !holds(d) || d.end != rend) {
                QFile x(cache);
                if (stratazip::plt::opn(x, QIODevice::ReadWrite)) { x.resize(c.end); fsyncf(x); }
                stratazip::plt::rmv(cache + ".mine");
                if (!stratazip::plt::rnm(cache, cache + ".mine")) return fail(stratazip::cod::cer("cchunwfal", "cannot set the cache aside"));
                rs.all_ = true;
                e = fetch(0);
                if (!e.isEmpty()) return fail(e);
            }
        } else {
            // none, another base, or diverged at or past the far end: whole, ours aside if it has commits
            if (have && !c.cm.empty()) { stratazip::plt::rmv(cache + ".mine"); if (!stratazip::plt::rnm(cache, cache + ".mine")) return fail(stratazip::cod::cer("cchunwfal", "cannot set the cache aside")); }
            else stratazip::plt::rmv(cache);
            rs.all_ = true;
            const QString e = fetch(0);
            if (!e.isEmpty()) return fail(e);
        }
        cst d;
        if (!cachest(d, sncm) || !holds(d)) return fail(stratazip::cod::cer("rmtdmgfal", "the archive fetched does not read as the far side's"));
        if (w0.set_ && rsid + (sncm ? slast : QByteArray()) != w0.tip_) {   // by its writers' counts at the far end, which the near copy holds
            arv X;
            X.f.setFileName(cache);
            stratazip::stt::cnts cn;
            if (stratazip::plt::opn(X.f, QIODevice::ReadOnly) && z.idxopn(X.f, X.x).oky_) cn = cntof(X, size_t(sncm));
            X.f.close();
            const int r = !cn.empty() && !w0.cnt_.empty() ? stratazip::stt::rel(cn, w0.cnt_) : rgen < w0.gen_ || (rgen == w0.gen_ && sncm < w0.cmt_) ? -1 : 0;
            if (r < 0 && !o.old_) {
                const QString nr = cachenm(cdir, w0.hid_ ? QByteArray(reinterpret_cast<const char*>(w0.id_.data()), 16) : QByteArray(), w0.gen_, w0.sid_);
                return fail(stratazip::cod::cer("cmtoldrfs", QString("%1 went back: it had come to commit #%2 on %3, and %4. An older copy of it was put in its place; nothing was written into it. Put the newer one back%5, or --accept-older to go on from this one%6")
                    .arg(url).arg(w0.cmt_).arg(memday(w0.mem_)).arg(rgen < w0.gen_ ? QString("is as it was before %1 compaction(s), at commit #%2").arg(w0.gen_ - rgen).arg(sncm) : QString("ends at #%1").arg(sncm))
                    .arg(stratazip::plt::xst(nr) ? " (this machine's copy of it: " + nr + ")" : QString()).arg(nr == cache && d.cm.size() > sncm ? QString(": the %1 commit(s) it lacks are in this machine's copy, and go back with it").arg(d.cm.size() - sncm) : QString())));
            }
            if (r) oi.rhs_ = true;                          // the bound on change times is by what went in here
        }
        if (stratazip::plt::xst(cache + ".mine")) {
            // commits of ours the far side never got (an earlier run cut off): fused in before the
            // folder is looked at, so the folder's context finds them; if that fails, nothing more
            mgs g;
            const rsl mr = merge(z, cache, cache + ".mine", o, &g);
            if (!mr.oky_ && !mr.msg_.contains("not copies")) return fail(stratazip::cod::dft("rmtchgfal", "our earlier commits (kept in " + cache + ".mine) could not be merged: " + stratazip::cod::txt(mr)));
            stratazip::plt::rmv(cache + ".mine");
            rs.st_.mrg_ += g.st_.mrg_; rs.st_.cfl_ += g.st_.cfl_; rs.st_.cfn_ += g.st_.cfn_; rs.st_.mkp_ += g.st_.mkp_;
        }
    }
    // R1a-3 (the tenth pass, item 8): commits the cache holds past the far end: an earlier run made them and was cut
    // off before it could send them. They go with this one, and the report says so.
    { cst c; if (cachest(c, 0)) { rs.lkn_ = c.lkn; if (c.sd == rsid && c.end > rend && quint64(c.cm.size()) > sncm) rs.old_ = quint64(c.cm.size()) - sncm; } }
    // The folder synced against the cached copy.
    const rsl r = sync(z, dir, cache, oi, &rs.st_, pln);
    if (!r.oky_) return fail(stratazip::cod::txt(r));
    // Send what the cache has past the far end; if the far side moved meanwhile, fetch, merge, again.
    for (int tr = 0; tr < 6; ++tr) {
        cst c0;
        if (!cachest(c0, 0)) return fail(stratazip::cod::cer("cchunrfal", "cannot read the cache"));
        const qint64 ce = c0.end;
        if (ce <= rend) break;
        ++rs.try_;
        QFile c(cache);
        if (!stratazip::plt::opn(c, QIODevice::ReadOnly)) return fail(stratazip::cod::cer("cchunrfal", "cannot read the cache"));
        const QByteArray hdr = c.read(5);
        if (!io.put("P" + le64(quint64(rend)) + hdr) || !c.seek(rend)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke"));
        for (qint64 q = rend; q < ce;) {
            const QByteArray d = c.read(std::min<qint64>(qint64(4) << 20, ce - q));
            if (d.isEmpty() || !io.put("D" + d)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke"));
            rs.snt_ += quint64(d.size());
            q += d.size();
        }
        if (!io.put("E") || !io.get(f)) return fail(stratazip::cod::cer("rmtcnxfal", "the connection broke"));
        c.close();
        if (f[0] == 'K') { rend = qint64(rd64(f.constData() + 1)); continue; }
        if (f[0] != 'M') return fail(stratazip::cod::dft("rmtoldrfs", "the far side refused: " + QString::fromUtf8(f.mid(1))));
        // moved: ours aside, theirs fetched over the common prefix, ours merged in, and again
        const qint64 old = rend;
        stratazip::plt::rmv(cache + ".mine");
        stratazip::plt::rmv(cache + ".mine.part");               // whole before it has the name: the next run merges what has it
        if (!stratazip::plt::cpf(cache, cache + ".mine.part") || !stratazip::plt::rnm(cache + ".mine.part", cache + ".mine")) return fail(stratazip::cod::cer("cchunwfal", "cannot copy the cache"));
        const QString e = fetch(old);
        if (!e.isEmpty()) return fail(e);
        cst d;
        if (!cachest(d, 0) || d.end != rend || d.sd != rsid) {
            // the far archive was compacted: a new base. Ours stays in the .mine copy; the next run
            // fetches the new archive whole and merges it by path
            return fail(stratazip::cod::cer("rmtchgfal", "the far archive changed its base (a compaction) while syncing; run again"));
        }
        mgs g;
        const rsl mr = merge(z, cache, cache + ".mine", o, &g);
        if (!mr.oky_) return fail(stratazip::cod::dft("rmtchgfal", "merging with the far side's new commits: " + stratazip::cod::txt(mr)));
        stratazip::plt::rmv(cache + ".mine");
        // the folder's context now names commits the far side has not; one more local pass, so
        // what the merge brought reaches the folder
        sts s2;
        opt o2 = oi;
        o2.nex_.clear();                                    // R1f: taken back by the pass before
        const rsl r2 = sync(z, dir, cache, o2, &s2, pln);
        if (!r2.oky_) return fail(stratazip::cod::txt(r2));
        rs.st_.exa_ += g.st_.exa_; rs.st_.exr_ += g.st_.exr_;
        rs.st_.put_ += s2.put_; rs.st_.rmv_ += s2.rmv_; rs.st_.cfl_ += s2.cfl_; rs.st_.cfn_ += s2.cfn_; rs.st_.mrg_ += s2.mrg_ + g.st_.mrg_; rs.st_.mkp_ += g.st_.mkp_ + s2.mkp_;
    }
    io.put("Q");
    p.closeWriteChannel();
    p.waitForFinished(30000);
    { arv X; if (arcopn(z, cache, false, X).isEmpty()) rs.st_.who_ = whomak(X); }   // as both ends have it now
    cachegc(cdir, rid, rgen);
    res.oky_ = true;
    return res;
}

// (--log): every replica record the attic holds, live or superseded, read; the commit whose
// entry wrote it is the commit that replica made (a sync writes its record with its changes).
std::map<quint64, QString>
S::repcmt(
     const Z&                                                   z
    ,QIODevice&                                                 in
    ,const Z::idx&                                              x
) {
    std::map<quint64, QString> o;
    Z::bcache c(quint64(16) << 20);
    for (const Z::ient& e : x.ent_) {
        if (e.sg_ < 0 || !e.m_.pth_.startsWith("snc/rep/") || !x.sgs_[size_t(e.sg_)].atc_) continue;
        const quint64 num = cmtof(x, x.sgs_[size_t(e.sg_)].hat_);
        if (!num || num > x.cmt_.size()) continue;
        const QByteArray lid = e.alk_ < 0 ? QByteArray() : lidb(x.lks_[size_t(e.alk_)].id_);
        QByteArray d;
        rep r;
        if (!arcall(z, in, x, e, c, d).isEmpty() || !repget(d, r, lid)) continue;
        QString w = e.alk_ >= 0 ? QString("a replica under the lock %1").arg(QString::fromUtf8(x.lks_[size_t(e.alk_)].nam_))
                                : QString::fromUtf8(r.lab) + (r.mch.isEmpty() ? QString() : " on " + QString::fromUtf8(r.mch));
        QString& t = o[num];
        if (!t.contains(w)) t = t.isEmpty() ? w : t + ", " + w;
    }
    return o;
}
