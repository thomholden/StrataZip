// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// platform.cpp - StrataZip 1.3, M1a: the platform (platform.h).

#include "platform.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QStringList>
#include <QVariant>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#elif defined(__APPLE__)
#include <mach/mach.h>
#include <sys/mount.h>
#include <sys/xattr.h>
#include <sys/param.h>
#include <sys/random.h>
#include <sys/sysctl.h>
#include <uuid/uuid.h>
#endif

namespace stratazip {
namespace plt {

bool
dirid(const QByteArray& path, quint64& ino, quint64& dev, qint64& btm) {
#if defined(__linux__)
    struct statx sx;
    if (::statx(AT_FDCWD, path.constData(), 0, STATX_INO | STATX_BTIME, &sx) != 0) return false;
    ino = sx.stx_ino;
    dev = quint64(makedev(sx.stx_dev_major, sx.stx_dev_minor));
    btm = (sx.stx_mask & STATX_BTIME) ? qint64(sx.stx_btime.tv_sec) * 1000000000 + sx.stx_btime.tv_nsec : 0;
    return true;
#else
    struct stat s;
    if (::stat(path.constData(), &s) != 0) return false;
    ino = quint64(s.st_ino);
    dev = quint64(s.st_dev);
#if defined(__APPLE__)
    btm = qint64(s.st_birthtimespec.tv_sec) * 1000000000 + s.st_birthtimespec.tv_nsec;
#else
    btm = 0;
#endif
    return true;
#endif
}

unsigned devmaj(quint64 d) { return unsigned(major(dev_t(d))); }
unsigned devmin(quint64 d) { return unsigned(minor(dev_t(d))); }

// ---- a path's bytes ----
namespace {
bool esc(const QString& s, qsizetype i) {                  // the character at i holds a byte that is no UTF-8's
    const ushort c = s[i].unicode();
    return c >= 0xDC80 && c <= 0xDCFF && (i == 0 || !s[i - 1].isHighSurrogate());
}
// The length of the valid UTF-8 sequence at b[i], 0 none (RFC 3629: no overlong form, no surrogate, none past U+10FFFF).
int seq(const QByteArray& b, qsizetype i) {
    const auto at = [&](qsizetype k) { return i + k < b.size() ? quint8(b[i + k]) : quint8(0); };
    const quint8 c = at(0);
    const auto t = [&](qsizetype k) { return (at(k) & 0xC0) == 0x80; };
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return t(1) ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF) return t(1) && t(2) && !(c == 0xE0 && at(1) < 0xA0) && !(c == 0xED && at(1) > 0x9F) ? 3 : 0;
    if (c >= 0xF0 && c <= 0xF4) return t(1) && t(2) && t(3) && !(c == 0xF0 && at(1) < 0x90) && !(c == 0xF4 && at(1) > 0x8F) ? 4 : 0;
    return 0;
}
}
static bool has(const QString& s) { for (qsizetype i = 0; i < s.size(); ++i) if (esc(s, i)) return true; return false; }
static QString cwd() { std::vector<char> b(65536); return ::getcwd(b.data(), b.size()) ? dec(QByteArray(b.data())) : QString(); }
bool odd(const QString& p) { static const bool w = has(cwd()); return has(p) || (w && !p.startsWith('/')); }   // no command changes its folder
bool
utf(const QByteArray& b) {
    for (qsizetype i = 0; i < b.size();) { const int n = seq(b, i); if (!n) return false; i += n; }
    return !b.startsWith("\xEF\xBB\xBF") && !b.contains("/\xEF\xBB\xBF");
}
QByteArray
enc(const QString& s) {
    if (!has(s)) return QFile::encodeName(s);
    QByteArray o;
    qsizetype a = 0;
    for (qsizetype i = 0; i < s.size(); ++i) if (esc(s, i)) { o += QFile::encodeName(s.mid(a, i - a)); o += char(s[i].unicode() - 0xDC00); a = i + 1; }
    return o + QFile::encodeName(s.mid(a));
}
QString
dec(const QByteArray& b) {
    bool ok = true;
    for (qsizetype i = 0; ok && i < b.size();) { const int n = seq(b, i); if (!n) ok = false; else i += n; }
    const auto dc = [](const QByteArray& v) { return v.startsWith("\xEF\xBB\xBF") ? QChar(0xFEFF) + QFile::decodeName(v.mid(3)) : QFile::decodeName(v); };   // Qt drops the mark
    if (ok) return dc(b);
    QString o;
    qsizetype a = 0;
    for (qsizetype i = 0; i < b.size();) {
        if (const int n = seq(b, i)) { i += n; continue; }
        o += dc(b.mid(a, i - a)); o += QChar(ushort(0xDC00 + quint8(b[i]))); a = ++i;
    }
    return o + dc(b.mid(a));
}
QString nam(const QFileDevice& f) { const QString n = f.fileName(); return n.isEmpty() ? f.property("stz").toString() : n; }
bool
opn(QFile& f, QIODevice::OpenMode m) {
#ifdef Q_OS_UNIX
    if (const QString n = nam(f); odd(n)) {
        f.setProperty("stz", n);
        const bool r = m & QIODevice::ReadOnly, w = m & (QIODevice::WriteOnly | QIODevice::Append);
        int fl = (r && w ? O_RDWR : w ? O_WRONLY : O_RDONLY) | O_CLOEXEC;
        if (w && !(m & QIODevice::ExistingOnly)) fl |= O_CREAT;
        if (m & QIODevice::NewOnly) fl |= O_EXCL;
        if (m & QIODevice::Append) fl |= O_APPEND;
        if ((m & QIODevice::Truncate) || (w && !r && !(m & (QIODevice::Append | QIODevice::NewOnly)))) fl |= O_TRUNC;
        const int fd = ::open(enc(n).constData(), fl, 0666);
        if (fd < 0) return false;
        return f.open(fd, m & ~(QIODevice::Truncate | QIODevice::NewOnly | QIODevice::ExistingOnly), QFileDevice::AutoCloseHandle);
    }
#endif
    return f.open(m);
}
int
knd(const QString& p) {
    struct stat s;
    return ::lstat(enc(p).constData(), &s) != 0 ? 0 : S_ISLNK(s.st_mode) ? 3 : S_ISDIR(s.st_mode) ? 2 : 1;
}
QString
shw(const QString& t) {
    if (!has(t)) return t;
    QString o;
    for (qsizetype i = 0; i < t.size(); ++i) if (esc(t, i)) o += QString("\\x%1").arg(t[i].unicode() - 0xDC00, 2, 16, QChar('0')); else o += t[i];
    return o;
}
QString
rgx(const QString& t) {
    if (!has(t)) return t;
    QString o = t;
    for (qsizetype i = 0; i < t.size(); ++i) if (esc(t, i)) o[i] = QChar(ushort(t[i].unicode() - 0xDC00 + 0xF700));
    return o;
}
QByteArrayList
lst(const QByteArray& dir) {
    QByteArrayList o;
    if (DIR* d = ::opendir(dir.constData())) {
        while (const struct dirent* e = ::readdir(d)) if (std::strcmp(e->d_name, ".") && std::strcmp(e->d_name, "..")) o << QByteArray(e->d_name);
        ::closedir(d);
    }
    return o;
}
bool xst(const QString& p) { struct stat s; return odd(p) ? ::stat(enc(p).constData(), &s) == 0 : QFileInfo::exists(p); }
bool isd(const QString& p) { struct stat s; return odd(p) ? ::stat(enc(p).constData(), &s) == 0 && S_ISDIR(s.st_mode) : QFileInfo(p).isDir(); }
bool isf(const QString& p) { struct stat s; return odd(p) ? ::stat(enc(p).constData(), &s) == 0 && S_ISREG(s.st_mode) : QFileInfo(p).isFile(); }
qint64 siz(const QString& p) { struct stat s; return !odd(p) ? QFileInfo(p).size() : ::stat(enc(p).constData(), &s) == 0 ? qint64(s.st_size) : 0; }
QString
abp(const QString& p) {
    if (p.startsWith('/')) return odd(p) ? QDir::cleanPath(p) : QFileInfo(p).absoluteFilePath();
    if (p.isEmpty()) return QFileInfo(p).absoluteFilePath();
    return odd(p) ? QDir::cleanPath(cwd() + "/" + p) : QFileInfo(p).absoluteFilePath();
}
QString abd(const QString& p) { const QString a = abp(p); return odd(a) ? a.left(std::max<qsizetype>(1, a.lastIndexOf('/'))) : QFileInfo(a).absolutePath(); }
QString
cnp(const QString& p) {
    const QString a = abp(p);
    if (char* c = ::realpath(enc(a).constData(), nullptr)) { const QString r = dec(QByteArray(c)); std::free(c); if (odd(r) || odd(a)) return r; } else if (odd(a)) return {};
    return QFileInfo(p).canonicalFilePath();
}
bool
rnm(const QString& a, const QString& b) {
    if (!odd(a) && !odd(b)) return QFile::rename(a, b);
    const QByteArray x = enc(a), y = enc(b);
    struct stat s;
    if (::lstat(y.constData(), &s) == 0) { errno = EEXIST; return false; }
    return ::rename(x.constData(), y.constData()) == 0;
}
bool
cpf(const QString& a, const QString& b) {
    // (i): straight to the name asked for, which is a temporary one of the caller's own. QFile::copy writes under a further name
    // (<b>.XXXXXX) first, and a run killed there left that one, which no sweep knows. The owner's alone until whole, as Qt's was.
    if (knd(b)) { errno = EEXIST; return false; }
    QFile f(a), g(b);
    if (!opn(f, QIODevice::ReadOnly) || !opn(g, QIODevice::WriteOnly | QIODevice::NewOnly)) return false;
    if (!spr(b, QFileDevice::ReadOwner | QFileDevice::WriteOwner)) { const int e = errno; g.close(); rmv(b); errno = e; return false; }
#ifdef Q_OS_LINUX
    if (::ioctl(g.handle(), FICLONE, f.handle()) == 0) return spr(b, prm(a));      // the same blocks, where the file system can
#endif
    QByteArray d(qsizetype(1) << 20, Qt::Uninitialized);
    bool ok = true;
    for (qint64 n; ok && (n = f.read(d.data(), d.size())) != 0;) ok = n > 0 && g.write(d.constData(), n) == n;
    ok = ok && g.flush() && spr(b, prm(a));
    if (!ok) rmv(b);
    return ok;
}
QFileDevice::Permissions
prm(const QString& p) {
    if (!odd(p)) return QFile::permissions(p);
    struct stat s;
    QFileDevice::Permissions r;
    if (::stat(enc(p).constData(), &s) != 0) return r;
    if (s.st_mode & 0400) r |= QFileDevice::ReadOwner | QFileDevice::ReadUser;   if (s.st_mode & 0200) r |= QFileDevice::WriteOwner | QFileDevice::WriteUser;   if (s.st_mode & 0100) r |= QFileDevice::ExeOwner | QFileDevice::ExeUser;
    if (s.st_mode & 040) r |= QFileDevice::ReadGroup;   if (s.st_mode & 020) r |= QFileDevice::WriteGroup;   if (s.st_mode & 010) r |= QFileDevice::ExeGroup;
    if (s.st_mode & 04) r |= QFileDevice::ReadOther;    if (s.st_mode & 02) r |= QFileDevice::WriteOther;    if (s.st_mode & 01) r |= QFileDevice::ExeOther;
    return r;
}
bool
spr(const QString& p, QFileDevice::Permissions m) {
    if (!odd(p)) return QFile::setPermissions(p, m);
    mode_t k = 0;
    if (m & (QFileDevice::ReadOwner | QFileDevice::ReadUser)) k |= 0400;   if (m & (QFileDevice::WriteOwner | QFileDevice::WriteUser)) k |= 0200;   if (m & (QFileDevice::ExeOwner | QFileDevice::ExeUser)) k |= 0100;
    if (m & QFileDevice::ReadGroup) k |= 040;   if (m & QFileDevice::WriteGroup) k |= 020;   if (m & QFileDevice::ExeGroup) k |= 010;
    if (m & QFileDevice::ReadOther) k |= 04;    if (m & QFileDevice::WriteOther) k |= 02;    if (m & QFileDevice::ExeOther) k |= 01;
    return ::chmod(enc(p).constData(), k) == 0;
}

sav::~sav() { if (!t_.isEmpty()) ::unlink(t_.constData()); }
bool
sav::open(OpenMode m) {
    x_ = false;
    if (!o_) {
        if (!q_.open(m)) { setErrorString(q_.errorString()); return false; }
    } else {
        const QByteArray n = enc(n_);
        const qsizetype k = n.lastIndexOf('/');
        t_ = n.left(k + 1) + "." + n.mid(k + 1) + ".stz-tmp-sv" + QByteArray::number(qint64(::getpid()));
        const int fd = ::open(t_.constData(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0666);
        if (fd < 0) { setErrorString(errwhy(errno, t_)); t_.clear(); return false; }
        struct stat s;
        if (::stat(n.constData(), &s) == 0) ::fchmod(fd, s.st_mode & 07777);
        if (!f_.open(fd, m & ~QIODevice::Truncate, QFileDevice::AutoCloseHandle)) { setErrorString(f_.errorString()); return false; }
    }
    return QIODevice::open(m | QIODevice::Unbuffered);
}
qint64
sav::writeData(const char* p, qint64 n) {
    const qint64 r = o_ ? f_.write(p, n) : q_.write(p, n);
    if (r != n) setErrorString(o_ ? f_.errorString() : q_.errorString());
    return r;
}
void sav::cancelWriting() { x_ = true; if (!o_) q_.cancelWriting(); }
bool
sav::commit() {
    if (isOpen()) QIODevice::close();
    if (!o_) { const bool k = q_.commit(); if (!k) setErrorString(q_.errorString()); return k; }
    bool ok = !x_ && !t_.isEmpty() && f_.flush() && syncfd(f_.handle());
    if (ok && ::rename(t_.constData(), enc(n_).constData()) != 0) ok = false;
    if (!ok && !x_) setErrorString(errwhy(errno, t_));
    f_.close();
    if (!ok && !t_.isEmpty()) ::unlink(t_.constData());
    t_.clear();
    return ok;
}
QFileDevice* dvc(QIODevice* d) { if (auto* s = dynamic_cast<sav*>(d)) return s->dev(); return qobject_cast<QFileDevice*>(d); }
bool rmv(const QString& p) { return odd(p) ? ::unlink(enc(p).constData()) == 0 : QFile::remove(p); }
bool
mkp(const QString& p) {
    if (!odd(p)) return QDir().mkpath(p);
    const QByteArray b = enc(p);
    struct stat s;
    for (qsizetype i = 1; i <= b.size(); ++i)
        if (i == b.size() || b[i] == '/') if (const QByteArray d = b.left(i); ::mkdir(d.constData(), 0777) != 0 && (errno != EEXIST || ::stat(d.constData(), &s) != 0 || !S_ISDIR(s.st_mode)) && i == b.size()) return false;
    return ::stat(b.constData(), &s) == 0 && S_ISDIR(s.st_mode);
}

bool
syncfd(int fd) {
#if defined(__linux__)
    return ::fdatasync(fd) == 0;
#elif defined(__APPLE__)
    if (::fcntl(fd, F_FULLFSYNC) == 0) return true;
    if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return false;
    return ::fsync(fd) == 0;                            // a volume that cannot empty a drive's cache
#else
    return ::fsync(fd) == 0;
#endif
}

bool
treesyn(const QByteArray& dir) {
#if defined(__linux__)
    struct statfs s;
    if (::statfs(dir.constData(), &s) != 0) return false;
    switch (quint32(s.f_type)) {
        case 0xEF53u:                                     // ext2, ext3, ext4
        case 0x58465342u:                                 // xfs
        case 0x9123683Eu:                                 // btrfs
        case 0xF2F52010u:                                 // f2fs
        case 0x01021994u: return true;                    // tmpfs: nothing to flush
        default: return false;
    }
#else
    Q_UNUSED(dir);
    return false;                                         // a Mac: each file's own (M2 measures the rest)
#endif
}

bool
synctree(const QByteArray& dir) {
#if defined(__linux__)
    const int fd = ::open(dir.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::syncfs(fd) == 0;
    const int en = errno;
    ::close(fd);
    errno = en;
    return ok;
#else
    Q_UNUSED(dir);
    return true;
#endif
}

bool
rnd(void* out, size_t len) {
    unsigned char* p = static_cast<unsigned char*>(out);
#if defined(__linux__)
    while (len) {
        const ssize_t r = ::getrandom(p, len, 0);
        if (r < 0) { if (errno == EINTR) continue; return false; }
        p += r; len -= size_t(r);
    }
    return true;
#elif defined(__APPLE__)
    while (len) {                                       // getentropy gives at most 256 bytes a call
        const size_t n = std::min<size_t>(len, 256);
        if (::getentropy(p, n) != 0) return false;
        p += n; len -= n;
    }
    return true;
#else
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (len) {
        const ssize_t r = ::read(fd, p, len);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { ::close(fd); return false; }
        p += r; len -= size_t(r);
    }
    ::close(fd);
    return true;
#endif
}

void
memcgr(const QString& root, const QByteArray& self, mem& m) {
    auto num = [](const QString& p, quint64& v) {           // a file's one number; "max", or none: no limit
        QFile f(p);
        if (!f.open(QIODevice::ReadOnly)) return false;
        bool ok = false;
        v = f.readAll().trimmed().toULongLong(&ok);
        return ok;
    };
    auto stat = [](const QString& p, const char* key) {     // a line of memory.stat
        QFile f(p);
        if (f.open(QIODevice::ReadOnly)) for (const QByteArray& l : f.readAll().split('\n')) {
            const QList<QByteArray> w = l.simplified().split(' ');
            if (w.size() == 2 && w[0] == key) return w[1].toULongLong();
        }
        return quint64(0);
    };
    for (const QByteArray& l : self.split('\n')) {          // "0::/path" (version 2), "9:memory:/path" (version 1)
        const qsizetype a = l.indexOf(':'), b = l.indexOf(':', a + 1);
        if (a < 0 || b < 0) continue;
        const QByteArray ctl = l.mid(a + 1, b - a - 1);
        const bool v2 = ctl.isEmpty();
        if (!v2 && !ctl.split(',').contains("memory")) continue;
        const QString base = v2 ? root : root + "/memory";
        QString p = QDir::cleanPath("/" + QFile::decodeName(l.mid(b + 1)));
        if (!QFileInfo::exists(base + p)) p = "/";           // a container that sees its own tree under its host's name
        for (;;) {                                          // every group above it holds too
            const QString d = p == "/" ? base : base + p;
            quint64 lim = 0, cur = 0;
            if (num(d + (v2 ? "/memory.max" : "/memory.limit_in_bytes"), lim) && lim && (!m.tot_ || lim < m.tot_)) {
                num(d + (v2 ? "/memory.current" : "/memory.usage_in_bytes"), cur);
                const quint64 idl = stat(d + "/memory.stat", v2 ? "inactive_file" : "total_inactive_file");   // cache it can drop, as MemAvailable counts it
                cur -= std::min(cur, idl);
                m.tot_ = lim;
                m.avl_ = m.avl_ ? std::min(m.avl_, lim - std::min(lim, cur)) : lim - std::min(lim, cur);
                if (!m.avl_) m.avl_ = 1;                     // none left is not "unknown"
                m.lim_ = true;
            }
            if (p == "/") break;
            p = p.left(std::max<qsizetype>(1, p.lastIndexOf('/')));
        }
    }
}

mem
memnow() {
    mem m;
#if defined(__linux__)
    QFile f(QStringLiteral("/proc/meminfo"));
    if (f.open(QIODevice::ReadOnly)) {
        const QList<QByteArray> ls = f.readAll().split('\n');
        for (const QByteArray& l : ls) {
            const bool a = l.startsWith("MemAvailable:"), t = l.startsWith("MemTotal:");
            if (!a && !t) continue;
            const QList<QByteArray> w = l.simplified().split(' ');
            if (w.size() >= 2) (a ? m.avl_ : m.tot_) = w[1].toULongLong() * 1024;
        }
    }
    QFile g(QStringLiteral("/proc/self/cgroup"));           // a container's limit, where there is one
    if (g.open(QIODevice::ReadOnly)) memcgr(QStringLiteral("/sys/fs/cgroup"), g.readAll(), m);
#elif defined(__APPLE__)
    uint64_t ms = 0; size_t sz = sizeof ms;
    if (::sysctlbyname("hw.memsize", &ms, &sz, nullptr, 0) == 0) m.tot_ = ms;
    vm_statistics64_data_t v{};
    mach_msg_type_number_t n = HOST_VM_INFO64_COUNT;
    vm_size_t pg = 0;
    const mach_port_t h = ::mach_host_self();
    if (::host_page_size(h, &pg) == KERN_SUCCESS && ::host_statistics64(h, HOST_VM_INFO64, reinterpret_cast<host_info64_t>(&v), &n) == KERN_SUCCESS)
        m.avl_ = (quint64(v.free_count) + quint64(v.external_page_count) + quint64(v.purgeable_count)) * quint64(pg);
    ::mach_port_deallocate(::mach_task_self(), h);
    int lv = 0; sz = sizeof lv;
    if (::sysctlbyname("kern.memorystatus_vm_pressure_level", &lv, &sz, nullptr, 0) == 0)
        m.prs_ = lv >= 4 ? 2 : lv == 2 ? 1 : 0;
#endif
    return m;
}

quint64& mempin() { static quint64 p = 0; return p; }

mem
memuse() {
    mem m;
    if (mempin()) { m.tot_ = m.avl_ = mempin(); return m; }
    m = memnow();
    if (!m.avl_) m.avl_ = quint64(4) << 30;
    if (!m.tot_) m.tot_ = std::max<quint64>(m.avl_, quint64(4) << 30);
    return m;
}

int
memrul(const mem& m, quint64 need) {
    if (m.tot_ < need) return 2;
    if (m.avl_ < need) return 1;
    return 0;
}

QByteArray
machid() {
#if defined(__APPLE__)
    uuid_t u{};
    const struct timespec w{5, 0};
    if (::gethostuuid(u, &w) == 0) {
        uuid_string_t s{};
        ::uuid_unparse_upper(u, s);
        return QByteArray(s);
    }
    return {};
#else
    for (const char* p : {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
        QFile f(QString::fromLatin1(p));
        if (f.open(QIODevice::ReadOnly)) { const QByteArray d = f.readAll().trimmed(); if (!d.isEmpty()) return d; }
    }
    return {};
#endif
}

QString
statedir() {
#if defined(__APPLE__)
    return QDir::homePath() + QStringLiteral("/Library/Application Support/StrataZip");
#else
    const QString x = qEnvironmentVariable("XDG_STATE_HOME");
    return (x.startsWith('/') ? x : QDir::homePath() + QStringLiteral("/.local/state")) + QStringLiteral("/stratazip");
#endif
}

QString
cachedir() {
#if defined(__APPLE__)
    return QDir::homePath() + QStringLiteral("/Library/Caches/StrataZip");
#else
    return QStandardPaths::writableLocation(QStandardPaths::GenericCacheLocation) + QStringLiteral("/stratazip");
#endif
}

int
cloud(const QByteArray& path) {
#if defined(__linux__)
    struct statfs f;
    if (::statfs(path.constData(), &f) != 0) return -1;
    switch (static_cast<unsigned long>(f.f_type)) {
    case 0x65735546UL:                                  // FUSE (rclone, s3fs, sshfs, gcsfuse, ...)
    case 0x6969UL:                                      // NFS
    case 0x517BUL: case 0xFE534D42UL: case 0xFF534D42UL:    // SMB, SMB2, CIFS
    case 0x00C36400UL:                                  // Ceph
    case 0x01021997UL:                                  // 9P
    case 0x5346414FUL:                                  // AFS
        return 1;
    default:
        return 0;
    }
#elif defined(__APPLE__)
    struct statfs f;
    if (::statfs(path.constData(), &f) != 0) return -1;
    struct stat s;
    if (::stat(path.constData(), &s) == 0) {
#ifdef SF_DATALESS
        if (s.st_flags & SF_DATALESS) return 3;
#else
        if (s.st_flags & 0x40000000u) return 3;         // SF_DATALESS (xnu's sys/stat.h)
#endif
    }
    if (!(f.f_flags & MNT_LOCAL)) return 1;
    const QString h = QDir::homePath(), p = QDir::cleanPath(QFile::decodeName(path));
    for (const QString& c : {h + QStringLiteral("/Library/CloudStorage/"), h + QStringLiteral("/Library/Mobile Documents/")})
        if (p.startsWith(c)) return 2;
    return 0;
#else
    (void)path;
    return 0;
#endif
}

bool hasdrv() {
#if defined(__linux__)
    return true;
#else
    return false;
#endif
}

bool hasinotify() {
#if defined(__linux__)
    return true;
#else
    return false;
#endif
}

const char* osname() {
#if defined(__linux__)
    return "Linux";
#elif defined(__APPLE__)
    return "macOS";
#else
    return "this system";
#endif
}

QString
eprmwhy(int err, const QByteArray& path) {
#if defined(__APPLE__)
    if (err == EPERM) {
        // a lock flag refuses with EPERM too, and no privacy setting changes it: the file, or the
        // nearest folder above it that exists, asked first
        for (QByteArray p = path; !p.isEmpty();) {
            struct stat s;
            if (::lstat(p.constData(), &s) == 0) {
                if (s.st_flags & (UF_IMMUTABLE | SF_IMMUTABLE | UF_APPEND | SF_APPEND))
                    return QStringLiteral("it is locked by its flags (chflags: uchg, schg or append-only), not by a privacy setting");
                break;
            }
            const int k = p.lastIndexOf('/');
            p = k > 0 ? p.left(k) : QByteArray();
        }
        return QStringLiteral("macOS's privacy settings refused access: allow your terminal in System Settings, Privacy & Security, Files and Folders (or Full Disk Access)");
    }
#else
    (void)err; (void)path;
#endif
    return {};
}

QString
errwhy(int err, const QByteArray& path) {
    QString m = QString::fromLocal8Bit(std::strerror(err));
    const QString w = eprmwhy(err, path);
    if (!w.isEmpty()) m += " (" + w + ")";
    return m;
}

QString
qtwhy(const QIODevice& d) {
    const auto* f = qobject_cast<const QFileDevice*>(&d);
    if (f && !f->isOpen() && odd(nam(*f))) return errwhy(errno, enc(nam(*f)));   // opn's: Qt never saw it
    const QString m = d.errorString();
    if (!f) return m;
    const QString w = eprmwhy(EPERM, QFile::encodeName(f->fileName()));
    if (!w.isEmpty() && m.contains(QString::fromLocal8Bit(std::strerror(EPERM)))) return m + " (" + w + ")";
    return m;
}

namespace {
bool exists(const QByteArray& a) { struct stat s; return ::lstat(a.constData(), &s) == 0; }
}

int
fldprb(const QByteArray& dir) {
    QByteArray r(8, '\0');
    if (!rnd(r.data(), size_t(r.size()))) return -1;
    const QByteArray b = dir + "/.stz-probe-" + r.toHex() + "-";
    const QByteArray a = b + "a", nf = b + "\xc3\xa9";          // "a", and "é" composed (U+00E9)
    int fd = ::open(a.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    ::close(fd);
    int bits = 0;
    if (exists(b + "A")) bits |= fldcas;              // by existence alone: FUSE gives a name its own inode number
    if (exists(b + "a.")) bits |= fldtrd;
    fd = ::open(nf.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {                                       // a folder that cannot hold the name says nothing of forms
        ::close(fd);
        if (exists(b + "e\xcc\x81")) bits |= fldnfm;    // "é" decomposed (e, U+0301)
        ::unlink(nf.constData());
    }
    ::unlink(a.constData());
    return bits;
}

QString
fldtxt(int bits) {
    QStringList l;
    if (bits & fldcas) l << QStringLiteral("case");
    if (bits & fldnfm) l << QStringLiteral("Unicode form");
    if (bits & fldtrd) l << QStringLiteral("trailing dots");
    if (l.isEmpty()) return QStringLiteral("nothing");
    const QString last = l.takeLast();
    return "ignores " + (l.isEmpty() ? last : l.join(", ") + " and " + last);
}

QByteArray
qrnget(const QByteArray& path) {
#if defined(__APPLE__)
    char b[1024];
    const ssize_t n = ::getxattr(path.constData(), "com.apple.quarantine", b, sizeof b, 0, 0);
    if (n > 0) return QByteArray(b, qsizetype(n));
#else
    (void)path;
#endif
    return {};
}

bool
qrnput(const QByteArray& path, const QByteArray& v) {
#if defined(__APPLE__)
    return v.isEmpty() || ::setxattr(path.constData(), "com.apple.quarantine", v.constData(), size_t(v.size()), 0, XATTR_NOFOLLOW) == 0;
#else
    (void)path;
    return v.isEmpty();
#endif
}

} // namespace plt
} // namespace stratazip
