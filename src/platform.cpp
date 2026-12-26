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
#include <QStandardPaths>
#include <QStringList>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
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
    const QString m = d.errorString();
    const auto* f = qobject_cast<const QFileDevice*>(&d);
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
