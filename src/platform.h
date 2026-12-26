// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// platform.h - StrataZip 1.3, M1a: the platform, one file.
//
// Everything StrataZip asks of the operating system that Linux and macOS answer differently is
// asked here, and only here: a file's times and a folder's identity, the durable sync, random
// bytes, memory, the machine's identity, where state and caches live, and whether a path is in
// a second machine. Linux's answers are the ones every earlier version gave; a Mac's are read from
// Apple's own headers (xnu, Libc). Another system gets the plain POSIX answer, or none.
//
// The drive (--mount) is not here: it speaks Linux's FUSE protocol and is built on Linux alone
// (hasdrv()). --watch asks the kernel on Linux (inotify) and polls elsewhere (hasinotify()).

#ifndef STRATAZIP_PLATFORM_H
#define STRATAZIP_PLATFORM_H

#include <QByteArray>
#include <QIODevice>
#include <QString>
#include <QtGlobal>

#include <cstddef>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

namespace stratazip {
namespace plt {

// ---- times ----
// A file's modification and access times as struct stat holds them (st_mtim on Linux,
// st_mtimespec on a Mac), and in nanoseconds since 1970.
#if defined(__APPLE__)
inline struct timespec  mtims(const struct stat& s) { return s.st_mtimespec; }
inline struct timespec  atims(const struct stat& s) { return s.st_atimespec; }
inline struct timespec  ctims(const struct stat& s) { return s.st_ctimespec; }
#else
inline struct timespec  mtims(const struct stat& s) { return s.st_mtim; }
inline struct timespec  atims(const struct stat& s) { return s.st_atim; }
inline struct timespec  ctims(const struct stat& s) { return s.st_ctim; }
#endif
inline qint64           mtimns(const struct stat& s) { const struct timespec t = mtims(s); return qint64(t.tv_sec) * 1000000000 + t.tv_nsec; }
// R1c: when it last changed in any way: no program can set it.
inline qint64           ctimns(const struct stat& s) { const struct timespec t = ctims(s); return qint64(t.tv_sec) * 1000000000 + t.tv_nsec; }

// A folder's identity: its inode, device and birth time (0 where the file system keeps none).
// statx on Linux; stat's st_birthtimespec on a Mac.
bool                    dirid(const QByteArray& path, quint64& ino, quint64& dev, qint64& btm);

// A device number's two halves, for messages.
unsigned                devmaj(quint64 d);
unsigned                devmin(quint64 d);

// ---- the durable sync ----
// A file's data (and what is needed to read it back) on the medium before this returns.
// Linux: fdatasync. A Mac: fcntl(F_FULLFSYNC), which asks the drive to empty its cache; its own
// fsync does not ("fsync + ask the drive to flush to the media", xnu's fcntl.h). Where a file
// system refuses F_FULLFSYNC (some network and FAT volumes), fsync. Never weaker than Linux.
bool                    syncfd(int fd);
// R1b-2: whether one flush (synctree) puts a whole tree written under dir on the disk: known of the file system, by its
// kind, not assumed. ecryptfs has no flush of its own, so its syncfs stops above the disk; FUSE's and a network's may.
bool                    treesyn(const QByteArray& dir);
bool                    synctree(const QByteArray& dir);

// ---- random bytes ----
// From the kernel: getrandom on Linux, getentropy on a Mac (256 bytes a call). False if none.
bool                    rnd(void* out, size_t len);

// ---- memory ----
struct mem {
    quint64             tot_        = 0;        // the machine's whole memory (bytes); 0 unknown
    quint64             avl_        = 0;        // available now without taking it from anyone (bytes); 0 unknown
    int                 prs_        = 0;        // the system's pressure: 0 normal (or unknown), 1 warning, 2 critical
    bool                lim_        = false;    // both are a container's (a cgroup's limit, less than the machine has)
};
// Linux: MemTotal and MemAvailable (free memory and the cache that can be dropped). A Mac:
// hw.memsize; host_statistics64's free (which counts the speculative pages), file-backed
// (external) and purgeable pages, the nearest thing to MemAvailable; and
// kern.memorystatus_vm_pressure_level (1 normal, 2 warning, 4 critical), readable by any
// process on macOS. On Linux a container's limit counts as the whole, where it is the smaller: past it the
// system stops the program, however much the machine has free.
mem                     memnow();
// That limit, into m: root is the cgroup tree (/sys/fs/cgroup), self what /proc/self/cgroup says. Version 2
// and version 1; the process's group and every one above it.
void                    memcgr(const QString& root, const QByteArray& self, mem& m);
// --memory=N: the budget pinned, for the encoder and the reader alike (bytes; 0: not pinned).
// When pinned it is both the whole and what is available, and the pressure is not read.
quint64&                mempin();
// What the memory decisions read: the pin when set, else memnow(); a figure the system does
// not give is 4 GiB (as every earlier version assumed).
mem                     memuse();

// The memory rule for a reader that needs need bytes: 2 refuse (the whole machine cannot hold
// it), 1 warn (it can, but not with what is free now), 0 go on.
int                     memrul(const mem& m, quint64 need);

// ---- this machine ----
// Its identity, as text: /etc/machine-id (else D-Bus's) on Linux; the platform UUID on a Mac
// (gethostuuid, upper case with hyphens: the IOPlatformUUID that ioreg and System Information
// show). Empty when there is none; each caller keeps its own fallback.
QByteArray              machid();

// Where StrataZip keeps its state and its caches. Linux: $XDG_STATE_HOME/stratazip (else
// ~/.local/state/stratazip) and the cache location's stratazip (~/.cache/stratazip). A Mac:
// ~/Library/Application Support/StrataZip and ~/Library/Caches/StrataZip. Not made here.
QString                 statedir();
QString                 cachedir();

// ---- is it in a second machine ----
// 0 local; 1 a network or user-space file system (NFS, SMB, FUSE, ...; on a Mac anything not
// MNT_LOCAL); 2 a cloud folder that is not a mount (a Mac's ~/Library/CloudStorage, which
// Dropbox, OneDrive and Google Drive use under File Provider, and iCloud Drive's
// ~/Library/Mobile Documents); 3 a file whose data is not on this machine (a Mac's
// SF_DATALESS: opening it downloads it). -1 when the path cannot be read.
int                     cloud(const QByteArray& path);

// ---- what this build has ----
bool                    hasdrv();               // --mount (Linux)
bool                    hasinotify();           // --watch told by the kernel; else it polls
const char*             osname();               // "Linux", "macOS", or "this system"

// A refusal of access, named: on a Mac an open refused with EPERM where the permissions allow
// it is macOS's privacy settings (TCC), unless the file (path, when given) carries a lock flag
// (chflags uchg, schg, uappnd, sappnd), which is named instead. Empty when err is not that.
QString                 eprmwhy(int err, const QByteArray& path = QByteArray());
// errno's text for a failed call on path, with eprmwhy's reason after it when there is one: the
// one place a message about a refused file is made (M1a-2).
QString                 errwhy(int err, const QByteArray& path = QByteArray());
// The same for a message Qt made of a refused open (its errorString, which is errno's text): the
// reason added when the refusal was EPERM; the file's name is f's (f's text alone if it is no file).
QString                 qtwhy(const QIODevice& f);

// ---- names a folder treats as one (M1a-2; 22.127, the names) ----
// What a folder's file system folds together, asked of the folder itself by a probe: a file made
// under a private name (.stz-probe-...), then looked up by its other spellings, then removed.
// Bits: fldcas, a name in another case (APFS by default, FAT, exFAT, SMB, ext4's casefold);
// fldnfm, Unicode's composed and decomposed forms of a name (APFS, HFS+); fldtrd, a name with its
// trailing dot dropped (FAT, exFAT on Linux). 0: none (Linux's own file systems, as a rule); -1:
// the folder could not be asked (it cannot be written).
const int               fldcas      = 1, fldnfm = 2, fldtrd = 4, fldall = 7;
int                     fldprb(const QByteArray& dir);
// The text for those bits, for messages: "ignores case, Unicode form and trailing dots".
QString                 fldtxt(int bits);

// ---- the quarantine of a downloaded file (a Mac; M1a-2, 22.127's third pass) ----
// The com.apple.quarantine attribute of path, unchanged; empty where there is none, or off a Mac.
// Gatekeeper checks only files that carry it, so whatever comes out of a quarantined archive is
// given it, as Archive Utility does.
QByteArray              qrnget(const QByteArray& path);
// It put on path (a link's own, never its target's). False where it could not be.
bool                    qrnput(const QByteArray& path, const QByteArray& v);

} // namespace plt
} // namespace stratazip

#endif
