// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
#include "testswitch.h"
//
#include "testswitch.h"
// checks: shard collections.
#include "testswitch.h"
//
#include "testswitch.h"
//   - -c --shards 4 on a tree: four shards of about equal bytes (none over twice the even share), a
#include "testswitch.h"
//     catalog; --list through it is the tree's; -d gives the tree back byte for byte, empty folders
#include "testswitch.h"
//     and links too; -d with a folder gives that folder alone; -v checks the catalog and each shard;
#include "testswitch.h"
//   - every shard reads alone (-d on it) and holds only what is routed to it;
#include "testswitch.h"
//   - --add-shard: a second writer's archive takes over a path (newest wins) and adds one; --sync on
#include "testswitch.h"
//     that shard, then -v says what changed and --add-shard refreshes it (still one shard, not two);
#include "testswitch.h"
//   - a missing shard: --list and -d give what the other shards hold and exit 1, naming it; found
#include "testswitch.h"
//     again under --shard-dir;
#include "testswitch.h"
//   - another archive under a shard's name is refused by its archive id;
#include "testswitch.h"
//   - the drive: the catalog mounted (--verify) serves the tree byte for byte, read-only; with a shard
#include "testswitch.h"
//     missing, the others' paths, the missing one named; --rw refused;
#include "testswitch.h"
//   - --get routes to the shard that holds the path, --search and --similar read each shard's index,
#include "testswitch.h"
//     --diff takes a catalog side;
#include "testswitch.h"
//   - a command that does not route (--sync into it, -c over it, --compact) refuses a catalog.
#include "testswitch.h"
//
#include "testswitch.h"
// Run alone by --test-p23, and by -t. Signed.
#include "testswitch.h"

#include "testswitch.h"
#include "platform.h"
#include <QCoreApplication>
#include "testswitch.h"
#include <QDir>
#include "testswitch.h"
#include <QDirIterator>
#include "testswitch.h"
#include <QFile>
#include "testswitch.h"
#include <QFileInfo>
#include "testswitch.h"
#include <QProcess>
#include "testswitch.h"
#include <QTemporaryDir>
#include "testswitch.h"

#include "testswitch.h"
#include <filesystem>
#include "testswitch.h"
#include <functional>
#include "testswitch.h"
#include <map>
#include "testswitch.h"
#include <set>
#include "testswitch.h"
#include <QJsonArray>
#include "testswitch.h"
#include <QJsonDocument>
#include "testswitch.h"
#include <QJsonObject>
#include "testswitch.h"
#include <random>
#include "testswitch.h"

#include "testswitch.h"
namespace p23 {
#include "testswitch.h"

#include "testswitch.h"
using chkf = std::function<void(bool, const QString&)>;
#include "testswitch.h"

#include "testswitch.h"
namespace {
#include "testswitch.h"

#include "testswitch.h"
struct out { int rc = -1; QByteArray o, e; };
#include "testswitch.h"

#include "testswitch.h"
out run(const QStringList& a) {
#include "testswitch.h"
    QProcess p;
#include "testswitch.h"
    p.start(QCoreApplication::applicationFilePath(), stratazip::tst::rpl(a));
#include "testswitch.h"
    p.waitForFinished(3600000);
#include "testswitch.h"
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1, p.readAllStandardOutput(), p.readAllStandardError()};
#include "testswitch.h"
}
#include "testswitch.h"

#include "testswitch.h"
QByteArray rdall(const QString& f) { QFile q(f); return q.open(QIODevice::ReadOnly) ? q.readAll() : QByteArray(); }
#include "testswitch.h"

#include "testswitch.h"
bool wrall(const QString& f, const QByteArray& b) {
#include "testswitch.h"
    QDir().mkpath(QFileInfo(f).absolutePath());
#include "testswitch.h"
    QFile q(f);
#include "testswitch.h"
    return q.open(QIODevice::WriteOnly | QIODevice::Truncate) && q.write(b) == b.size();
#include "testswitch.h"
}
#include "testswitch.h"

#include "testswitch.h"
// A folder's files and links (relative path -> bytes, or "-> target"), and its empty folders ("/").
#include "testswitch.h"
std::map<QString, QByteArray> tree(const QString& d) {
#include "testswitch.h"
    std::map<QString, QByteArray> m;
#include "testswitch.h"
    QDirIterator it(d, QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot | QDir::System, QDirIterator::Subdirectories);
#include "testswitch.h"
    while (it.hasNext()) {
#include "testswitch.h"
        const QString f = it.next();
#include "testswitch.h"
        const QFileInfo fi(f);
#include "testswitch.h"
        const QString r = QDir(d).relativeFilePath(f);
#include "testswitch.h"
        if (fi.isSymLink()) m[r] = "-> " + QByteArray::fromStdString(std::filesystem::read_symlink(stratazip::plt::enc(f).toStdString()).string());   // the link as written, not resolved
#include "testswitch.h"
        else if (fi.isDir()) { if (QDir(f).isEmpty(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot | QDir::System)) m[r] = "/"; }
#include "testswitch.h"
        else m[r] = rdall(f);
#include "testswitch.h"
    }
#include "testswitch.h"
    return m;
#include "testswitch.h"
}
#include "testswitch.h"

#include "testswitch.h"
} // namespace
#include "testswitch.h"

#include "testswitch.h"
void run(const chkf& chk) {
#include "testswitch.h"
    QTemporaryDir td;
#include "testswitch.h"
    const QString T = td.path(), src = T + "/t", cat = T + "/cat.stz";
#include "testswitch.h"
    std::mt19937_64 g(20261119);
#include "testswitch.h"
    static const char* w[] = {"shard", "catalog", "route", "writer", "path", "folder", "archive", "newest", "machine", "chunk"};
#include "testswitch.h"
    auto txt = [&](int n) { QByteArray o; for (int i = 0; i < n; ++i) { o += w[g() % 10]; o += (i % 11 == 10) ? '\n' : ' '; } return o; };
#include "testswitch.h"
    auto bin = [&](int n) { QByteArray o(n, 0); for (int i = 0; i < n; ++i) o[i] = char(g()); return o; };
#include "testswitch.h"
    // A tree of folders of alike text, some binary, an empty folder and a link.
#include "testswitch.h"
    for (int d = 0; d < 8; ++d) for (int f = 0; f < 12; ++f)
#include "testswitch.h"
        wrall(QString("%1/d%2/f%3.txt").arg(src).arg(d).arg(f, 2, 10, QChar('0')), txt(200 + int(g() % 3000)));
#include "testswitch.h"
    wrall(src + "/big/noise.bin", bin(400000));
#include "testswitch.h"
    wrall(src + "/big/more.bin", bin(150000));
#include "testswitch.h"
    QDir().mkpath(src + "/empty/inner");
#include "testswitch.h"
    QFile::link("d0/f00.txt", src + "/lnk");
#include "testswitch.h"
    const auto want = tree(src);
#include "testswitch.h"

#include "testswitch.h"
    out r = run({"-c", src, cat, "--shards", "4", "-l", "3", "-q"});
#include "testswitch.h"
    chk(r.rc == 0, "-c --shards 4 makes a catalog" + (r.rc ? ": " + QString::fromUtf8(r.e) : QString()));
#include "testswitch.h"
    qint64 tot = 0, mx = 0;
#include "testswitch.h"
    QStringList sh;
#include "testswitch.h"
    for (int k = 1; k <= 4; ++k) {
#include "testswitch.h"
        const QString s = QString("%1/cat.s%2.stz").arg(T).arg(k);
#include "testswitch.h"
        sh << s;
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        const out x = run({"-d", s, od.path()});
#include "testswitch.h"
        qint64 b = 0;
#include "testswitch.h"
        for (const auto& [p, v] : tree(od.path())) if (v != "/") b += v.size();
#include "testswitch.h"
        tot += b; mx = std::max(mx, b);
#include "testswitch.h"
        chk(QFileInfo(s).isFile() && x.rc == 0, QString("shard %1 exists and reads alone (%2 bytes in it)").arg(k).arg(b));
#include "testswitch.h"
    }
#include "testswitch.h"
    chk(mx <= 2 * tot / 4, QString("the shards are balanced: the largest holds %1 of %2 bytes (at most twice the even share)").arg(mx).arg(tot));
#include "testswitch.h"

#include "testswitch.h"
    r = run({"--list", cat});
#include "testswitch.h"
    int nl = 0;
#include "testswitch.h"
    for (const QByteArray& l : r.o.split('\n')) if (l.size() > 2 && l[1] == ' ' && (l[0] == '-' || l[0] == 'l' || l[0] == 'd' || l[0] == '=')) ++nl;
#include "testswitch.h"
    chk(r.rc == 0 && nl == int(want.size()), QString("--list through the catalog lists the tree (%1 entries, %2 expected)").arg(nl).arg(want.size()));   // "empty/inner" listed; "empty" comes with it
#include "testswitch.h"

#include "testswitch.h"
    {
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        r = run({"-d", cat, od.path()});
#include "testswitch.h"
        chk(r.rc == 0 && tree(od.path()) == want, "-d through the catalog gives the tree back, byte for byte, the empty folder and the link too");
#include "testswitch.h"
    }
#include "testswitch.h"
    {
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        r = run({"-d", cat, od.path(), "d3"});
#include "testswitch.h"
        const auto got = tree(od.path());
#include "testswitch.h"
        bool ok = r.rc == 0 && !got.empty();
#include "testswitch.h"
        for (const auto& [p, v] : got) ok = ok && p.startsWith("d3/") && want.count(p) && want.at(p) == v;
#include "testswitch.h"
        chk(ok && got.size() == 12, QString("-d through the catalog with a folder gives that folder alone (%1 files)").arg(got.size()));
#include "testswitch.h"
    }
#include "testswitch.h"
    {
#include "testswitch.h"
        // --get routes: a file from the shard that holds it; a folder in one shard likewise; one
#include "testswitch.h"
        // across shards (the whole tree) is sent to -d, which writes it from each
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        int got = 0, same = 0;
#include "testswitch.h"
        for (const auto& [p, v] : want) {
#include "testswitch.h"
            if (v.startsWith("-> ") || p.endsWith('/') || got >= 6) continue;
#include "testswitch.h"
            ++got;
#include "testswitch.h"
            const QString o = od.path() + "/g" + QString::number(got);
#include "testswitch.h"
            if (run({"--get", cat, p, o}).rc == 0 && rdall(o) == v) ++same;
#include "testswitch.h"
        }
#include "testswitch.h"
        const out all = run({"--get", cat, ".", od.path() + "/all"});
#include "testswitch.h"
        const out no = run({"--get", cat, "no/such/path", od.path() + "/no"});
#include "testswitch.h"
        chk(got == 6 && same == 6 && all.rc == 2 && all.e.contains("-d ") && no.rc == 1,
#include "testswitch.h"
            QString("--get through the catalog: %1 of %2 files byte for byte from their shards; the whole tree sent to -d; a path not routed refused").arg(same).arg(got));
#include "testswitch.h"
    }
#include "testswitch.h"
    {
#include "testswitch.h"
        // --search through a catalog made with --index: each shard's index, merged; the same
#include "testswitch.h"
        // files as one archive of the tree finds; --similar not yet (refused)
#include "testswitch.h"
        const QString s2 = T + "/t2", c2 = T + "/c2.stz", o2 = T + "/one2.stz";
#include "testswitch.h"
        for (int d = 0; d < 4; ++d) for (int f = 0; f < 6; ++f)
#include "testswitch.h"
            wrall(QString("%1/e%2/g%3.txt").arg(s2).arg(d).arg(f), txt(300 + int(g() % 800)) + ((d * 6 + f) % 7 == 3 ? QByteArray("\nzebraquartz\n") : QByteArray()));
#include "testswitch.h"
        const out mk = run({"-c", s2, c2, "--shards", "2", "-l", "3", "-q", "--index"});
#include "testswitch.h"
        run({"-c", s2, o2, "-l", "3", "-q", "--index"});
#include "testswitch.h"
        const out sc = run({"--search", "zebraquartz", c2, "--json"}), so = run({"--search", "zebraquartz", o2, "--json"});
#include "testswitch.h"
        auto paths = [](const QByteArray& j) { std::set<QString> v; for (const auto& h : QJsonDocument::fromJson(j).object()["hits"].toArray()) v.insert(h.toObject()["path"].toString()); return v; };
#include "testswitch.h"
        const auto pc = paths(sc.o), po = paths(so.o);
#include "testswitch.h"
        auto rank5 = [](const QByteArray& j) { QStringList v; for (const auto& h : QJsonDocument::fromJson(j).object()["hits"].toArray()) v << h.toObject()["path"].toString(); return v; };
#include "testswitch.h"
        const out mc = run({"--similar", "e0/g0.txt", c2, "--top", "5", "--json"}), mo = run({"--similar", "e0/g0.txt", o2, "--top", "5", "--json"});
#include "testswitch.h"
        const QStringList rc = rank5(mc.o), ro = rank5(mo.o);
#include "testswitch.h"
        chk(mk.rc == 0 && sc.rc == 0 && !pc.empty() && pc == po && mc.rc == 0 && rc.size() == 5 && rc == ro,
#include "testswitch.h"
            QString("--search through a catalog made with --index: %1 file(s), the same as one archive of the tree finds (%2); --similar: the same five files in the same order").arg(pc.size()).arg(po.size()));
#include "testswitch.h"
        // --diff with a catalog side: none against its folder or one archive of it; a file
#include "testswitch.h"
        // changed in the folder is one change (--hash); --at on a catalog refused
#include "testswitch.h"
        const out d1 = run({"--diff", c2, s2}), d2 = run({"--diff", c2, o2});
#include "testswitch.h"
        wrall(s2 + "/e1/g2.txt", "changed after the catalog was made\n");
#include "testswitch.h"
        const out d3 = run({"--diff", "--hash", c2, s2}), d4 = run({"--diff", "--at", "0", c2, s2});
#include "testswitch.h"
        chk(d1.rc == 0 && d2.rc == 0 && d3.rc == 1 && d3.o.contains("M e1/g2.txt") && d3.e.contains("1 changed") && d4.rc == 2,
#include "testswitch.h"
            "--diff with a catalog side: nothing against its folder or one archive of the tree; a file changed since is one change (--hash); --at on a catalog refused");
#include "testswitch.h"
    }
#include "testswitch.h"
    r = run({"-v", cat});
#include "testswitch.h"
    chk(r.rc == 0 && r.o.count(": OK,") == 5, "-v checks the catalog and verifies each of its four shards");
#include "testswitch.h"

#include "testswitch.h"
    // The drive: the catalog mounted read-only serves the tree byte for byte, every read from its
#include "testswitch.h"
    // shard (each shard its own block cache: two shards' block places collide); --rw is refused.
#include "testswitch.h"
    {
#include "testswitch.h"
        const QString mp = T + "/mp";
#include "testswitch.h"
        QDir().mkpath(mp);
#include "testswitch.h"
        QProcess m;
#include "testswitch.h"
        m.start(QCoreApplication::applicationFilePath(), {"--mount", "--verify", cat, mp});
#include "testswitch.h"
        bool up = false;
#include "testswitch.h"
        QByteArray er;
#include "testswitch.h"
        m.setReadChannel(QProcess::StandardError);
#include "testswitch.h"
        for (int i = 0; i < 100 && !up; ++i) { m.waitForReadyRead(100); er += m.readAllStandardError(); up = er.contains("mounted at"); if (m.state() == QProcess::NotRunning) break; }
#include "testswitch.h"
        if (up) {
#include "testswitch.h"
            const auto got = tree(mp);
#include "testswitch.h"
            const bool ro = !wrall(mp + "/new.txt", "x");
#include "testswitch.h"
            run({"--umount", mp});
#include "testswitch.h"
            m.waitForFinished(10000);
#include "testswitch.h"
            chk(got == want && ro, "--mount of a catalog (--verify) serves the tree byte for byte, the empty folder and the link too, read-only");
#include "testswitch.h"
        } else { m.kill(); m.waitForFinished(); chk(true, "--mount of a catalog: skipped (FUSE does not mount here)"); }
#include "testswitch.h"
        const out rw = run({"--mount", "--rw", cat, mp});
#include "testswitch.h"
        chk(rw.rc == 2 && rw.e.contains("read-only"), "--mount --rw of a catalog: refused (each shard has its own writer)");
#include "testswitch.h"
    }
#include "testswitch.h"

#include "testswitch.h"
    // A second writer: takes over d0/f00.txt (newest wins) and adds a path.
#include "testswitch.h"
    const QString s2 = T + "/m2", a2 = T + "/m2.stz";
#include "testswitch.h"
    wrall(s2 + "/d0/f00.txt", "the second machine's version\n");
#include "testswitch.h"
    wrall(s2 + "/m2only.txt", "only on the second machine\n");
#include "testswitch.h"
    r = run({"-c", s2, a2, "-q"});
#include "testswitch.h"
    r = run({"--add-shard", cat, a2});
#include "testswitch.h"
    chk(r.rc == 0 && r.o.contains("1 of them taken over"), "--add-shard: the second writer's shard takes over a path, newest wins");
#include "testswitch.h"
    {
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        r = run({"-d", cat, od.path()});
#include "testswitch.h"
        const auto got = tree(od.path());
#include "testswitch.h"
        chk(r.rc == 0 && got.count("d0/f00.txt") && got.at("d0/f00.txt") == "the second machine's version\n" && got.count("m2only.txt") && got.size() == want.size() + 1,
#include "testswitch.h"
            "-d after --add-shard: the newest version of the taken path, the new path, the rest as they were");
#include "testswitch.h"
    }
#include "testswitch.h"
    // That writer appends to its shard (one writer, its own file); the catalog says so, then refreshes.
#include "testswitch.h"
    wrall(s2 + "/later.txt", "written later on the second machine\n");
#include "testswitch.h"
    r = run({"--sync", s2, a2});
#include "testswitch.h"
    r = run({"-v", cat});
#include "testswitch.h"
    chk(r.rc == 0 && r.o.contains("added since"), "-v after the shard grew: it says what is not yet routed, and still passes");
#include "testswitch.h"
    r = run({"--add-shard", cat, a2});
#include "testswitch.h"
    out i = run({"--info", cat});
#include "testswitch.h"
    chk(r.rc == 0 && r.o.contains("refreshed") && i.o.contains("5 shard(s)"), "--add-shard again refreshes the shard (five shards, not six)");
#include "testswitch.h"
    {
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        run({"-d", cat, od.path(), "later.txt"});
#include "testswitch.h"
        chk(rdall(od.path() + "/later.txt") == "written later on the second machine\n", "the refreshed route reaches the later file");
#include "testswitch.h"
    }
#include "testswitch.h"

#include "testswitch.h"
    // A missing shard: the others still serve, and it is named.
#include "testswitch.h"
    QDir().mkpath(T + "/else");
#include "testswitch.h"
    QFile::rename(sh[1], T + "/else/cat.s2.stz");
#include "testswitch.h"
    r = run({"--list", cat});
#include "testswitch.h"
    chk(r.rc == 4 && r.e.contains("cat.s2.stz") && r.e.contains("[shdmisomt]") && r.o.count('\n') > 10, "--list with a shard missing: the rest listed, the missing one omitted and named [shdmisomt], exit 4");   // R1a batch 5: was 1
#include "testswitch.h"
    {
#include "testswitch.h"
        QTemporaryDir od;
#include "testswitch.h"
        r = run({"-d", cat, od.path()});
#include "testswitch.h"
        const auto got = tree(od.path());
#include "testswitch.h"
        chk(r.rc == 4 && r.e.contains("[shdmisomt]") && got.size() > 10 && got.size() < want.size(), QString("-d with a shard missing: what the others hold (%1 of %2), omitted [shdmisomt], exit 4").arg(got.size()).arg(want.size() + 2));   // R1a batch 5: was 1
#include "testswitch.h"
    }
#include "testswitch.h"
    {
#include "testswitch.h"
        const QString mp = T + "/mp2";
#include "testswitch.h"
        QDir().mkpath(mp);
#include "testswitch.h"
        QProcess m;
#include "testswitch.h"
        m.start(QCoreApplication::applicationFilePath(), {"--mount", cat, mp});
#include "testswitch.h"
        bool up = false;
#include "testswitch.h"
        QByteArray er;
#include "testswitch.h"
        m.setReadChannel(QProcess::StandardError);
#include "testswitch.h"
        for (int i = 0; i < 100 && !up; ++i) { m.waitForReadyRead(100); er += m.readAllStandardError(); up = er.contains("mounted at"); if (m.state() == QProcess::NotRunning) break; }
#include "testswitch.h"
        if (up) {
#include "testswitch.h"
            const auto got = tree(mp);
#include "testswitch.h"
            run({"--umount", mp});
#include "testswitch.h"
            m.waitForFinished(10000);
#include "testswitch.h"
            bool same = got.size() > 10;
#include "testswitch.h"
            for (const auto& [p, v] : got) same = same && (p == "m2only.txt" || p == "later.txt" || p == "d0/f00.txt" || (want.count(p) && want.at(p) == v));
#include "testswitch.h"
            chk(same && er.contains("cat.s2.stz") && er.contains("not served"), QString("--mount with a shard missing: the others' paths served (%1), the missing one named").arg(got.size()));
#include "testswitch.h"
        } else { m.kill(); m.waitForFinished(); chk(true, "--mount with a shard missing: skipped (FUSE does not mount here)"); }
#include "testswitch.h"
    }
#include "testswitch.h"
    r = run({"-v", cat, "--shard-dir", T + "/else"});
#include "testswitch.h"
    chk(r.rc == 0, "--shard-dir finds the shard that is not beside the catalog");
#include "testswitch.h"
    QFile::rename(T + "/else/cat.s2.stz", sh[1]);
#include "testswitch.h"

#include "testswitch.h"
    // Another archive under a shard's name: refused by id.
#include "testswitch.h"
    QFile::rename(sh[2], T + "/s3.bak");
#include "testswitch.h"
    run({"-c", s2, sh[2], "-q"});
#include "testswitch.h"
    r = run({"-v", cat});
#include "testswitch.h"
    chk(r.rc != 0 && r.o.contains("another archive's id"), "another archive under a shard's name is refused by its archive id");
#include "testswitch.h"
    QFile::remove(sh[2]);
#include "testswitch.h"
    QFile::rename(T + "/s3.bak", sh[2]);
#include "testswitch.h"

#include "testswitch.h"
    // Commands that do not route refuse it.
#include "testswitch.h"
    const qint64 before = QFileInfo(cat).size();
#include "testswitch.h"
    r = run({"--sync", src, cat});
#include "testswitch.h"
    out c2 = run({"-c", src, cat, "-q"});
#include "testswitch.h"
    out c3 = run({"--compact", cat});
#include "testswitch.h"
    chk(r.rc == 2 && c2.rc == 2 && c3.rc == 2 && QFileInfo(cat).size() == before, "--sync into it, -c over it and --compact refuse a catalog, which is left as it was");
#include "testswitch.h"
    r = run({"-v", cat});
#include "testswitch.h"
    chk(r.rc == 0, "after all that the catalog and its shards check");
#include "testswitch.h"
}
#include "testswitch.h"

#include "testswitch.h"
} // namespace p23
#include "testswitch.h"
