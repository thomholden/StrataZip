// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// checks (bar; decision 1): the cell
// matrix. Each rule (carry, drop, keep-out, must-read), in each place (the properties, a base's file
// lists, a journal header, the base's cell record, a journal entry's cell record, a sync record, an
// attic room), through each writer (an append, a compaction, a repair, --from, --salvage), does what
// its rule says, and every reader refuses a must-read cell at its scope, naming it. The cells are a
// later version's, planted by the test hook STRATAZIP_CELLS (the test feature, 63: tags 380 to 383), so this
// build meets them as unknown, as 1.3 will meet 1.4's. Run alone by --test-q1, and by -t. Signed
//

#include "stratazip.h"
#include "sha256.h"

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QProcessEnvironment>
#include <QTemporaryDir>

#include <functional>
#include <map>

namespace q01 {

using Z = stratazip::Archiver;
using chkf = std::function<void(bool, const QString&)>;

struct out { int rc = -1; QByteArray o, e; QByteArray all() const { return o + e; } };

out
run(const QStringList& a, const QStringList& env = {}) {
    QProcess p;
    QProcessEnvironment e = QProcessEnvironment::systemEnvironment();
    e.remove("STRATAZIP_CELLS");
    for (const QString& v : env) e.insert(v.section('=', 0, 0), v.section('=', 1));
    p.setProcessEnvironment(e);
    p.start(QCoreApplication::applicationFilePath(), stratazip::tst::rpl(a));
    p.waitForFinished(600000);
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1, p.readAllStandardOutput(), p.readAllStandardError()};
}

QByteArray rdall(const QString& f) { QFile q(f); return q.open(QIODevice::ReadOnly) ? q.readAll() : QByteArray(); }
bool wrall(const QString& f, const QByteArray& b) { QFile q(f); return q.open(QIODevice::WriteOnly | QIODevice::Truncate) && q.write(b) == b.size(); }

// A folder's files, path -> bytes.
std::map<QString, QByteArray>
files(const QString& d) {
    std::map<QString, QByteArray> m;
    QDirIterator it(d, QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
    while (it.hasNext()) { const QString f = it.next(); m[QDir(d).relativeFilePath(f)] = rdall(f); }
    return m;
}

void
mktree(const QString& d, int seed) {
    QDir().mkpath(d + "/sub");
    for (int i = 0; i < 4; ++i) {
        QByteArray b;
        for (int k = 0; k < 300 + 200 * i; ++k) b += QByteArray::number((k * 7919 + seed * 31 + i) % 1000) + (k % 13 ? ' ' : '\n');
        wrall(d + (i % 2 ? "/sub/f" : "/f") + QString::number(i) + ".txt", b);
    }
}

QByteArray info(const QString& a) { return run({"--info", a}).all(); }

// What a place's cell looks like in --info (as this build shows a later version's cells), for the
// test feature under rule r.
QByteArray
seen(const QString& plc, int r) {
    static const char* const rn[4] = {"carry", "drop", "keep-out", "must-read"};
    const QByteArray t = "tag " + QByteArray::number(380 + r) + ", " + rn[r];
    if (plc == "prp") return "the properties: " + t;
    if (plc == "recb") return "the base's cell record: " + t;
    if (plc == "rece") return "journal entries' cell records: " + t;
    if (plc == "lst" || plc == "jrn") return "members: " + t;
    if (plc == "snc") return "fields of a later version: " + t;
    return QByteArray("the room .stz-tst/: feature 63, ") + rn[r];
}

void
run(const chkf& chk) {
    QTemporaryDir td;
    const QString t = td.path();
    static const char rc[4] = {'c', 'd', 'k', 'r'};
    static const char* const rname[4] = {"carry", "drop", "keep-out", "must-read"};
    const QStringList places = {"prp", "lst", "recb", "jrn", "rece", "snc", "rom"};
    int cells = 0, held = 0;
    for (const QString& plc : places) {
        for (int r = 0; r < 4; ++r) {
            const QString k = QString("%1-%2").arg(plc).arg(rc[r]), d = t + "/" + k, a = t + "/" + k + ".stz";
            const QString hook = "STRATAZIP_CELLS=" + (plc == "recb" || plc == "rece" ? QString("rec") : plc) + ":" + rc[r];
            mktree(d, r + 7 * int(places.indexOf(plc)));
            QStringList bad;
            auto must = [&](bool ok, const QString& why) { if (!ok) bad << why; };
            // Made: in the base (the properties, the lists, the base's cell record), or by a two-way
            // sync after it (a journal header, an entry's cell record, the sync's record, a room).
            const bool inbase = plc == "prp" || plc == "lst" || plc == "recb";
            must(run({"-q", "-r", "10", "-c", d, a}, inbase ? QStringList{hook} : QStringList{}).rc == 0, "made");
            if (!inbase) {
                wrall(d + "/added.txt", "a file the sync adds\n");
                must(run({"-q", "--sync", "--two-way", d, a, "--replica", "q1"}, {hook}).rc == 0, "synced with the hook");
            }
            const QByteArray b0 = rdall(a);
            const auto tree = files(d);
            const bool arcscope = r == 3 && (plc == "prp" || plc == "recb" || plc == "rece");
            // Present: --info shows it (a must-read cell of the archive's own is named by the refusal).
            const QByteArray i0 = info(a);
            if (arcscope) must(run({"--list", a}).e.contains("tag 383"), "--list names the archive's must-read cell");
            else must(i0.contains(seen(plc, r)), "the cell is seen: " + QString::fromUtf8(seen(plc, r)));
            // Readers.
            const out x = run({"-d", a, d + ".out"});
            const out v = run({"-v", a});
            if (arcscope) must(x.rc == 2 && x.e.contains("[arcnewrfs]") && x.e.contains("tag 383") && files(d + ".out").empty() && v.rc != 0, "the archive refused by every reader, the cell named, nothing extracted [arcnewrfs], 2");
            else if (r == 3 && (plc == "lst" || plc == "jrn")) {
                const auto got = files(d + ".out");
                bool part = x.rc == 4 && x.e.contains("[mbrnewomt]") && x.e.contains("must-read field of a later version") && x.e.contains("tag 383") && v.rc == 0;   // R1a batch 2: omitted, 4
                // the members it names are left out; every other comes out whole
                if (plc == "jrn") part = part && !got.count("added.txt") && got.size() + 1 == tree.size();
                else part = part && got.empty();
                for (const auto& [p, by] : got) part = part && tree.count(p) && tree.at(p) == by;
                must(part, QString("refused by scope: the members it names left out, named (%1 of %2 out)").arg(got.size()).arg(tree.size()));
            } else must(x.rc == 0 && files(d + ".out") == tree && v.rc == 0, "read whole (-d to the byte, -v)");
            // Writers. An append: a plain sync (a sync record's own writer, the two-way sync of its replica, below).
            const QString ap = t + "/" + k + ".ap.stz";
            QFile::copy(a, ap);
            wrall(d + "/later.txt", "later\n");
            const out sa = run({"--sync", d, ap});
            const bool wref = r >= 2 && plc != "snc";
            // a refusal names the cell (or, for a room, the room and its feature)
            const QByteArray nm = plc == "rom" ? QByteArray("room .stz-tst/, a later version's, feature 63") : "tag " + QByteArray::number(380 + r);
            if (wref) must(sa.rc == 2 && sa.e.contains("[arcnewrfs]") && sa.e.contains(nm) && rdall(ap) == b0, "an append refused, named [arcnewrfs], 2, the file unchanged");
            else {
                must(sa.rc == 0, "an append");
                if (!arcscope) must(info(ap).contains(seen(plc, r)), "the cell stands after an append (it leaves it)");
            }
            if (plc == "snc") {                          // the record's own writer: the two-way sync of its replica
                const QString s2 = t + "/" + k + ".s2.stz";
                QFile::copy(a, s2);
                const out tw = run({"--sync", "--two-way", d, s2, "--replica", "q1"});
                const QByteArray i2 = info(s2);
                if (r >= 2) must(tw.rc != 0 && tw.e.contains(QString("tag %1").arg(380 + r).toUtf8()) && rdall(s2) == b0, "the record's two-way sync refused, named, the file unchanged");
                else must(tw.rc == 0 && i2.contains(seen(plc, 0)) == (r == 0) && !i2.contains(seen(plc, 1)), "the record rewritten: carry on, drop left out");
            }
            QFile::remove(d + "/later.txt");
            // A compaction.
            // (on the appended copy where the append was allowed, so there is a journal to fold and the
            // compaction writes the archive again; an archive with nothing to fold is left as it is)
            const QString cp = t + "/" + k + ".cp.stz";
            QFile::copy(wref ? a : ap, cp);
            const QByteArray bc = rdall(cp);
            const out co = run({"--compact", cp});
            if (r >= 2) must(co.rc != 0 && co.e.contains(nm) && rdall(cp) == bc, "a compaction refused, named, the file unchanged");
            else {
                const QByteArray ic = info(cp);
                // carry goes on, drop is left out; an entry's cell record goes with the commit it describes
                const bool keep = r == 0 && plc != "rece";
                must(co.rc == 0 && ic.contains(seen(plc, r)) == keep, QString("a compaction: the %1 cell %2").arg(rname[r]).arg(keep ? "carried" : "left out"));
                QFile::remove(d + ".cpo");
                auto tl = tree;
                tl["later.txt"] = "later\n";
                must(run({"-d", cp, d + ".cpo"}).rc == 0 && files(d + ".cpo") == tl, "the compacted archive reads whole");
            }
            // A repair: a byte changed in the base's data, mended to the byte (every cell with it).
            {
                QByteArray bd = b0;
                const int at = 150;                       // past the first properties: a file list or a block of the base
                bd[at] = char(bd[at] ^ 0x41);
                const QString dm = t + "/" + k + ".dm.stz", rp = t + "/" + k + ".rp.stz";
                wrall(dm, bd);
                const out rx = run({"--repair", dm, rp});
                must(rx.rc == 0 && rdall(rp) == b0, QString::fromUtf8(rx.e) + "a repair gives every byte back, the cell with them");
            }
            // --from: a new archive from the folder, the base's coded bytes reused only where they are what
            // it would write: no cell of the base, whatever its rule.
            {
                const QString fr = t + "/" + k + ".fr.stz";
                const out fo = run({"-q", "-c", d, fr, "--from", a});
                const QByteArray ii = info(fr);
                must(fo.rc == 0 && !ii.contains("cells of a later version") && !ii.contains("fields of a later version") && run({"-v", fr}).rc == 0, "--from: a new archive, no cell of the base");
            }
            // --salvage: the same archive, one generation on, written from what reads.
            {
                const QString sv = t + "/" + k + ".sv.stz";
                const out so = run({"--salvage", a, sv});
                if (r >= 2 && arcscope) must(so.rc != 0 && so.all().contains("tag 383") && !QFileInfo::exists(sv), "--salvage refused, the archive's cell named");
                else if (r >= 2 && (plc == "prp" || plc == "recb" || plc == "rece")) must(so.rc != 0 && so.all().contains("tag 382") && !QFileInfo::exists(sv), "--salvage refused, the archive's keep-out cell named");
                else if (r >= 2 && (plc == "lst" || plc == "jrn")) must(so.all().contains(QString("tag %1").arg(380 + r).toUtf8()) && so.all().contains("left out"), "--salvage leaves out the members it names, named");
                else {
                    const QByteArray is = info(sv);
                    // the tree only: a sync record and a room are attic members, which --salvage does not carry
                    const bool keep = r == 0 && (plc == "prp" || plc == "lst" || plc == "jrn" || plc == "recb");
                    must(so.rc == 0 && is.contains(seen(plc, r)) == keep, QString("--salvage: the %1 cell %2").arg(rname[r]).arg(keep ? "carried" : "not carried"));
                }
            }
            ++cells;
            if (bad.isEmpty()) ++held;
            chk(bad.isEmpty(), QString("cells: %1, %2 (tag %3): read, appended, compacted, repaired, --from, --salvage as its rule says%4")
                                   .arg(plc).arg(rname[r]).arg(380 + r).arg(bad.isEmpty() ? QString() : " [failed: " + bad.join("; ") + "]"));
        }
    }
    chk(held == cells && cells == 28, QString("cell matrix: %1 of %2 (seven places, four rules, five writers and the readers)").arg(held).arg(cells));

    // Hostile input, on the new readers: the properties and the base's cell record, both stored,
    // their payloads changed at random and their CRCs made good again (so the change reaches the
    // parsers), then read, checked, extracted and compacted. Never a crash, never wrong bytes: a read
    // either refuses or gives the tree.
    {
        const QString d = t + "/hx", a = t + "/hx.stz";
        mktree(d, 97);
        run({"-q", "-c", d, a}, {"STRATAZIP_CELLS=prp:c,prp:d,rec:c,rec:d"});
        const QByteArray b0 = rdall(a);
        const auto tree = files(d);
        // the records: the first properties (mode 26) and the cell record (0x40) after it
        std::vector<std::pair<int, int>> rs;                // payload start, length
        for (int at = 10, n = 0; at + 13 <= b0.size() && n < 3; ++n) {
            const quint32 enc = quint32(quint8(b0[at + 4])) | quint32(quint8(b0[at + 5])) << 8 | quint32(quint8(b0[at + 6])) << 16 | quint32(quint8(b0[at + 7])) << 24;
            const quint8 m = quint8(b0[at + 8]);
            if (m == 26 || m == 0x40) rs.push_back({at + 13, int(enc)});
            at += 13 + int(enc);
        }
        int trials = 0, crash = 0, wrong = 0, read = 0;
        quint32 g = 12345;
        auto rnd = [&]() { g = g * 1103515245u + 12345u; return g >> 8; };
        for (int k = 0; k < 160 && rs.size() == 2; ++k) {
            QByteArray b = b0;
            const auto [st, ln] = rs[size_t(k % 2)];
            const int nf = 1 + int(rnd() % 3);
            for (int i = 0; i < nf; ++i) { const int at = st + int(rnd() % quint32(ln)); b[at] = (rnd() & 1) ? char(rnd()) : char(b[at] ^ (1 << (rnd() % 8))); }
            const quint32 c = Z::crcclc(reinterpret_cast<const quint8*>(b.constData()) + st, size_t(ln));
            for (int i = 0; i < 4; ++i) b[st - 4 + i] = char(c >> (8 * i));
            const QString f = t + QString("/hx%1.stz").arg(k), o = t + QString("/hx%1.out").arg(k);
            wrall(f, b);
            ++trials;
            for (const QStringList& cmd : {QStringList{"--info", f}, QStringList{"-v", f}, QStringList{"--list", f}}) if (run(cmd).rc < 0) ++crash;
            const out x = run({"-d", f, o});
            if (x.rc < 0) ++crash;
            else if (x.rc == 0) { ++read; if (files(o) != tree) ++wrong; }
            if (run({"--compact", f}).rc < 0) ++crash;
        }
        chk(trials == 160 && crash == 0 && wrong == 0, QString("hostile input: %1 archives, their properties or cell record changed at random under a good CRC: no crash, no wrong bytes (%2 read whole, the rest refused)").arg(trials).arg(read));
    }

    // Must-read bit 4: set with a must-read cell, known to this version (it reads on and refuses by
    // scope), named by its name; never set by a carry cell.
    {
        const QString d = t + "/b4", a = t + "/b4.stz", a2 = t + "/b4c.stz";
        mktree(d, 99);
        run({"-q", "-c", d, a}, {"STRATAZIP_CELLS=lst:r"});
        run({"-q", "-c", d, a2}, {"STRATAZIP_CELLS=lst:c,prp:c,rec:c"});
        const QByteArray i = info(a), i2 = info(a2);
        chk(i.contains("must-read: rules in cells") && !i.contains("unknown to this version") && i2.contains("must-read: none"),
            "must-read bit 4 (rules in cells) set by a must-read cell, known and named by this version; not set by carry cells");
    }
    // The reserved numbers keep their meaning: tag 99 in a list and tag 200 in the properties are
    // stepped over (99 below 128 is carry; 200 is feature 18 under carry, reserved), mode 0x41 too.
    {
        const QString d = t + "/rs", a = t + "/rs.stz";
        mktree(d, 98);
        run({"-q", "-c", d, a}, {"STRATAZIP_FUTURE=tag,listtag,stepover"});
        const out x = run({"-d", a, d + ".out"});
        chk(x.rc == 0 && files(d + ".out") == files(d) && run({"-v", a}).rc == 0 && run({"--compact", a}).rc == 0 && run({"-v", a}).rc == 0,
            "the test hooks' reserved numbers keep 1.2's meaning (tag 99 in a list, tag 200 in the properties, mode 0x41): read, compacted");
    }
}

}  // namespace q01
