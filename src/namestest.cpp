// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// checks (bar; to): names
// and time. Commits are named (writer, count), the name written only when it is not the expected one;
// names are unique and never change through appends, compactions, a repair and the sync; an archive
// 1.3 did not make keeps 1.2's bits until --upgrade, its commits named 0:1 up; the clock tests (a
// writer three years ahead, one behind, two writing in turn) give the warnings and --at's answers as
// written; a time from outside is shown and never resolved by --at; and the fixed cost of a small
// commit is measured with its name implied. And the commit index: an open from it is the whole
// replay's, -v checks each, a lock has none after it, and its reader is swept with damaged ones. Several machines are played by STRATAZIP_WRITER, clocks off by
// STRATAZIP_CLOCK, an archive 1.2 made by STRATAZIP_NONAMES (its base without the bit, as 1.2 writes it). Run alone
// by --test-q2, and by -t. Signed.

#include "stratazip.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QTemporaryDir>

#include <array>
#include <functional>
#include <map>
#include <set>

namespace q02 {

using chkf = std::function<void(bool, const QString&)>;

struct out { int rc = -1; QByteArray o, e; QByteArray all() const { return o + e; } };

out
run(const QStringList& a, const QStringList& env = {}) {
    QProcess p;
    QProcessEnvironment e = QProcessEnvironment::systemEnvironment();
    for (const char* v : {"STRATAZIP_WRITER", "STRATAZIP_CLOCK", "STRATAZIP_NONAMES", "STRATAZIP_OUTTIME", "STRATAZIP_CELLS"}) e.remove(v);
    for (const QString& v : env) e.insert(v.section('=', 0, 0), v.section('=', 1));
    p.setProcessEnvironment(e);
    p.start(QCoreApplication::applicationFilePath(), a);
    p.waitForFinished(600000);
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1, p.readAllStandardOutput(), p.readAllStandardError()};
}

bool app(const QString& f, const QByteArray& b) { QFile q(f); return q.open(QIODevice::Append) && q.write(b) == b.size(); }

struct cm { QString nm; qint64 tim = 0; bool drg = false; qint64 own = 0; QString otm; };
struct lg { bool ok = false; bool nam = false; QString base; std::vector<cm> c; };

lg
log(const QString& a) {
    lg l;
    const out r = run({"--log", "--json", a});
    if (r.rc != 0) return l;
    const QJsonObject t = QJsonDocument::fromJson(r.o).object();
    l.ok = true; l.nam = t["names"].toBool(); l.base = t["base_name"].toString();
    for (const QJsonValue& v : t["commits"].toArray()) {
        const QJsonObject o = v.toObject();
        cm c; c.nm = o["name"].toString(); c.tim = o["time_ns"].toString().toLongLong(); c.drg = o["dragged"].toBool(); c.own = o["own_clock_ns"].toString().toLongLong();
        for (const QJsonValue& q : o["outside_times"].toArray()) c.otm += q.toObject()["kind"].toString() + "=" + q.toObject()["time_ns"].toString() + ";";
        l.c.push_back(c);
    }
    return l;
}

QStringList names(const lg& l) { QStringList n; for (const cm& c : l.c) n << c.nm; return n; }
bool hasbit(const QString& a) { return run({"--info", a}).o.contains("commit records"); }

void
run(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path();

    // 1. Three machines take turns on one archive through --sync; every name unique, every earlier name
    // unchanged by each later commit, the expected ones not written; the bit set from -c.
    {
        const QString w = D + "/w1", a = D + "/a1.stz";
        QDir().mkpath(w);
        for (int i = 0; i < 4; ++i) app(w + QString("/f%1").arg(i), QByteArray("start ") + QByteArray::number(i) + "\n");
        chk(run({"-c", w, a}).rc == 0 && hasbit(a), "names: an archive this version makes names its commits from the start (must-write bit \"commit records\")");
        std::set<QString> ever = {log(a).base};
        QStringList prev;
        bool uniq = true, stable = true;
        const char* wr[] = {"alpha", "alpha", "beta", "beta", "beta", "gamma", "alpha", "beta", "alpha", "alpha"};
        std::vector<qint64> sz;
        for (int k = 0; k < 10; ++k) {
            app(w + QString("/f%1").arg(k % 4), QByteArray("line ") + QByteArray::number(k) + "\n");
            run({"--sync", w, a}, {QString("STRATAZIP_WRITER=") + wr[k], "STRATAZIP_CKP=0"});   // sizes measured below: no commit index among them, whatever the run sets
            sz.push_back(QFileInfo(a).size());
            const QStringList n = names(log(a));
            if (n.size() != prev.size() + 1 || n.mid(0, prev.size()) != prev) stable = false;
            if (!n.isEmpty() && !ever.insert(n.back()).second) uniq = false;
            prev = n;
        }
        const QStringList want = {"alpha:1", "alpha:2", "beta:1", "beta:2", "beta:3", "gamma:1", "alpha:3", "beta:4", "alpha:4", "alpha:5"};
        chk(prev == want, "names: three writers in turn are named writer:count, each count its writer's own (" + prev.join(" ") + ")");
        chk(uniq && stable, "names: every name unique, and no later commit changes an earlier one");
        // A writer's arrival is a cell of its first commit: gamma's (k 5) against beta's third in a row (k 4).
        const qint64 arr = (sz[5] - sz[4]) - (sz[4] - sz[3]);
        chk(arr > 0 && arr < 120, QString("names: a writer's arrival costs %1 bytes more than an expected commit (a cell, not an attic member)").arg(arr));
        // The fixed cost: a writer's second commit in a row (its name implied) against the same commit in an
        // archive 1.2 made (no names at all): the same bytes, give or take the files' own coding.
        // 2. A repair: a byte of the fourth commit's entry changed, mended from recovery records; the names stay.
        const QString r = D + "/r1.stz", rw = D + "/rw";
        QDir().mkpath(rw);
        app(rw + "/x", QByteArray(3000, 'x'));
        run({"-c", "-r", "10", rw, r});
        std::vector<qint64> rs;
        for (int k = 0; k < 6; ++k) { app(rw + "/x", QByteArray("more ") + QByteArray::number(k) + "\n"); run({"--sync", rw, r}, {QString("STRATAZIP_WRITER=") + (k % 3 ? "beta" : "alpha")}); rs.push_back(QFileInfo(r).size()); }
        const QStringList bn = names(log(r));
        QFile q(r);
        bool flp = false;
        if (q.open(QIODevice::ReadWrite)) { const qint64 at = rs[2] + 40; q.seek(at); char c = 0; q.getChar(&c); q.seek(at); q.putChar(char(c ^ 0x5A)); q.close(); flp = true; }
        const out vb = run({"-v", r});
        const out rp = run({"--repair", r, r + ".mended"});
        chk(flp && vb.rc != 0 && rp.rc == 0 && run({"-v", r + ".mended"}).rc == 0 && names(log(r + ".mended")) == bn && bn.size() == 6, "names: unchanged through a repair of a commit's entry (" + bn.join(" ") + "; --repair exit " + QString::number(rp.rc) + ")");
    }

    // 3. Compactions: the new base is named after the last commit folded; the compaction's own commit is its
    // writer's next; counts go on, never used twice, across two compactions by different machines.
    {
        const QString w = D + "/w3", a = D + "/a3.stz";
        QDir().mkpath(w);
        app(w + "/f", "0\n");
        run({"-c", w, a});
        std::set<QString> ever = {"0:0"};
        bool uniq = true;
        auto commit = [&](const char* who) { app(w + "/f", QByteArray(who) + "\n"); run({"--sync", w, a}, {QString("STRATAZIP_WRITER=") + who}); const lg l = log(a); if (!l.c.empty() && !ever.insert(l.c.back().nm).second) uniq = false; };
        commit("alpha"); commit("beta"); commit("alpha");
        const QString last = names(log(a)).last();
        const out c1 = run({"--compact", a}, {"STRATAZIP_WRITER=beta"});
        const lg l1 = log(a);
        chk(c1.rc == 0 && l1.base == last, "compaction: the new base is named after the last commit it folded (" + l1.base + ", was " + last + ")");
        chk(l1.c.empty() && run({"--info", a}).o.contains(".stz-wtr/1, .stz-wtr/2"), "compaction: no journal left; the arrivals consolidated into the room .stz-wtr/ in the new base (" + QString::number(l1.c.size()) + " commits)");
        commit("gamma"); commit("alpha");
        run({"--compact", a}, {"STRATAZIP_WRITER=alpha"});
        const lg l2 = log(a);
        if (!l2.c.empty() && !ever.insert(l2.c.back().nm).second) uniq = false;
        commit("beta");
        const lg l3 = log(a);
        chk(uniq && l2.base == "alpha:3" && l3.c.size() == 1 && l3.c[0].nm == "beta:2",
            "compaction: counts go on through two compactions by different machines, none used twice (base " + l3.base + "; " + names(l3).join(" ") + ")");
        const out at = run({"--sums", "--at", "beta:2", a});
        const out ab = run({"--sums", "--at", l3.base, a});
        chk(at.rc == 0 && at.e.contains("commit #1") && ab.rc == 0 && ab.e.contains("at its base"), "--at: a commit and the base found by their names");
        const out an = run({"--sums", "--at", "gamma:1", a});
        chk(an.rc != 0 && an.e.contains("no commit is named gamma:1"), "--at: a folded commit's name is said to be gone, not taken for another");
    }

    // 4. An archive 1.2 made: its commits named 0:1 up, no bit set by this version's appends or compaction;
    // --upgrade sets it once, saying what it costs 1.2, and names this machine's commits from then on.
    {
        const QString w = D + "/w4", a = D + "/a4.stz";
        QDir().mkpath(w);
        app(w + "/f", "0\n");
        run({"-c", w, a}, {"STRATAZIP_NONAMES=1"});
        for (int k = 0; k < 3; ++k) { app(w + "/f", QByteArray::number(k) + "\n"); run({"--sync", w, a}, {"STRATAZIP_WRITER=alpha"}); }
        const lg l = log(a);
        chk(!hasbit(a) && !l.nam && names(l) == QStringList({"0:1", "0:2", "0:3"}), "1.2's commits: named 0:1 to 0:3 by their numbers, and this version's appends set no bit (" + names(l).join(" ") + ")");
        run({"--compact", a}, {"STRATAZIP_WRITER=alpha"});
        chk(!hasbit(a), "the compatibility rule: a compaction of an archive 1.3 did not make sets no bit without --upgrade");
        app(w + "/f", "x\n"); run({"--sync", w, a}, {"STRATAZIP_WRITER=alpha"});
        const out u = run({"--upgrade", a}, {"STRATAZIP_WRITER=alpha"});
        const lg lu = log(a);
        chk(u.rc == 0 && u.o.contains("no longer append") && u.o.contains("commit records") && hasbit(a), "--upgrade: sets the bit in one commit and says what it costs 1.2");
        app(w + "/f", "y\n"); run({"--sync", w, a}, {"STRATAZIP_WRITER=alpha"});
        const lg l2 = log(a);
        chk(names(l2) == QStringList({"0:1", "alpha:1", "alpha:2"}), "--upgrade: the commits before keep 0:n, the upgrade is alpha:1, the next alpha:2 (" + names(l2).join(" ") + ")");
        chk(run({"--upgrade", a}).o.contains("nothing to do"), "--upgrade: on an archive that names its commits, nothing to do");
        const QString b = D + "/a4b.stz", wb = D + "/w4b";
        QDir().mkpath(wb); app(wb + "/f", "0\n");
        run({"-c", wb, b}, {"STRATAZIP_NONAMES=1"});
        app(wb + "/f", "1\n"); run({"--sync", wb, b});
        run({"--compact", "--upgrade", b}, {"STRATAZIP_WRITER=alpha"});
        const lg lb = log(b);
        app(wb + "/f", "2\n"); run({"--sync", wb, b}, {"STRATAZIP_WRITER=alpha"});
        const lg lb2 = log(b);
        chk(hasbit(b) && lb.base == "0:1" && lb.c.empty() && names(lb2) == QStringList({"alpha:1"}), "--compact --upgrade: the base named 0:1 (the last commit 1.2 named), no journal left, the next commit alpha:1 (" + lb.base + "; " + names(lb2).join(" ") + ")");
        // The fixed cost of a small commit, its name implied: a one-line change to a 1-byte file, with names
        // (the writer's second commit in a row) and without (an archive 1.2 made)
        const QString c1 = D + "/c1.stz", c2 = D + "/c2.stz", wc = D + "/wc";
        QDir().mkpath(wc); app(wc + "/f", "a");
        run({"-c", wc, c1}); run({"-c", wc, c2}, {"STRATAZIP_NONAMES=1"});
        app(wc + "/f", "b"); run({"--sync", wc, c1}, {"STRATAZIP_WRITER=alpha"}); run({"--sync", wc, c2}, {"STRATAZIP_WRITER=alpha"});
        const qint64 s1 = QFileInfo(c1).size(), s2 = QFileInfo(c2).size();
        app(wc + "/f", "c"); run({"--sync", wc, c1}, {"STRATAZIP_WRITER=alpha"}); run({"--sync", wc, c2}, {"STRATAZIP_WRITER=alpha"});
        const qint64 d1 = QFileInfo(c1).size() - s1, d2 = QFileInfo(c2).size() - s2;
        chk(d1 > 0 && d1 == d2, QString("the fixed cost: a small commit whose name is implied costs what one with no names does (%1 and %2 bytes)").arg(d1).arg(d2));
    }

    // 5. The clock: a writer three years ahead, then a right one (warned, dated after, its own reading kept);
    // one behind by less than the bound (dated after, not warned); two in turn; --at reads the prefix.
    {
        const QString w = D + "/w5", a = D + "/a5.stz";
        QDir().mkpath(w);
        app(w + "/f", "0\n");
        run({"-c", w, a});
        app(w + "/f", "1\n");
        const out f1 = run({"--sync", w, a}, {"STRATAZIP_WRITER=fast", "STRATAZIP_CLOCK=94608000"});
        app(w + "/f", "2\n");
        const out r1 = run({"--sync", w, a}, {"STRATAZIP_WRITER=right"});
        lg l = log(a);
        const bool ok1 = l.c.size() == 2 && l.c[1].tim > l.c[0].tim && l.c[1].drg && l.c[1].own > 0 && l.c[1].own < l.c[0].tim;
        chk(f1.rc == 0 && !f1.e.contains("clocks is wrong") && r1.rc == 0 && r1.e.contains("one of the clocks is wrong") && ok1,
            "the clock: after a writer three years ahead, the next is warned once, dated just after it, and keeps its own reading");
        const out at = run({"--sums", "--at", QDateTime::currentDateTimeUtc().addSecs(1).toString(Qt::ISODate), a});
        chk(at.rc == 0 && at.e.contains("at its base") && at.e.contains("commit #2 was written at this time"), "the clock: --at now-by-the-calendar falls before the commit dated three years ahead (the base) and says the dates near it were dragged");
        const QString b = D + "/a5b.stz";
        run({"-c", w, b});
        std::vector<int> drg;
        bool warned = false, rising = true;
        for (int k = 0; k < 6; ++k) {
            app(w + "/f", QByteArray::number(10 + k) + "\n");
            const out o = run({"--sync", w, b}, {k % 2 ? "STRATAZIP_WRITER=slow" : "STRATAZIP_WRITER=right", k % 2 ? "STRATAZIP_CLOCK=-1800" : "STRATAZIP_CLOCK=0"});
            warned = warned || o.e.contains("clocks is wrong");
        }
        const lg lb = log(b);
        for (size_t i = 0; i < lb.c.size(); ++i) { if (i && lb.c[i].tim <= lb.c[i - 1].tim) rising = false; if (lb.c[i].drg) drg.push_back(int(i)); }
        chk(lb.c.size() == 6 && rising && !warned && drg == std::vector<int>({1, 3, 5}), "the clock: two writers in turn, one half an hour behind: every time rises, the slow one's dated after (its own reading kept), no warning inside the bound");
        // Rule 2: --at a time between the right writer's second commit and the slow one's after it takes the
        // prefix up to the second right commit, whatever the slow clock said.
        const qint64 t = lb.c.size() == 6 ? lb.c[2].tim : 0;
        const out ap = run({"--sums", "--at", "@" + QString::number(t / 1000000000) + "." + QString::number(t % 1000000000).rightJustified(9, '0'), b});
        chk(ap.rc == 0 && ap.e.contains("commit #3"), "rule 2: --at a commit's own time reads the journal as a prefix up to it (commit #3)");
        // Rule 3: an outside time is shown and never what --at resolves by
        app(w + "/f", "outside\n");
        const qint64 old = qint64(946684800) * 1000000000;    // 2000-01-01
        run({"--sync", w, b}, {"STRATAZIP_WRITER=right", "STRATAZIP_OUTTIME=1:" + QString::number(old)});
        const lg lo = log(b);
        const out ao = run({"--sums", "--at", "2000-01-02", b});
        chk(!lo.c.empty() && lo.c.back().otm == "author=" + QString::number(old) + ";" && ao.e.contains("at its base"), "rule 3: an outside (author) time is shown by --log and --at does not resolve by it");
    }

    // 6. The commit index, every 4 entries here (STRATAZIP_CKP): an open from it gives the tree, the attic,
    // the names and the listing the whole replay gives, at every commit, through syncs by three writers, a
    // deletion, a link, a folder, a file back to an older content written by a whole-replay writer (whose
    // replay after the index falls back), an older content brought back by an index's writer and referred to
    // again, a compaction and an amendment; -v checks every index against the
    // replay and finds a wrong one; an archive with a lock has none after it; and the reader, given a
    // thousand damaged ones, never crashes and never gives wrong bytes.
    {
        using Z = stratazip::Archiver;
        const QString w = D + "/w6", a = D + "/a6.stz";
        QDir().mkpath(w + "/sub");
        for (int i = 0; i < 12; ++i) app(w + QString("/sub/f%1").arg(i), QByteArray("first ") + QByteArray::number(i) + "\n");
        run({"-c", w, a});
        auto opn = [&](const QString& arc, bool fast, Z::idx& x) {
            QFile f(arc);
            if (!f.open(QIODevice::ReadOnly)) return false;
            if (fast) { Z::ckpon on; return Z().idxopn(f, x).oky_; }
            return Z().idxopn(f, x).oky_;
        };
        auto nms = [](const Z::idx& x) { std::vector<std::array<qint64, 4>> v; for (const auto& c : x.cmt_) v.push_back({qint64(c.wtr_), qint64(c.cnt_), c.tim_, c.own_}); return v; };
        int bad = 0, from = 0, n = 0;
        QString first;
        auto same = [&](const QString& arc, const QString& when) {
            Z::idx xa, xb;
            const bool o = opn(arc, true, xa) && opn(arc, false, xb);
            const std::vector<quint8> pa = o ? Z::ckpput(xa, xa.cmt_.size()) : std::vector<quint8>(), pb = o ? Z::ckpput(xb, xb.cmt_.size()) : std::vector<quint8>();
            const bool ok = o && !pa.empty() && pa == pb && nms(xa) == nms(xb) && xa.kcc_.size() == xb.kcc_.size() && xa.prp_.ftr_[1] == xb.prp_.ftr_[1]
                            && run({"--list", arc}).o == run({"--list", arc}, {"STRATAZIP_NOCKP=1"}).o;
            ++n;
            if (o && xa.ckk_) ++from;
            if (!ok && !bad++) first = when;
        };
        const char* wr[] = {"alpha", "alpha", "beta", "alpha", "gamma"};
        for (int k = 0; k < 40; ++k) {
            app(w + QString("/sub/f%1").arg(k % 12), QByteArray("line ") + QByteArray::number(k) + "\n");
            if (k == 5) QFile::remove(w + "/sub/f11");
            if (k == 7) QFile::link("f1", w + "/sub/lnk");
            if (k == 9) QDir().mkpath(w + "/sub/empty");
            if (k == 13) { QFile g(w + "/sub/old"); if (g.open(QIODevice::WriteOnly)) g.write("first 3\n"); }   // f3's first content, long since replaced
            // (redis on the test machine): f5's first content, long replaced, brought back by a writer opened from an index (it
            // writes the bytes again: it knows live content only), then given to a second file (a reference): the replay
            // must take the live copy, as the index's opener does, not the first one ever.
            if (k == 17 || k == 18) { QFile g(w + (k == 17 ? "/sub/back" : "/sub/back2")); if (g.open(QIODevice::WriteOnly)) g.write("first 5\n"); }
            QStringList env = {"STRATAZIP_CKP=4", QString("STRATAZIP_WRITER=") + wr[k % 5]};
            if (k == 13) env << "STRATAZIP_NOCKP=1";            // a writer that replays the whole journal, so it finds that content and refers to it
            if (k == 20) run({"--compact", a}, {"STRATAZIP_CKP=4", "STRATAZIP_WRITER=beta"});
            run({"--sync", w, a}, env);
            same(a, QString("commit %1").arg(k + 1));
        }
        chk(bad == 0 && from >= 20, QString("the commit index: an open from it gives the tree, the attic, the names and the listing the whole replay gives, at each of %1 commits (%2 of the opens started from one; first difference: %3)").arg(n).arg(from).arg(bad ? first : QStringLiteral("none")));
        const out v6 = run({"-v", a}), i6 = run({"--info", a});
        Z::idx xf;
        const bool fo = opn(a, true, xf);
        chk(v6.rc == 0 && i6.o.contains("commit index: ") && fo && xf.ckk_ >= 16, "the commit index: -v checks every one against the replay; --info names the newest (" + QString::fromUtf8(i6.o).section("commit index: ", 1).section('\n', 0, 0) + ")");
        // A wrong one (STRATAZIP_CKPBAD: its first member's time moved by a second) is found by -v, named.
        const QString b = D + "/b6.stz", wb = D + "/wb6";
        QDir().mkpath(wb);
        app(wb + "/x", "x\n");
        run({"-c", wb, b});
        for (int k = 0; k < 4; ++k) { app(wb + "/x", "more\n"); run({"--sync", wb, b}, {"STRATAZIP_CKP=2", k == 2 ? "STRATAZIP_CKPBAD=1" : "STRATAZIP_WRITER=alpha"}); }
        const out vb = run({"-v", b});
        chk(vb.rc != 0 && vb.all().contains("commit index (feature 0) is not the tree"), "the commit index: -v finds one that is not the tree the replay gives, and names it (" + QString::fromUtf8(vb.all()).simplified().left(140) + ")");
        // Sealed trees kept sealed: an archive with a lock (open to the writer) has no commit index after it, and its opens replay it whole.
        const QString c = D + "/c6.stz", wc = D + "/wc6", pf = D + "/pw6.txt";
        QDir().mkpath(wc + "/fin");
        app(pf, "q2 password\n");
        app(wc + "/fin/ledger", "ledger\n"); app(wc + "/plain", "plain\n");
        run({"-c", wc, c});
        for (int k = 0; k < 3; ++k) { app(wc + "/plain", "p\n"); run({"--sync", wc, c}, {"STRATAZIP_CKP=2"}); }
        const out se = run({"--seal", c, "fin", "--lock", "f", "--pwfile", pf, "--kdf", "interactive"});
        const int sealed = int(log(c).c.size());
        for (int k = 0; k < 5; ++k) { app(wc + "/fin/ledger", "more\n"); app(wc + "/plain", "p\n"); run({"--sync", wc, c, "-p", "--pwfile", pf}, {"STRATAZIP_CKP=2"}); }
        const QString ic = QString::fromUtf8(run({"--info", c}).o).section("commit index: ", 1).section('\n', 0, 0);
        const int newest = ic.section("the newest in commit #", 1).section(';', 0, 0).toInt();
        Z::idx xc;
        const bool co = opn(c, true, xc);
        const out lc = run({"--list", c, "-p", "--pwfile", pf});
        chk(se.rc == 0 && sealed >= 4 && int(log(c).c.size()) >= sealed + 5 && newest >= 1 && newest <= sealed && ic.contains("not used") && co && xc.ckk_ == 0 && lc.rc == 0 && lc.o.contains("fin/ledger") && run({"-v", c, "-p", "--pwfile", pf}).rc == 0,
            QString("the commit index: sealed trees kept sealed: none after the lock (the newest in commit #%1, the seal at #%2), and an archive with a lock opens by the whole replay").arg(newest).arg(sealed));
        // The reader against damage: the newest index of a6 read as a thousand damaged copies (bytes changed,
        // cut, grown). No crash; an open either refuses it and replays the whole journal, or takes it, and
        // what it extracts is never bytes other than the folder's.
        std::vector<quint8> v0;
        { QFile f(a); if (f.open(QIODevice::ReadOnly)) Z::ckpred(f, xf, xf.ckk_, v0); }
        std::map<QString, QByteArray> src;
        for (const QString& p : {QString("sub/f0"), QString("sub/f3"), QString("sub/f7"), QString("sub/old")}) { QFile g(w + "/" + p); if (g.open(QIODevice::ReadOnly)) src[p] = g.readAll(); }
        quint32 sd = 2026120601u;
        auto rnd = [&]() { sd = sd * 1664525u + 1013904223u; return sd >> 8; };
        int took = 0, ext = 0, wrong = 0, tries = 0;
        bool ctl = false;
        for (int t = 0; t < 1001 && !v0.empty(); ++t) {
            std::vector<quint8> v = v0;
            const quint32 kd = t == 1000 ? 9 : rnd() % 4;      // the last, the index as stored: taken, as a control
            if (kd == 0) v.resize(rnd() % v.size());
            else if (kd == 1) v.insert(v.begin() + std::ptrdiff_t(rnd() % v.size()), quint8(rnd()));
            else if (kd < 9) for (quint32 m = 0, nm = 1 + rnd() % 4; m < nm; ++m) v[rnd() % v.size()] ^= quint8(1 + rnd() % 255);
            Z::ckptst(&v);
            const QString od = D + QString("/fz%1").arg(t);
            QFile f(a);
            Z::rsl r;
            Z::idx xt;
            if (f.open(QIODevice::ReadOnly)) { Z::ckpon on; if (Z().idxopn(f, xt).oky_ && xt.ckk_) { ++took; if (t == 1000) ctl = true; } f.seek(0); r = Z().dirdec(f, od); }
            Z::ckptst(nullptr);
            ++tries;
            if (r.oky_) ++ext;
            for (const auto& [p, d] : src) { QFile g(od + "/" + p); if (g.open(QIODevice::ReadOnly) && g.readAll() != d) ++wrong; }
            QDir(od).removeRecursively();
        }
        chk(tries == 1001 && wrong == 0 && took > 1 && took < 1001 && ctl, QString("the commit index: its reader given 1,000 damaged ones: no crash, no wrong bytes (%1 taken, the rest refused and the journal replayed whole; %2 extractions finished, the rest refused by a file's SHA-256)").arg(took).arg(ext));
    }
}

}   // namespace q02
