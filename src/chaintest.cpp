// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// checks (bar; as measured and built): history coded after itself.
// Mode 28, version 3: a journal entry's plain file coded after an earlier version of the archive's own content,
// the earlier version named as "this path, k versions back" (SHA-256 only for the surprise), the coder named by a
// byte (the LZ, cm10), a read refused past 64 versions decoded. Every commit of an edited history reads back as
// it was written; the bytes against the same history coded alone; cm10's form and the SHA-256's; the reader's
// limit (a straight chain of 66, STRATAZIP_HSTLIN and STRATAZIP_HSTCAP); the writer's skip-delta chains stay short; a
// compaction's summary is the one the same history coded alone gives, and the base after it holds no version 3;
// an archive 1.2 made gets none until --upgrade; and the reader given damaged version-3 blocks under good CRCs:
// no crash, no wrong bytes. Then the commit index of version 2, which carries each live file's chains: the
// present read from it and commits written from it with no whole replay, every commit read back, -v checking each
// index, version 1 still read, damaged indexes refused or read right; and must-read bit 5 set only when a block coded
// after an earlier version won, by --sync and by jrnapp (the drive's way). Run alone by --test-q5. Signed.

#include "stratazip.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRandomGenerator>
#include <QTemporaryDir>

#include <functional>
#include <map>
#include <random>
#include <vector>

namespace q05 {

using chkf = std::function<void(bool, const QString&)>;

struct out { int rc = -1; bool crash = false; QByteArray o, e; QByteArray all() const { return o + e; } };

out
run(const QStringList& a, const QStringList& env = {}) {
    QProcess p;
    QProcessEnvironment e = QProcessEnvironment::systemEnvironment();
    for (const char* v : {"STRATAZIP_NOHST", "STRATAZIP_HSTSHA", "STRATAZIP_HSTLIN", "STRATAZIP_HSTCAP", "STRATAZIP_HSTNOCM", "STRATAZIP_NONAMES", "STRATAZIP_WRITER", "STRATAZIP_HSTA", "STRATAZIP_HSTWHL", "STRATAZIP_CKPV1", "STRATAZIP_CKPPHN", "STRATAZIP_NOCKPSEE"}) e.remove(v);
    for (const QString& v : env) e.insert(v.section('=', 0, 0), v.section('=', 1));
    p.setProcessEnvironment(e);
    p.start(QCoreApplication::applicationFilePath(), stratazip::tst::rpl(a));
    p.waitForFinished(600000);
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1, p.exitStatus() != QProcess::NormalExit, p.readAllStandardOutput(), p.readAllStandardError()};
}

// A document of n lines of words from a seeded vocabulary, and an edit: a few lines put in, one taken out.
QByteArray
doc(int seed, int n) {
    std::mt19937 g{quint32(seed)};
    std::vector<QByteArray> w;
    for (int i = 0; i < 400; ++i) { QByteArray s; const int l = 2 + int(g() % 7); for (int k = 0; k < l; ++k) s += char('a' + g() % 12); w.push_back(s); }
    QByteArray o;
    for (int i = 0; i < n; ++i) { for (int k = 0; k < 10; ++k) { o += w[g() % w.size()]; o += k == 9 ? '\n' : ' '; } }
    return o;
}

QByteArray
edit(const QByteArray& d, int seed) {
    std::mt19937 g(quint32(seed) * 7919u + 1);
    QList<QByteArray> L = d.split('\n');
    for (int k = 0; k < 4; ++k) L.insert(int(g() % quint32(L.size())), "edit " + QByteArray::number(seed) + " " + QByteArray::number(g()));
    if (L.size() > 10) L.removeAt(int(g() % quint32(L.size())));
    return L.join('\n');
}

bool put(const QString& f, const QByteArray& b) { QFile q(f); return q.open(QIODevice::WriteOnly | QIODevice::Truncate) && q.write(b) == b.size(); }
QByteArray get(const QString& f) { QFile q(f); return q.open(QIODevice::ReadOnly) ? q.readAll() : QByteArray(); }
QByteArray sha(const QByteArray& b) { return QCryptographicHash::hash(b, QCryptographicHash::Sha256).toHex(); }

// The SHA-256 of a path at a commit, decoded (--get --at): "" when the read fails.
QByteArray
sumat(const QString& a, int at, const QByteArray& path, const QStringList& env = {}, out* why = nullptr) {
    const QString o = a + ".get";
    QFile::remove(o);
    const out r = run({"--get", "--at", QString::number(at), a, QString::fromUtf8(path), o}, env);
    if (why) *why = r;
    if (r.rc != 0 || !QFileInfo::exists(o)) return {};
    const QByteArray b = get(o);
    QFile::remove(o);
    return sha(b);
}

// A history: a folder with a document edited n times (and a log appended to, a file left alone), synced after
// each edit; the SHA-256 of each file at each commit kept. Returns the commits' digests: [commit][path].
struct hst { QString arc; std::vector<std::map<QByteArray, QByteArray>> sum; };

hst
make(const QString& D, const QString& name, int n, int lvl, const QStringList& env, int lines = 1500) {
    hst h;
    const QString src = D + "/" + name + ".d";
    QDir().mkpath(src);
    QByteArray d = doc(5, lines), lg = "log\n";
    put(src + "/doc.txt", d); put(src + "/log.txt", lg); put(src + "/same.txt", doc(9, 50));
    h.arc = D + "/" + name + ".stz";
    run({"-q", "-l", QString::number(lvl), "-c", src, h.arc}, env);
    h.sum.push_back({{"doc.txt", sha(d)}, {"log.txt", sha(lg)}});
    for (int i = 1; i <= n; ++i) {
        d = edit(d, i); put(src + "/doc.txt", d);
        lg += "entry " + QByteArray::number(i) + " " + doc(100 + i, 2); put(src + "/log.txt", lg);
        run({"-q", "-l", QString::number(lvl), "--sync", src, h.arc}, env);
        h.sum.push_back({{"doc.txt", sha(d)}, {"log.txt", sha(lg)}});
    }
    return h;
}

int
reads(const hst& h, const QStringList& env = {}, QString* first = nullptr) {
    int bad = 0;
    for (size_t k = 0; k < h.sum.size(); ++k)
        for (const auto& [p, s] : h.sum[k])
            if (sumat(h.arc, int(k), p, env) != s) { if (!bad && first) *first = QString("commit %1, %2").arg(k).arg(QString::fromUtf8(p)); ++bad; }
    return bad;
}

QString hstline(const QString& a) { return QString::fromUtf8(run({"--info", a}).o).section("history coded after itself (must-read bit 5): ", 1).section('\n', 0, 0); }
int hstblocks(const QString& a) { return hstline(a).section(' ', 0, 0).toInt(); }
int hstreads(const QString& a) { return hstline(a).section("decodes at most ", 1).section(' ', 0, 0).toInt(); }

// The archive's records as FORMAT.md frames them, from the header on: (place, payload length, mode).
struct rec { qint64 at; quint32 enc; quint8 mod; };
std::vector<rec>
frame(const QByteArray& b) {
    std::vector<rec> o;
    qint64 at = 10;
    while (at + 13 <= b.size()) {
        quint32 enc; std::memcpy(&enc, b.constData() + at + 4, 4);
        o.push_back({at, enc, quint8(b[at + 8])});
        at += 13 + qint64(enc);
    }
    return o;
}

// Its version-3 blocks (mode 28, the payload's first byte 3).
std::vector<rec>
v3recs(const QByteArray& b) {
    std::vector<rec> o;
    for (const rec& r : frame(b)) if (r.mod == 28 && r.enc >= 4 && r.at + 13 + r.enc <= b.size() && quint8(b[r.at + 13]) == 3) o.push_back(r);
    return o;
}

// The archive made to hold a changed block as written: its entry's SHA-256 put in both copies of its commit (mode
// 0x7E), their CRCs made good. The block's own CRC (of its decoded bytes) is left: it is what refuses a wrong decode.
void
commitfix(QByteArray& b, const std::vector<rec>& rs, qint64 blk) {
    std::vector<rec> cm;
    for (const rec& r : rs) if (r.at > blk && r.mod == 0x7E && cm.size() < 2) cm.push_back(r);
    if (cm.empty() || cm[0].enc < 80) return;
    quint64 ln; std::memcpy(&ln, b.constData() + cm[0].at + 13 + 16, 8);
    const qint64 es = cm[0].at - qint64(ln);
    QCryptographicHash h(QCryptographicHash::Sha256);
    for (const rec& r : rs) if (r.at >= es && r.at < cm[0].at && r.mod != 3) h.addData(QByteArrayView(b.constData() + r.at, 13 + qint64(r.enc)));
    const QByteArray d = h.result();
    for (const rec& c : cm) {
        std::memcpy(b.data() + c.at + 13 + 48, d.constData(), 32);
        const quint32 crc = stratazip::Archiver::crcclc(reinterpret_cast<const quint8*>(b.constData() + c.at + 13), 80);
        std::memcpy(b.data() + c.at + 9, &crc, 4);
    }
}

void
run(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path();

    // 1. An edited document, 24 commits at level 4: every commit reads back, the bit is named, and the history
    //    coded after itself is a fraction of the same history coded alone.
    {
        const hst a = make(D, "h4", 24, 4, {}), b = make(D, "n4", 24, 4, {"STRATAZIP_NOHST=1"});
        QString f1;
        const int ba = reads(a, {}, &f1), bb = reads(b);
        const qint64 sa = QFileInfo(a.arc).size(), sb = QFileInfo(b.arc).size();
        const out v = run({"-v", a.arc});
        chk(ba == 0 && bb == 0 && v.rc == 0, QString("history after itself: every file at every one of 25 commits reads back (level 4; %1; -v %2)").arg(ba ? "first wrong: " + f1 : QStringLiteral("none wrong")).arg(v.rc));
        chk(run({"--info", a.arc}).o.contains("history coded after itself") && !run({"--info", b.arc}).o.contains("history coded after itself"),
            "history after itself: --info names must-read bit 5 where it is written, and only there (" + hstline(a.arc) + ")");
        chk(sa * 4 < sb, QString("history after itself: %1 bytes against %2 coded alone (%3x smaller)").arg(sa).arg(sb).arg(double(sb) / double(std::max<qint64>(1, sa)), 0, 'f', 1));
        // (1.2.1 carried in: log.txt only grows, so from 1 KiB its versions are the only-grew shortcut's runs, not
        // blocks after earlier versions; the blocks counted are doc.txt's, one a commit, and log.txt's first few.)
        chk(hstblocks(a.arc) >= 22 && hstreads(a.arc) >= 2 && hstreads(a.arc) <= 5,
            QString("the writer's chains: skip-delta, so commit 24's read decodes %1 version(s) (24 = 11000 in binary: 3), %2 blocks after earlier versions (doc.txt's; the log, grown, takes the shortcut)").arg(hstreads(a.arc)).arg(hstblocks(a.arc)));
    }
    // 2. Level 9: cm10 after a version coded alone, the LZ further along; reads back, smaller than alone.
    {
        const hst a = make(D, "h9", 6, 9, {}, 600), b = make(D, "n9", 6, 9, {"STRATAZIP_NOHST=1"}, 600);
        const int ba = reads(a);
        const QString l = hstline(a.arc);
        const int ncm = l.section(" by the LZ, ", 1).section(' ', 0, 0).toInt();
        chk(ba == 0 && QFileInfo(a.arc).size() < QFileInfo(b.arc).size() && ncm >= 1,
            QString("level 9: cm10's form and the LZ's both read back, every commit (%1 bytes against %2 alone; %3)").arg(QFileInfo(a.arc).size()).arg(QFileInfo(b.arc).size()).arg(l));
    }
    // 3. The surprise's form: the earlier version named by its SHA-256 (STRATAZIP_HSTSHA); reads back, 33 bytes a block more.
    {
        const hst a = make(D, "hs", 8, 4, {"STRATAZIP_HSTSHA=1"}, 600), b = make(D, "hk", 8, 4, {}, 600);
        const int ba = reads(a);
        const QString l = hstline(a.arc);
        const int ns = l.section("cm10; ", 1).section(' ', 0, 0).toInt();
        const qint64 d = QFileInfo(a.arc).size() - QFileInfo(b.arc).size();
        chk(ba == 0 && ns == hstblocks(a.arc) && ns > 0 && d > 0 && d <= qint64(ns) * 40,
            QString("named by SHA-256 (the surprise's form): every commit reads back; %1 blocks named so, %2 bytes more than by 'k versions back'").arg(ns).arg(d));
    }
    // 4. The reader's limit: a straight chain (STRATAZIP_HSTLIN, the writer's cap lifted past it): commit 63 reads (64
    //    versions decoded), commit 64 is refused by name, and nothing reads wrong.
    {
        const hst a = make(D, "lin", 66, 4, {"STRATAZIP_HSTLIN=1", "STRATAZIP_HSTCAP=80"}, 200);
        const QByteArray s63 = sumat(a.arc, 63, "doc.txt");
        out r64, r66;
        const QByteArray s64 = sumat(a.arc, 64, "doc.txt", {}, &r64), s66 = sumat(a.arc, 66, "doc.txt", {}, &r66);
        chk(s63 == a.sum[63].at("doc.txt") && s64.isEmpty() && r64.all().contains("more than 64 versions") && !r64.crash && s66 == a.sum[66].at("doc.txt"),
            "the reader's limit: 64 versions decoded read, the 65th refused by name, and the writer, refused the same read, codes the next alone (" + QString::fromUtf8(r64.all()).simplified().section("error: ", 1).left(110) + ")");
        const hst c = make(D, "cap", 30, 4, {"STRATAZIP_HSTLIN=1"}, 200);
        chk(reads(c) == 0 && hstreads(c.arc) <= 16, QString("the writer's cap: a straight chain kept within 16 versions (a read of the present decodes %1)").arg(hstreads(c.arc)));
    }
    // 5. A compaction: its summary the one the same history coded alone gives, byte for byte in --log --json; the
    //    base after it holds no version 3 and no bit; the history then goes on after itself and reads back.
    {
        hst a = make(D, "ca", 12, 4, {"STRATAZIP_WRITER=alpha"}, 800), b = make(D, "cb", 12, 4, {"STRATAZIP_WRITER=alpha", "STRATAZIP_NOHST=1"}, 800);
        const out ka = run({"-q", "--compact", a.arc}, {"STRATAZIP_WRITER=alpha"}), kb = run({"-q", "--compact", b.arc}, {"STRATAZIP_WRITER=alpha", "STRATAZIP_NOHST=1"});
        const QJsonObject ja = QJsonDocument::fromJson(run({"--log", "--json", a.arc}).o).object(), jb = QJsonDocument::fromJson(run({"--log", "--json", b.arc}).o).object();
        // The same changes, counted the same: every field but the bytes as coded (smaller, which is the point), the
        // times (the two histories were written a moment apart) and the line that quotes them.
        std::function<QJsonValue(const QJsonValue&)> strip = [&](const QJsonValue& v) -> QJsonValue {
            if (v.isArray()) { QJsonArray a2; for (const QJsonValue& e : v.toArray()) a2.append(strip(e)); return a2; }
            if (!v.isObject()) return v;
            QJsonObject o;
            const QJsonObject i = v.toObject();
            for (auto it = i.begin(); it != i.end(); ++it) if (it.key() != "bytes_coded" && it.key() != "time_ns" && it.key() != "time" && it.key() != "line") o[it.key()] = strip(it.value());
            return o;
        };
        const QJsonObject ya = ja["summary"].toObject(), yb = jb["summary"].toObject();
        const QByteArray sa = QJsonDocument(strip(ya).toObject()).toJson(QJsonDocument::Compact), sb = QJsonDocument(strip(yb).toObject()).toJson(QJsonDocument::Compact);
        chk(ka.rc == 0 && kb.rc == 0 && sa == sb && ya["commits"].toInt() == 12 && ya["bytes_coded"].toDouble() < yb["bytes_coded"].toDouble(),
            QString("a compaction's summary over a history coded after itself: every count the one the same history coded alone gives; its bytes as coded %1 against %2").arg(ya["bytes_coded"].toDouble()).arg(yb["bytes_coded"].toDouble()));
        const bool nob = !run({"--info", a.arc}).o.contains("history coded after itself") && v3recs(get(a.arc)).empty();
        const QString src = D + "/ca.d";
        QByteArray d = get(src + "/doc.txt");
        for (int i = 0; i < 3; ++i) { d = edit(d, 500 + i); put(src + "/doc.txt", d); run({"-q", "--sync", src, a.arc}, {"STRATAZIP_WRITER=alpha"}); }
        chk(nob && sumat(a.arc, 3, "doc.txt") == sha(d) && hstblocks(a.arc) >= 2 && run({"-v", a.arc}).rc == 0,
            "after a compaction: the base holds no version 3 and no bit; three commits after it are coded after it again and read back");
    }
    // 6. An archive 1.2 made (STRATAZIP_NONAMES, its base as 1.2 writes it): no version 3 and no bit while 1.2 may still
    //    write it; after --upgrade, the history goes on after itself.
    {
        const hst a = make(D, "old", 4, 4, {"STRATAZIP_NONAMES=1"}, 600);
        const bool none = !run({"--info", a.arc}).o.contains("history coded after itself") && v3recs(get(a.arc)).empty() && reads(a) == 0;
        run({"-q", "--compact", "--upgrade", a.arc});
        const QString src = D + "/old.d";
        QByteArray d = get(src + "/doc.txt");
        for (int i = 0; i < 2; ++i) { d = edit(d, 600 + i); put(src + "/doc.txt", d); run({"-q", "--sync", src, a.arc}); }
        chk(none && hstblocks(a.arc) >= 1 && sumat(a.arc, 2, "doc.txt") == sha(d),
            "an archive 1.2 made: none written while 1.2 may still write to it; after --upgrade, coded after itself and read back");
    }
    // 8. Opened from a commit index (STRATAZIP_CKP, a test switch: one every four entries): the index holds the tree as it
    //    stood, not the earlier versions a version-3 block names, so the reader and the writer take those from the
    //    whole replay. Every commit reads back, the archive is the one written without the index's opens, -v clean.
    {
        const hst a = make(D, "ck", 18, 4, {"STRATAZIP_CKP=4"}, 600);
        QString f1;
        const int ba = reads(a, {"STRATAZIP_CKP=4"}, &f1), bn = reads(a, {"STRATAZIP_NOCKP=1"});
        const bool idx = run({"--info", a.arc}).o.contains("commit index: ");
        // (1.2.1 carried in: the blocks counted are doc.txt's 18; the grown log.txt takes the only-grew shortcut)
        chk(ba == 0 && bn == 0 && idx && hstblocks(a.arc) >= 16 && run({"-v", a.arc}).rc == 0,
            QString("opened from a commit index: every commit of 19 reads back, from the index and by the whole replay (%1; %2 blocks after earlier versions)").arg(ba ? "first wrong: " + f1 : QStringLiteral("none wrong")).arg(hstblocks(a.arc)));
    }
    // 9. the commit index carries each live file's chains (version 2, feature 6), so an open from
    //    it reads and writes the history with no whole replay. A history of four files over 20 commits, a commit index
    //    every four (STRATAZIP_CKP): a document edited, a log appended to, a file deleted and written again under its path
    //    (its versions before the deletion are not in any later index's tree), a copy of the document (stored once:
    //    its data is the document's, coded after the document's earlier version). STRATAZIP_HSTWHL, a test switch, says on
    //    stderr each whole replay the history makes.
    {
        const QString src = D + "/b.d", arc = D + "/b.stz", aa = D + "/ba.stz", av = D + "/bv.stz";
        QDir().mkpath(src);
        QByteArray d = doc(31, 700), lg = "log\n", tp = doc(32, 300);
        put(src + "/doc.txt", d); put(src + "/log.txt", lg); put(src + "/tmp.txt", tp);
        for (const QString& a : {arc, aa, av}) run({"-q", "-l", "4", "-c", src, a});
        std::vector<std::map<QByteArray, QByteArray>> sum{{{"doc.txt", sha(d)}, {"log.txt", sha(lg)}, {"tmp.txt", sha(tp)}}};
        int whc = 0, wha = 0;
        for (int i = 1; i <= 20; ++i) {
            d = edit(d, 900 + i); put(src + "/doc.txt", d);
            lg += "entry " + QByteArray::number(i) + " " + doc(200 + i, 2); put(src + "/log.txt", lg);
            if (i == 5) QFile::remove(src + "/tmp.txt");
            if (i >= 9) { tp = edit(tp, 950 + i); put(src + "/tmp.txt", tp); }
            if (i == 7 || i == 13) put(src + "/copy.txt", d);
            const out o = run({"-q", "-l", "4", "--sync", src, arc, "--confirm-deletions"}, {"STRATAZIP_CKP=4", "STRATAZIP_HSTWHL=1"});
            whc += int(o.e.count("whole replay, for a commit"));
            wha += int(run({"-q", "-l", "4", "--sync", src, aa, "--confirm-deletions"}, {"STRATAZIP_CKP=4", "STRATAZIP_HSTA=1", "STRATAZIP_HSTWHL=1"}).e.count("whole replay, for a commit"));
            run({"-q", "-l", "4", "--sync", src, av, "--confirm-deletions"}, {"STRATAZIP_CKP=4", "STRATAZIP_CKPV1=1"});
            std::map<QByteArray, QByteArray> m{{"doc.txt", sha(d)}, {"log.txt", sha(lg)}};
            if (i < 5 || i >= 9) m["tmp.txt"] = sha(tp);
            if (i >= 7) m["copy.txt"] = sha(get(src + "/copy.txt"));
            sum.push_back(m);
        }
        const QString ib = QString::fromUtf8(run({"--info", arc}).o).section("commit index: ", 1).section('\n', 0, 0);
        // the present, from the newest commit index (no --at), file by file and whole
        int prw = 0, prb = 0;
        for (const auto& [p, sh] : sum.back()) {
            const QString o = arc + ".get";
            QFile::remove(o);
            const out r = run({"--get", arc, QString::fromUtf8(p), o}, {"STRATAZIP_HSTWHL=1"});
            if (r.rc != 0 || sha(get(o)) != sh) ++prb;
            prw += int(r.e.count("whole replay"));
        }
        const QString xo = D + "/b.x";
        const out dx = run({"-q", "-d", arc, xo}, {"STRATAZIP_HSTWHL=1"});
        bool same = dx.rc == 0;
        for (const auto& [p, sh] : sum.back()) same = same && sha(get(xo + "/" + QString::fromUtf8(p))) == sh;
        chk(ib.contains("feature 6, with the chains") && prb == 0 && prw == 0 && same && !dx.e.contains("whole replay"),
            QString("the chains: the present read from a commit index of version 2 with no whole replay, every file and the whole tree (%1)").arg(ib.section(';', 0, 0)));
        // whole replays: one at each commit that writes an index from an index (#9, #13, #17), and one at each commit writing
        // tmp.txt again before an index carries it (#10 to #12: its first version again was coded, from the index at #5, after
        // its version before the deletion, which the index at #9 does not hold); with STRATAZIP_HSTA, one at every commit opened from an index
        chk(whc == 6 && wha >= 15 && hstblocks(arc) >= 30,
            QString("the chains: 20 commits from commit indexes of version 2 made %1 whole replay(s) for the history (6 expected: 3 writing an index, 3 writing again a file deleted; with STRATAZIP_HSTA %2), %3 blocks after earlier versions").arg(whc).arg(wha).arg(hstblocks(arc)));
        int bad = 0;
        QString f1;
        for (size_t k = 0; k < sum.size(); ++k) for (const auto& [p, sh] : sum[k]) if (sumat(arc, int(k), p) != sh) { if (!bad++) f1 = QString("commit %1, %2").arg(k).arg(QString::fromUtf8(p)); }
        const out va = run({"-v", arc});
        chk(bad == 0 && va.rc == 0, QString("the chains: every file at every one of 21 commits reads back (--at, the whole replay; %1), and -v checks each index of version 2 against the replay (%2)").arg(bad ? "first wrong: " + f1 : QStringLiteral("none wrong")).arg(va.rc == 0 ? QStringLiteral("clean") : QString::fromUtf8(va.o.right(120))));
        // the index carries each path's skip-delta ancestry, so the same bases as the whole replay's: as many blocks
        chk(hstblocks(arc) == hstblocks(aa) && hstreads(arc) == hstreads(aa) && run({"-v", aa}).rc == 0, QString("the chains: the same history written with the whole replay at every commit (STRATAZIP_HSTA): %1 blocks after earlier versions against %2, the present read decoding at most %3 and %4 versions; %5 bytes against %6 (the indexes' chains)").arg(hstblocks(arc)).arg(hstblocks(aa)).arg(hstreads(arc)).arg(hstreads(aa)).arg(QFileInfo(arc).size()).arg(QFileInfo(aa).size()));
        // version 1 (1.2.90's, STRATAZIP_CKPV1): read right through the whole replay, -v clean; this build goes on with version 2
        int vb = 0, vw = 0;
        for (const auto& [p, sh] : sum.back()) {
            const QString o = av + ".get";
            QFile::remove(o);
            const out r = run({"--get", av, QString::fromUtf8(p), o}, {"STRATAZIP_HSTWHL=1"});
            if (r.rc != 0 || sha(get(o)) != sh) ++vb;
            vw += int(r.e.count("whole replay, for a read"));
        }
        const bool v1 = QString::fromUtf8(run({"--info", av}).o).contains("(feature 0)") && run({"-v", av}).rc == 0;
        d = edit(d, 999); put(src + "/doc.txt", d);
        for (int i = 0; i < 4; ++i) { lg += "more\n"; put(src + "/log.txt", lg); run({"-q", "--sync", src, av, "--confirm-deletions"}, {"STRATAZIP_CKP=4"}); }
        const QString iv = QString::fromUtf8(run({"--info", av}).o).section("commit index: ", 1).section('\n', 0, 0);
        chk(v1 && vb == 0 && vw >= 1 && iv.contains("of feature 6") && sumat(av, 24, "doc.txt") == sha(d) && run({"-v", av}).rc == 0,
            QString("the chains: commit indexes of version 1 (1.2.90's) read right by the whole replay, -v clean; this build goes on writing version 2 (%1)").arg(iv.section(';', 0, 0)));
        // the reader given damaged commit indexes of version 2, each made to hold as written (the cell record's CRC and the
        // entry's SHA-256 in its commit made good): a byte of the newest index changed. Every read finishes; none wrong.
        const QByteArray g = get(arc);
        const std::vector<rec> all = frame(g);
        rec ci{0, 0, 0};
        qint64 vo = 0, vl = 0;
        for (const rec& r : all) {
            if (r.mod != 0x40) continue;
            const quint8* q = reinterpret_cast<const quint8*>(g.constData() + r.at + 13);
            size_t at = 0;
            while (at < r.enc) {
                quint64 t = 0, l = 0;
                for (int sh = 0; at < r.enc; sh += 7) { const quint8 c = q[at++]; t |= quint64(c & 127) << sh; if (!(c & 128)) break; }
                for (int sh = 0; at < r.enc; sh += 7) { const quint8 c = q[at++]; l |= quint64(c & 127) << sh; if (!(c & 128)) break; }
                if (t == 128 + 4 * 6 + 1) { ci = r; vo = qint64(at); vl = qint64(l); }
                at += size_t(l);
            }
        }
        std::mt19937 rng(20261210u);
        int tries = 0, crash = 0, wrong = 0, read = 0, refused = 0;
        const QString f = D + "/b-bad.stz";
        for (int t = 0; t < 200 && vl > 8; ++t) {
            QByteArray b = g;
            const qint64 at = ci.at + 13 + vo + qint64(rng() % quint64(vl));
            const quint8 v = (rng() % 3) ? quint8(rng()) : quint8(b[int(at)] ^ (1 << (rng() % 8)));
            if (quint8(b[int(at)]) == v) continue;
            b[int(at)] = char(v);
            const quint32 crc = stratazip::Archiver::crcclc(reinterpret_cast<const quint8*>(b.constData() + ci.at + 13), ci.enc);
            std::memcpy(b.data() + ci.at + 9, &crc, 4);
            commitfix(b, all, ci.at);
            put(f, b);
            ++tries;
            for (const auto& [p, sh] : sum.back()) {
                const QString o = f + ".get";
                QFile::remove(o);
                const out r = run({"--get", f, QString::fromUtf8(p), o});
                if (r.crash) ++crash;
                else if (r.rc != 0) ++refused;
                else if (sha(get(o)) != sh) ++wrong;
                else ++read;
            }
            if (t % 10 == 0 && run({"-v", f}).crash) ++crash;
        }
        chk(vl > 8 && tries >= 150 && crash == 0 && wrong == 0,
            QString("the chains: the reader given %1 damaged commit indexes of version 2 held as written: no crash, no wrong bytes (%2 reads right, %3 refused)").arg(tries).arg(read).arg(refused));
    }
    // 10. must-read bit 5 set exactly, only when a block coded after an earlier version won. A file
    //     whose next version is new random bytes gains nothing from the old one: the entry writing it carries no bit (1.2.90
    //     set it when the file was planned: STRATAZIP_HSTBIT0 shows it), so 1.2.0 can still read the archive; a text edit after it
    //     sets the bit. Both ways a file's bytes are had: --sync's peek, and jrnapp with none (the drive's way: the plain
    //     members' stream read ahead).
    {
        const QString src = D + "/x.d", a1 = D + "/x1.stz", a0 = D + "/x0.stz", a2 = D + "/x2.stz";
        QDir().mkpath(src);
        std::mt19937 rng(20261210u);
        auto rnd = [&](int n) { QByteArray b(n, 0); for (int i = 0; i < n; ++i) b[i] = char(rng()); return b; };
        QByteArray tx = doc(41, 300);
        put(src + "/r.bin", rnd(6000)); put(src + "/k.txt", tx);
        for (const QString& a : {a1, a0, a2}) run({"-q", "-c", src, a});
        put(src + "/r.bin", rnd(6000));
        run({"-q", "--sync", src, a1}); run({"-q", "--sync", src, a0}, {"STRATAZIP_HSTBIT0=1"});
        auto bit = [&](const QString& a) { return QString::fromUtf8(run({"--info", a}).o).section("must-read: ", 1).section(';', 0, 0).contains("history coded after itself"); };
        const bool b1 = bit(a1), b0 = bit(a0);
        tx = edit(tx, 1); put(src + "/k.txt", tx);
        run({"-q", "--sync", src, a1});
        const bool b1t = bit(a1), r1 = sumat(a1, 2, "k.txt") == sha(tx) && sumat(a1, 1, "r.bin") == sha(get(src + "/r.bin")) && run({"-v", a1}).rc == 0;
        chk(!b1 && b0 && b1t && r1, QString("the bit exact (--sync): a file gaining nothing from its earlier version, no bit (1.2.90's rule, the bit set when a file is planned: %1); a text edit after it, the bit; both read back").arg(b0 ? "yes" : "no"));
        // jrnapp, no peek: the stream read ahead
        using Z = stratazip::Archiver;
        auto jw = [&](const QString& a, const QByteArray& path, const QByteArray& b) {
            Z::idx x;
            { QFile f(a); if (!f.open(QIODevice::ReadOnly) || !Z().idxopn(f, x).oky_) return false; }
            const auto fi = x.byp_.find(path);
            if (fi == x.byp_.end()) return false;
            Z::jmbr j;
            j.jk_ = Z::jwrt; j.m_ = x.ent_[fi->second].m_; j.m_.ref_ = 0; j.m_.siz_ = quint64(b.size());
            const QByteArray h = QCryptographicHash::hash(b, QCryptographicHash::Sha256);
            std::memcpy(j.m_.sha_.data(), h.constData(), 32);
            qint64 at = 0;
            return Z().jrnapp(a, {j}, [&](size_t, quint8* o, qint64 n) -> qint64 { const qint64 k = std::min<qint64>(n, b.size() - at); std::memcpy(o, b.constData() + at, size_t(k)); at += k; return k; }).oky_;
        };
        const QByteArray rb = rnd(6000);
        const bool w1 = jw(a2, "r.bin", rb), bj = bit(a2);
        const QByteArray t2 = edit(get(src + "/k.txt"), 2);
        const bool w2 = jw(a2, "k.txt", t2), bjt = bit(a2);
        const bool r2 = sumat(a2, 2, "k.txt") == sha(t2) && sumat(a2, 1, "r.bin") == sha(rb) && run({"-v", a2}).rc == 0;
        chk(w1 && w2 && !bj && bjt && r2 && hstblocks(a2) >= 1, QString("the bit exact (jrnapp, the drive's way, its stream read ahead): random bytes, no bit; a text edit, the bit (%1 block(s) after earlier versions); both read back").arg(hstblocks(a2)));
    }
    // 11. the phantom path, closed both ways. STRATAZIP_CKPPHN, a test switch, has
    //     an open from a commit index read it as if wrong (its first stored file renamed: a path the journal never knew),
    //     in memory, so the archive holds only good indexes. A writer without the check (STRATAZIP_NOCKPSEE) then syncs a tombstone for the
    //     phantom: the whole replay takes it as nothing, every file reads right, -v names it and stays clean, compaction
    //     folds it away saying so. This build's writer finds the mismatch (the segment header names another path), opens
    //     again by the whole replay, leaves the tombstone out, and its commit carries a commit index made from the whole
    //     replay (an index every 3 commits, so commit #5 would carry none; the archive of a writer without the check the control): -v clean
    //     with nothing to name, and the next open starts from that index.
    {
        const QString src = D + "/ph.d", a3 = D + "/ph3.stz", a4 = D + "/ph4.stz";
        QDir().mkpath(src);
        put(src + "/a.txt", doc(41, 200)); put(src + "/b.txt", doc(42, 200)); put(src + "/c.txt", doc(43, 200));
        run({"-q", "-c", src, a3});
        for (int i = 0; i < 4; ++i) { put(src + "/c.txt", edit(get(src + "/c.txt"), 60 + i)); run({"-q", "--sync", src, a3}, {"STRATAZIP_CKP=3"}); }
        QFile::copy(a3, a4);
        put(src + "/c.txt", edit(get(src + "/c.txt"), 70));
        const out s3 = run({"--sync", src, a3}, {"STRATAZIP_CKP=3", "STRATAZIP_CKPPHN=1", "STRATAZIP_NOCKPSEE=1"});
        const out s4 = run({"--sync", src, a4}, {"STRATAZIP_CKP=3", "STRATAZIP_CKPPHN=1"});   // an index every 3: commit #5 would carry none
        auto whole = [&](const QString& a) {
            for (const char* p : {"a.txt", "b.txt", "c.txt"}) {     // the present by the whole replay (STRATAZIP_NOCKP)
                const QString o = a + ".get";
                QFile::remove(o);
                if (run({"--get", a, QString::fromLatin1(p), o}, {"STRATAZIP_NOCKP=1"}).rc != 0 || !QFileInfo::exists(o) || sha(get(o)) != sha(get(src + "/" + p))) return false;
            }
            return true;
        };
        const out v3 = run({"-v", a3}), v4 = run({"-v", a4});
        const bool ph3 = v3.rc == 0 && v3.all().contains("taken as nothing") && v3.all().contains("a.txt.phantom") && whole(a3);
        const bool hl4 = s4.rc == 0 && s4.e.contains("opened again by the whole replay") && s4.e.contains("a.txt.phantom") && v4.rc == 0 && !v4.all().contains("taken as nothing") && whole(a4);
        const QString n4 = QString::fromUtf8(run({"--info", a4}).o);
        const QString i4 = n4.section("commit index: ", 1).section('\n', 0, 0);
        const QString n3 = QString::fromUtf8(run({"--info", a3}).o);   // the control: a writer without the check, no index in its commit
        const bool nx4 = n4.section("journal: ", 1).section(' ', 0, 0) == "5" && i4.contains("the newest in commit #5;") && n3.section("commit index: ", 1).section('\n', 0, 0).contains("the newest in commit #4;");
        const out c3 = run({"--compact", a3});
        const bool cp3 = c3.rc == 0 && c3.all().contains("taken as nothing") && run({"-v", a3}).rc == 0 && whole(a3);
        chk(s3.rc == 0 && ph3 && cp3,
            "the phantom path, the reader's rule: a writer without the check, given a wrong index, writes a tombstone for a path not in the tree; the whole replay takes it as nothing, every file right, -v names it (" + QString::fromUtf8(v3.o).section("taken as nothing", 0, 0).right(60).simplified() + "...), compaction folds it away saying so");
        chk(hl4 && nx4,
            "the phantom path, the writer's check: this build finds the header naming another path, opens again by the whole replay, leaves the tombstone out, and heals the archive (its commit carries a commit index: " + i4.left(60) + "); -v clean, nothing to name");
    }
    // 7. The reader given damaged version-3 blocks, the archive made to hold them as written (each entry's SHA-256
    //    and its commit's copies made good): a byte of the header (version, coder, count, the k, the length, the level)
    //    or of the block set at random. Every read finishes; none gives bytes other than those written (the block's
    //    CRC of its decoded bytes refuses a wrong decode, the file's SHA-256 behind it).
    {
        const hst a = make(D, "hx", 10, 4, {}, 400);
        const QByteArray g = get(a.arc);
        const std::vector<rec> all = frame(g), rs = v3recs(g);
        std::mt19937 rng(20261208u);
        int tries = 0, crash = 0, wrong = 0, read = 0, refused = 0;
        const QString f = D + "/hx-bad.stz";
        for (int t = 0; t < 300 && !rs.empty(); ++t) {
            QByteArray b = g;
            const rec r = rs[rng() % rs.size()];
            const quint32 at = (rng() % 3) ? rng() % std::min<quint32>(r.enc, 8) : rng() % r.enc;   // mostly the header
            const quint8 v = (rng() % 4) ? quint8(rng()) : quint8(t % 4 == 0 ? 0 : t % 4 == 1 ? 0xFF : t % 4 == 2 ? 1 : 200);
            if (quint8(b[int(r.at + 13 + at)]) == v) continue;
            b[int(r.at + 13 + at)] = char(v);
            commitfix(b, all, r.at);
            put(f, b);
            ++tries;
            const int k = int(rng() % a.sum.size());
            for (const auto& [p, sh] : a.sum[size_t(k)]) {
                out o;
                const QByteArray got = sumat(f, k, p, {}, &o);
                if (o.crash) ++crash;
                else if (got.isEmpty()) ++refused;
                else if (got != sh) ++wrong;
                else ++read;
            }
            if (t % 10 == 0 && run({"-v", f}).crash) ++crash;
        }
        chk(rs.size() >= 10 && tries >= 250 && crash == 0 && wrong == 0 && refused > 0,
            QString("the reader given %1 damaged version-3 blocks held as written: no crash, no wrong bytes (%2 reads refused, %3 read right)").arg(tries).arg(refused).arg(read));
    }
}

} // namespace q05
