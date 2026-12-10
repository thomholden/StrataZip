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
// no crash, no wrong bytes. Run alone by --test-q5. Signed.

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
    for (const char* v : {"STRATAZIP_NOHST", "STRATAZIP_HSTSHA", "STRATAZIP_HSTLIN", "STRATAZIP_HSTCAP", "STRATAZIP_HSTNOCM", "STRATAZIP_NONAMES", "STRATAZIP_WRITER"}) e.remove(v);
    for (const QString& v : env) e.insert(v.section('=', 0, 0), v.section('=', 1));
    p.setProcessEnvironment(e);
    p.start(QCoreApplication::applicationFilePath(), a);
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
        chk(hstblocks(a.arc) >= 40 && hstreads(a.arc) >= 2 && hstreads(a.arc) <= 5,
            QString("the writer's chains: skip-delta, so commit 24's read decodes %1 version(s) (24 = 11000 in binary: 3), %2 blocks after earlier versions").arg(hstreads(a.arc)).arg(hstblocks(a.arc)));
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
        chk(ba == 0 && bn == 0 && idx && hstblocks(a.arc) >= 30 && run({"-v", a.arc}).rc == 0,
            QString("opened from a commit index: every commit of 19 reads back, from the index and by the whole replay (%1; %2 blocks after earlier versions)").arg(ba ? "first wrong: " + f1 : QStringLiteral("none wrong")).arg(hstblocks(a.arc)));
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
