// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// R1a-2's checks inside the program: the tables' writer (table.h) on
// names no folder here can hold; and the seal's audit (audit.h), first shown to see every place a
// string can be in the plain tree, then finding nothing from inside a lock without its key: in the archive as a lock
// lives in it (its files, its history, its index, its sync records), after a compaction with the lock shut and
// after one with it open, whose summaries are one, byte for byte; and nothing of one lock with another's key.
// The tables against the archives they list are lab/tr1a.sh's, by lab/tabchk.py. Run alone by --test-r1a, and by
// every tier. R1a-3's: the command line's table (options.h) against the parser. Signed.

#include "stratazip.h"
#include "audit.h"
#include "codes.h"
#include "options.h"
#include "platform.h"
#include "seal.h"
#include "sync.h"
#include "table.h"
#include "testswitch.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRandomGenerator>
#include <QTemporaryDir>

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <thread>

namespace r01 {

using Z = stratazip::Archiver;
using chkf = std::function<void(bool, const QString&)>;

struct out { int rc = -1; QByteArray o, e; };

static out
run(const QStringList& a, const QStringList& env = {}) {
    QProcess p;
    QProcessEnvironment e = QProcessEnvironment::systemEnvironment();
    for (const QString& v : env) e.insert(v.section('=', 0, 0), v.section('=', 1));
    p.setProcessEnvironment(e);
    p.start(QCoreApplication::applicationFilePath(), a);
    p.waitForFinished(3600000);
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1, p.readAllStandardOutput(), p.readAllStandardError()};
}

static bool
put(const QString& f, const QByteArray& b) { QDir().mkpath(QFileInfo(f).absolutePath()); QFile q(f); return q.open(QIODevice::WriteOnly | QIODevice::Truncate) && q.write(b) == b.size(); }

static std::shared_ptr<stratazip::sel::rng>
ring(const stratazip::sel::sbf* pw) { auto r = std::make_shared<stratazip::sel::rng>(); r->pwd_ = pw; return r; }

static void
tables(const chkf& chk) {
    namespace T = stratazip::tab;
    auto one = [](T::fmt f, const QByteArray& n) {
        QBuffer b;
        if (!b.open(QIODevice::WriteOnly)) return QByteArray("?");
        T::wrt w(b, f, {"path", "n", "escaped"}, true);
        w.row({T::nam(n), T::num(~quint64(0))});
        const QByteArray d = b.data();
        return f == T::csv ? d.mid(d.indexOf('\n') + 1) : d;
    };
    struct cas { QByteArray n, j, c; };                    // a name, its JSON row, its CSV row
    const QByteArray N = "18446744073709551615";
    auto jr = [&](const QByteArray& p, bool x) { return "{\"path\":\"" + p + "\",\"n\":" + N + ",\"escaped\":" + (x ? "true" : "false") + "}\n"; };
    auto cr = [&](const QByteArray& p, bool x) { return p + "," + N + "," + (x ? "true" : "false") + "\n"; };
    const std::vector<cas> t = {
        {"plain", jr("plain", false), cr("plain", false)},
        {"a\\b", jr("a\\\\b", false), cr("a\\b", false)},
        {"a,\"b\"", jr("a,\\\"b\\\"", false), cr("\"a,\"\"b\"\"\"", false)},
        {" a", jr(" a", false), cr("\" a\"", false)},
        {"caf\xc3\xa9 \xf0\x9f\x98\x80", jr("caf\xc3\xa9 \xf0\x9f\x98\x80", false), cr("caf\xc3\xa9 \xf0\x9f\x98\x80", false)},
        {"a\nb\\", jr("a\\nb\\\\", false), cr("a\\nb\\\\", true)},                       // a line break: JSON's own escape; CSV the printer's, the backslash doubled
        {"a\x1b\x7f", jr("a\\u001b\\u007f", false), cr("a\\x1b\\x7f", true)},
        {"a\xc2\x85", jr("a\\u0085", false), cr("a\\xc2\\x85", true)},
        {"a\xe2\x80\xa8", jr("a\\u2028", false), cr("a\\xe2\\x80\\xa8", true)},
        {"\xef\xbb\xbf" "a", jr("\\ufeffa", false), cr("\\xef\\xbb\\xbfa", true)},
        {"a\xff\\", jr("a\\\\xff\\\\\\\\", true), cr("a\\xff\\\\", true)},              // not UTF-8: the printer's form in both, and said
        {"a\xed\xa0\x80", jr("a\\\\xed\\\\xa0\\\\x80", true), cr("a\\xed\\xa0\\x80", true)},   // a surrogate's bytes
        {"a\xc0\xaf", jr("a\\\\xc0\\\\xaf", true), cr("a\\xc0\\xaf", true)},             // an overlong slash
        {"a\xe2\x82", jr("a\\\\xe2\\\\x82", true), cr("a\\xe2\\x82", true)},             // cut short
    };
    QStringList bad;
    for (const cas& c : t) {
        const QByteArray j = one(T::jsl, c.n), v = one(T::csv, c.n);
        if (j != c.j) bad << "JSON " + QString::fromLatin1(j.toPercentEncoding());
        if (v != c.c) bad << "CSV " + QString::fromLatin1(v.toPercentEncoding());
        QJsonParseError e;
        const QJsonObject o = QJsonDocument::fromJson(j, &e).object();
        if (e.error != QJsonParseError::NoError || (!o["escaped"].toBool() && o["path"].toString().toUtf8() != c.n && !c.n.startsWith("\xef\xbb\xbf"))) bad << "Qt reads another name from " + QString::fromLatin1(j.toPercentEncoding());
    }
    chk(bad.isEmpty(), QString("R1a the tables: %1 names (quotes, commas, control characters, separators, bytes that are not UTF-8) in JSON Lines and CSV: exact where the form carries them, else the printer's form and escaped true; one line each; a number of 64 bits whole").arg(t.size())
        + (bad.isEmpty() ? QString() : ": " + bad.join("; ")));
    chk(T::tim(0) == "1970-01-01T00:00:00.000000000Z" && T::tim(-1) == "1969-12-31T23:59:59.999999999Z" && T::tim(1767335645123456789ll) == "2026-01-02T06:34:05.123456789Z"
            && T::tim(std::numeric_limits<qint64>::max()) == "2262-04-11T23:47:16.854775807Z" && T::tim(std::numeric_limits<qint64>::min()) == "1677-09-21T00:12:43.145224192Z",
        "R1a the tables: a time to the nanosecond in UTC, before 1970 too, to both ends of 64 bits");
}

static void
audit(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path();
    const QByteArray noise = [] { QByteArray b; quint64 s = 88172645463325252ull; for (int i = 0; i < 6000; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; b += char(s >> 24); } return b; }();

    // 1. The audit sees: a string put in each place the plain tree has one is found there, by that place's name.
    {
        const QString w = D + "/w1", a = D + "/a1.stz";
        put(w + "/dir/zylograph-name.txt", "first zylograph-text of the file\n");
        put(w + "/dir/zylograph-gone.txt", "to be deleted\n");
        QFile::link("zylograph-target", w + "/lnk");
        put(w + "/noise.bin", noise);
        const QStringList env = {"STRATAZIP_WRITER=zylograph-writer"};
        const out c = run({"-c", w, a, "--index"}, env);
        const out s0 = run({"--sync", w, a, "--two-way", "--replica", "zylograph-replica"}, env);   // the folder known, so what follows is a change and a deletion
        QFile::remove(w + "/dir/zylograph-gone.txt");
        put(w + "/dir/zylograph-name.txt", "second zylograph-later of the file\n");
        const out s = run({"--sync", w, a, "--two-way", "--replica", "zylograph-replica"}, env);
        QString why;
        size_t n = 0;
        const auto f = stratazip::aud::fnd(a, nullptr, {{"name", "zylograph-name.txt"}, {"gone", "zylograph-gone.txt"}, {"target", "zylograph-target"}, {"old", "zylograph-text"}, {"new", "zylograph-later"},
            {"writer", "zylograph-writer"}, {"replica", "zylograph-replica"}, {"term", "zylograph"}, {"noise", noise.mid(3000, 40)}, {"nothing", "zylograph-nowhere"}}, why, &n);
        auto at = [&](const char* k, const char* p) { const auto i = f.find(k); return i != f.end() && std::any_of(i->second.begin(), i->second.end(), [&](const QString& q) { return q.contains(QLatin1String(p)); }); };
        QStringList bad;
        for (const auto& [k, p] : std::vector<std::pair<const char*, const char*>>{{"name", "the tree's), a name"}, {"gone", "the tree's), a name"}, {"target", "a link's target"}, {"old", "the tree's), its data"},
                 {"new", "the tree's), its data"}, {"writer", "label"}, {"writer", "cells"}, {"replica", "the attic's), its data"}, {"term", "a term"}, {"name", "a document"}, {"noise", "its data"}, {"noise", "record at"}})
            if (!at(k, p)) bad << QString("%1 not seen as \"%2\"").arg(k, p);
        if (f.count("nothing")) bad << "a string that is nowhere, found";
        run({"--compact", a}, env);
        const auto g = stratazip::aud::fnd(a, nullptr, {{"name", "zylograph-name.txt"}}, why);
        if (!why.isEmpty() || !g.count("name") || !g.at("name").contains("the compaction summary")) bad << "the summary's paths not seen " + why;
        if (c.rc || s0.rc || s.rc) bad << QString("-c ended %1, --sync %2: ").arg(c.rc).arg(s.rc) + QString::fromUtf8(c.e + s.e).trimmed();
        chk(c.rc == 0 && s.rc == 0 && why.isEmpty() && bad.isEmpty(), QString("R1a the seal's audit sees: a string in a name, a deletion, a link's target, an earlier version's data and the last's, a writer's label, a replica's record in the attic, "
            "the search index (a document, a term) and the compaction summary is found, each by its place; %1 pieces decoded").arg(n) + (bad.isEmpty() ? QString() : ": " + bad.join("; ")) + (why.isEmpty() ? QString() : " (" + why + ")"));
        // A tail no commit reaches, and a byte changed, are never taken for an absence.
        QFile q(a);
        const qint64 z0 = QFileInfo(a).size();
        bool t = q.open(QIODevice::Append) && q.write(QByteArray(200, 'x')) == 200;
        q.close();
        stratazip::aud::fnd(a, nullptr, {}, why);
        t = t && !why.isEmpty();
        QFile::resize(a, z0);
        stratazip::aud::fnd(a, nullptr, {}, why);
        t = t && why.isEmpty() && q.open(QIODevice::ReadWrite) && q.seek(130) && q.write("\xA5", 1) == 1;
        q.close();
        stratazip::aud::fnd(a, nullptr, {}, why);
        chk(t && !why.isEmpty(), "R1a the seal's audit: an archive with a tail, or a byte changed, is said not to be read whole (never \"nothing found\")");
    }

    // 2. A lock lived in: files sealed, a history made inside it, the search index and two folders' sync records.
    {
        const QString w = D + "/w2", a = D + "/a2.stz", p1 = D + "/pw1", p2 = D + "/pw2";
        put(p1, "audit one\n"); put(p2, "audit two\n");
        const QByteArray c1 = "the quillfeather ledger, first state: marmoset 4471 owed to the vicarage\n", c2 = "the quillfeather ledger, second state: marmoset 9983 paid in thimbles\n",
                         c3 = "a brindlewick letter that only the second lock may show\n";
        put(w + "/open/readme.txt", "in plain view\n"); put(w + "/open/noise.bin", noise);
        put(w + "/vault/keep.txt", "a first file, so the folder can be sealed\n"); put(w + "/other/keep.txt", "and this one's\n");
        const QStringList k1 = {"-p", "--pwfile", p1}, kdf = {"--kdf", "interactive"};
        bool ok = run({"-c", w, a, "--index"}).rc == 0;
        ok = ok && run(QStringList{"--seal", a, "vault", "--lock", "one", "--pwfile", p1} + kdf).rc == 0 && run(QStringList{"--seal", a, "other", "--lock", "two", "--pwfile", p2} + kdf).rc == 0;
        // From here on what is written under vault/ is born in the lock: no plain copy of it was ever in the file.
        put(w + "/vault/quillfeather-ledger.txt", c1); put(w + "/vault/deep/brocade-names.txt", "nothing much\n"); QFile::link("tamarisk-target", w + "/vault/lnk");
        ok = ok && run(QStringList{"--sync", w, a, "--two-way", "--replica", "R", "--plain-ok"} + k1).rc == 0;
        put(w + "/vault/quillfeather-ledger.txt", c2); QFile::remove(w + "/vault/deep/brocade-names.txt"); put(w + "/open/readme.txt", "in plain view, twice\n");
        ok = ok && run(QStringList{"--sync", w, a, "--two-way", "--replica", "R", "--plain-ok", "--index"} + k1).rc == 0;
        const QString wb = D + "/w3";                      // the second lock's own file, by its own key
        QDir().mkpath(wb);
        const out x = run({"-d", a, wb, "-p", "--pwfile", p2});
        put(wb + "/other/brindlewick-letter.txt", c3);
        ok = ok && (x.rc == 0 || x.rc == 4) && run({"--sync", wb, a, "-p", "--pwfile", p2, "--plain-ok", "--confirm-deletions"}).rc == 0;

        const stratazip::sel::sbf s1("audit one", 9), s2("audit two", 9);
        std::vector<stratazip::aud::ndl> n1 = stratazip::aud::ins({"vault/quillfeather-ledger.txt", "vault/deep/brocade-names.txt"}, {c1, c2});
        n1.push_back({"a sealed link's target", "tamarisk-target"});
        n1.push_back({"a sealed file's word (the index)", "thimbles"});
        const std::vector<stratazip::aud::ndl> n2 = stratazip::aud::ins({"other/brindlewick-letter.txt"}, {c3});
        size_t n = 0;
        QString e = stratazip::aud::chk(a, ring(&s1), n1, &n);
        if (e.isEmpty()) e = stratazip::aud::chk(a, ring(&s2), n2);
        chk(ok && e.isEmpty(), QString("R1a the seal's rule: an archive a lock lives in (files made, changed and deleted inside it, its index, its sync records): nothing from inside found without the key in %1 pieces decoded; with it, all of it").arg(n) + (e.isEmpty() ? QString() : ": " + e));
        QString y1, y2;
        const auto f12 = stratazip::aud::fnd(a, ring(&s1), n2, y1), f21 = stratazip::aud::fnd(a, ring(&s2), n1, y2);
        chk(y1.isEmpty() && y2.isEmpty() && f12.empty() && f21.empty(), "R1a the seal's rule: between two locks: one's key finds nothing of the other's" + (f12.empty() && f21.empty() ? QString() : ": " + (f12.empty() ? f21 : f12).begin()->first));

        // 3. Compacted with the lock shut, and with it open: one summary, and the rule kept by both.
        const QString sh = D + "/shut.stz", op = D + "/open.stz";
        QFile::copy(a, sh); QFile::copy(a, op);
        const out r1 = run({"--compact", sh}), r2 = run(QStringList{"--compact", op} + k1);
        const QByteArray m1 = stratazip::aud::sum(sh), m2 = stratazip::aud::sum(op);
        QString e1 = stratazip::aud::chk(sh, ring(&s1), stratazip::aud::ins({"vault/quillfeather-ledger.txt"}, {c2})), e2 = stratazip::aud::chk(op, ring(&s1), stratazip::aud::ins({"vault/quillfeather-ledger.txt"}, {c2}));
        chk(r1.rc == 0 && r2.rc == 0 && !m1.isEmpty() && m1 == m2 && e1.isEmpty() && e2.isEmpty(),
            QString("R1a the seal's rule: the compaction summary made with the lock open is the one made with it shut (%1 bytes), and nothing from inside is in either archive").arg(m1.size())
                + (m1 == m2 ? QString() : " NOT the same") + (e1.isEmpty() ? QString() : "; shut: " + e1) + (e2.isEmpty() ? QString() : "; open: " + e2));
        // 4. What the guide says of a seal just made: the plain copy stays until a compaction, and the audit is what sees it.
        const QString b = D + "/a4.stz";
        put(D + "/w4/hr/gossamer-payroll.txt", "gossamer payroll, in clear before it was sealed\n"); put(D + "/w4/x", "x\n");
        ok = run({"-c", D + "/w4", b}).rc == 0 && run(QStringList{"--seal", b, "hr", "--lock", "one", "--pwfile", p1} + kdf).rc == 0;
        const auto nb = stratazip::aud::ins({"hr/gossamer-payroll.txt"}, {"gossamer payroll, in clear before it was sealed\n"});
        const QString before = stratazip::aud::chk(b, ring(&s1), nb);
        ok = ok && run({"--compact", b}).rc == 0;
        const QString after = stratazip::aud::chk(b, ring(&s1), nb);
        chk(ok && before.startsWith("found without the key") && after.isEmpty(), "R1a the seal's rule: files sealed where they stood are in clear until a compaction (found), and gone after it, with the lock shut (not found)" + (after.isEmpty() ? QString() : ": " + after));
    }
}

// R1a-3: the table and the parser are one: every option in it is known to the parser and takes the value it says (or
// none), every command has its one-line form and its help, and no option is listed for a command that is not there.
static void
words(const chkf& chk) {
    namespace P = stratazip::opt;
    QTemporaryDir td;
    const QString no = td.path() + "/not-there.stz";
    auto val = [](const char* v) -> QString {
        if (QLatin1String(v) == QLatin1String("<question>")) return "new";   //
        if (QLatin1String(v) == QLatin1String("<column,...>")) return "path";
        if (QLatin1String(v) == QLatin1String("<key,...>")) return "dir";
        if (QLatin1String(v) == QLatin1String("content")) return "content";
        const QByteArray t(v);
        if (t == "<1-10>" || t == "<1-9>") return "3";
        if (t == "<9|11>") return "11";
        if (t.contains('|') && !t.startsWith("<id") && !t.startsWith("<commit")) return QString::fromLatin1(t.mid(1).split('|')[0]);
        if (t == "<n[:sha256]>" || t == "<n>" || t == "<m>" || t == "<percent>" || t == "<seconds>" || t == "<days>" || t == "<words>" || t == "<threads>") return "7";
        if (t == "<KiB>" || t == "<MiB>" || t == "<size>") return "128";
        return "w";
    };
    QStringList bad;
    int n = 0;
    for (const P::opt& o : P::opts) {
        for (const QString& w : QString::fromLatin1(o.nam_).split(' ')) {
            if (w == "--exclude-from") continue;           // read as it is parsed: its file is not there, and it says so
            ++n;
            QStringList a = {"--info", no, w};
            if (w == "--pubkey") a = QStringList{"-v", no, w};
            if (o.val_) a << val(o.val_);
            const out r = run(a);
            if (r.rc != 2 || r.e.contains("optunkusg") || r.e.contains("optvalusg") || r.e.contains("cmdargusg")) bad << w + ": " + QString::fromUtf8(r.e.trimmed()).left(120);
            if (o.val_ && w != "--pubkey") { const out q = run({"--info", no, w}); if (!q.e.contains("[optvalusg]")) bad << w + " with no value: " + QString::fromUtf8(q.e.trimmed()).left(120); }
        }
        for (const QString& k : QString::fromLatin1(o.who_).split(' '))
            if (k != "*" && !P::keycmd(k.section(':', 0, 0).toLatin1().constData())) bad << QString::fromLatin1(o.nam_) + ": goes with " + k + ", which is no command";
    }
    int m = 0;
    for (const P::cmd& c : P::cmds) {
        const QString w = QString::fromLatin1(c.nam_).section(' ', 0, 0);
        const out h = run({"--help", w});
        ++m;
        if (h.rc != 0 || !h.o.startsWith("usage: stratazip " + w.toUtf8()) || !h.e.isEmpty()) bad << "--help " + w;
        bool sec = false;
        for (const char* s : P::secs) sec = sec || !std::strcmp(s, c.sec_);
        if (!sec) bad << w + ": its section is not one of the help's";
    }
    const out s = run({"--help"}), all = run({"--help", "all"}), z = run({}), u = run({"--help", "frob"}), t = run({"--sync", "--help"});
    int wid = 0;
    for (const QByteArray& l : s.o.split('\n')) wid = std::max(wid, int(QString::fromUtf8(l).size()));
    for (const P::opt& o : P::opts) if (!all.o.contains(QByteArray("\n  ") + QByteArray(o.nam_).split(' ')[0])) bad << QString("--help all lacks ") + o.nam_;
    chk(bad.isEmpty(), QString("R1a the command line's table: %1 option words known to the parser, each taking the value it says; %2 commands, each with its help").arg(n).arg(m) + (bad.isEmpty() ? QString() : ": " + bad.mid(0, 6).join(" | ")));
    chk(s.rc == 0 && s.o.count('\n') <= 30 && wid <= 84 && s.o.contains("--help all") && z.rc == 2 && z.o == s.o && all.o.size() > 5 * s.o.size() && u.rc == 2 && u.e.contains("[optvalusg]") && t.rc == 0 && t.o.startsWith("usage: stratazip --sync"),
        QString("R1a the help: short on one screen (%1 lines, %2 wide), the same with no words at all (2); --help all; --help <command> and <command> --help; a word it does not know refused").arg(s.o.count('\n')).arg(wid));
}

// R1e-1 (22.140): what a lock says it is for: its record's bytes, and where they may be read.
void
claims(const chkf& chk) {
    using Z = stratazip::Archiver;
    const std::set<QByteArray> all{QByteArray()};
    const std::set<QByteArray> c{"a", "hr/pay", QByteArray("n\xffx/\xe2\x82\xac"), QByteArray(300, 'q')};
    const QByteArray d = Z::clmput(c);
    int less = 0, n = 0;
    for (int i = 0; i < d.size(); ++i) {                   // cut short, and each byte changed: read as written, or as everything; never as nothing
        ++n;
        if (Z::clmget(d.left(i)) != all) ++less;
        for (const int b : {0x01, 0x80, 0xff}) { QByteArray e = d; e[i] = char(quint8(e[i]) ^ b); ++n; if (Z::clmget(e).empty()) ++less; }
    }
    QByteArray v2 = d; v2[0] = 2;
    chk(Z::clmget(d) == c && Z::clmget(Z::clmput({})).empty() && Z::clmget(Z::clmput(all)) == all && Z::clmget(v2) == all && Z::clmget(d + "x") == all && less == 0
        && Z::clmget(Z::clmput({"../up"})) == all && Z::clmget(QByteArray("\x01\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 10)) == all,
        QString("R1e a lock's record of what it is for: kept to the byte; cut or changed in %1 ways, of a later version, or with an unsafe path, it is read as everything or as other paths, never as nothing (%2)").arg(n).arg(less));

    QTemporaryDir td;
    const QString D = td.path(), a = D + "/a.stz", pw = D + "/pw";
    stratazip::sel::sbf s1(6);
    std::memcpy(s1.dat(), "claims", 6);
    bool ok = put(pw, "claims\n") && put(D + "/t/pub/open.txt", "open\n") && put(D + "/t/cindermoor-vault/x.txt", "sealed\n");
    const QStringList k{"--pwfile", pw};
    ok = ok && run({"-c", D + "/t", a, "-q"}).rc == 0 && run(QStringList{"--seal", a, "cindermoor-vault", "--lock", "L", "--kdf", "interactive"} + k).rc == 0;
    ok = ok && QDir(D + "/t/cindermoor-vault").removeRecursively() && run(QStringList{"--sync", D + "/t", a, "-q", "--confirm-deletions"} + k).rc == 0 && run(QStringList{"--compact", a, "-q"} + k).rc == 0;
    const auto nd = stratazip::aud::ins({"cindermoor-vault"}, {});
    const QString e = stratazip::aud::chk(a, ring(&s1), nd);     // its files gone, its history folded: the name is only in the lock's record now
    ok = ok && put(D + "/t/cindermoor-vault/again.txt", "again\n") && run(QStringList{"--sync", D + "/t", a, "-q"} + k).rc == 0;
    const QString g = stratazip::aud::chk(a, ring(&s1), stratazip::aud::ins({"cindermoor-vault/again.txt"}, {}));
    chk(ok && e.isEmpty() && g.isEmpty(), QString("R1e the seal's rule: a sealed folder deleted and compacted away: its name is in its lock's record alone, and nowhere without the key; made again, it is sealed") + (e.isEmpty() ? QString() : "; " + e) + (g.isEmpty() ? QString() : "; made again: " + g));

    // A sealed path leaves the sync's records too, with the text a merge would have needed of it.
    const QString b = D + "/b.stz", u = D + "/u";
    const QByteArray t1("tallowmere first text, a line of it\n"), t2("tallowmere second text, a line of it\n");
    bool o2 = put(u + "/pub.txt", "open\n") && put(u + "/marrowgate.txt", t1) && run({"--sync", u, b, "--two-way", "-q"}).rc == 0 && put(u + "/marrowgate.txt", t2) && run({"--sync", u, b, "--two-way", "-q"}).rc == 0
        && run(QStringList{"--seal", b, "marrowgate.txt", "--lock", "L", "--kdf", "interactive"} + k).rc == 0 && run(QStringList{"--compact", b, "-q"} + k).rc == 0;
    const QString h = stratazip::aud::chk(b, ring(&s1), stratazip::aud::ins({"marrowgate.txt"}, {t2}));
    chk(o2 && h.isEmpty(), QString("R1e a file sealed in an archive a folder is synced with both ways: after a compaction its name and text are nowhere without the key, the sync's records among them") + (h.isEmpty() ? QString() : ": " + h));
}

// R1f (22.147): what a sync leaves out, remembered by the archive: its list framed, kept to, added to, taken back,
// fused, compacted; under the lock where everything is, and nowhere without the key then; a lock given a new key.
void
excls(const chkf& chk) {
    std::vector<QByteArray> a{"a", "", "*.b\n", QByteArray(300, 'x')}, b;
    const QByteArray d = Z::excput(a);
    int bad = 0;
    for (int n = 0; n < d.size(); ++n) { std::vector<QByteArray> c{"kept"}; if (Z::excget(d.left(n), c) || c.size() != 1) ++bad; }
    chk(Z::excget(d, b) && a == b && !bad && !Z::excget(d + 'x', b) && !Z::excget(QByteArray("\x02\x00", 2), b) && !Z::excbig(a) && Z::excbig(std::vector<QByteArray>(400, QByteArray(100, 'p'))),
        QString("R1f exclusions: the list reads back as written; cut anywhere (%1 lengths), or of a later version, it is refused and nothing taken from it").arg(d.size()));

    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", u = D + "/u", x = D + "/x.stz", y = D + "/y.stz", s = D + "/s.stz", pw = D + "/pw", p2 = D + "/p2";
    stratazip::sel::sbf s1(6);
    std::memcpy(s1.dat(), "exclus", 6);
    const QStringList k{"--pwfile", pw}, k2{"--key", D + "/kb.key", "--pwfile", p2};
    bool ok = put(pw, "exclus\n") && put(p2, "second\n") && put(t + "/a", "a\n") && put(t + "/hushed", "no\n");
    auto lst = [&](const QString& arc, const QStringList& m = {}) {   // what --info says is left out, and whether there is a list it cannot read
        const QJsonObject o = QJsonDocument::fromJson(run(QStringList{"--info", arc, "--json"} + m).o).object();
        std::function<QString(const QJsonValue&)> f = [&](const QJsonValue& v) -> QString {
            if (v.isArray()) { for (const QJsonValue& i : v.toArray()) if (const QString r = f(i); !r.isNull()) return r; return {}; }
            const QJsonObject q = v.toObject();
            if (q.contains("excluded")) { QStringList l; for (const QJsonValue& i : q["excluded"].toArray()) l << i.toString(); return l.join(' ') + (q["excluded_unread"].toBool() ? "?" : "") + "."; }
            for (const QJsonValue& i : q) if (const QString r = f(i); !r.isNull()) return r;
            return {};
        };
        return f(o);
    };
    auto has = [&](const QString& arc, const QByteArray& p, const QStringList& m = {}) { return run(QStringList{"--list", arc, "--jsonl"} + m).o.contains("\"path\":\"" + p + "\""); };
    const out c = run({"-c", t, x, "-q", "--exclude", "hushed"});
    ok = ok && put(t + "/dir/m", "no\n");
    const out c1 = run({"--sync", t, x, "--exclude", "dir"}), c2 = run({"--sync", t, x});
    chk(ok && c.rc == 0 && c.e.contains("[excchgnte]") && c1.rc == 0 && c1.e.contains("[excchgnte]") && c2.rc == 0 && !c2.e.contains("exc") && lst(x) == "hushed dir." && has(x, "a") && !has(x, "hushed") && !has(x, "dir/m"),
        "R1f exclusions: one given to -c and one to a sync are remembered, each said once, and a sync given none keeps to both");
    ok = QFile::copy(x, y) && run({"--sync", t, x, "-q", "--exclude", "one"}).rc == 0 && run({"--sync", t, y, "-q", "--exclude", "two", "--no-exclude", "dir"}).rc == 0;
    const out m = run({"--merge", x, y});
    ok = ok && run({"--compact", x, "-q"}).rc == 0;
    const out e = run({"--sync", t, x, "--no-exclude", "nothing"});
    chk(ok && m.rc == 0 && lst(x) == "hushed one two." && has(x, "dir/m") && e.rc == 2 && e.e.contains("[excmisrfs]"),
        QString("R1f exclusions: --merge takes what each copy added and what one took back, a compaction keeps it (%1); one not remembered cannot be taken back").arg(lst(x)));
    ok = QDir().mkpath(u) && put(u + "/hushed", "mine\n") && run({"--sync", u, x, "--two-way", "--replica", "u", "-q"}).rc == 0;
    QFile h(u + "/hushed");
    chk(ok && QFile::exists(u + "/a") && h.open(QIODevice::ReadOnly) && h.readAll() == "mine\n" && !has(x, "hushed"), "R1f exclusions: another folder, both ways: it keeps its own, and takes the rest");

    ok = run(QStringList{"-c", t, s, "-q", "--kdf", "interactive", "--exclude", "hushed"} + k).rc == 0;
    const QString l0 = lst(s), l1 = lst(s, k), a1 = stratazip::aud::chk(s, ring(&s1), stratazip::aud::ins({"hushed"}, {}));
    const out r1 = run({"--sync", t, s}), r2 = run({"--sync", t, s, "--plain-ok"}), r3 = run(QStringList{"--sync", t, s, "--exclude", "later"} + k);
    chk(ok && l0 == "?." && l1 == "hushed." && a1.isEmpty() && r1.rc == 2 && r2.rc == 2 && r2.e.contains("[excclsrfs]") && r3.rc == 0 && lst(s, k) == "hushed later.",
        "R1f exclusions: in an archive sealed whole the list is under the lock, nowhere without the key, and a sync without it is refused, --plain-ok or not");
    ok = run(QStringList{"--sync", t, s, "--two-way", "--replica", "t", "-q"} + k).rc == 0 && run({"--keygen", D + "/kb", "--pwfile", p2, "--kdf", "interactive"}).rc == 0
        && run(QStringList{"--rotate", s, "--lock", "archive", "--to", D + "/kb.pub"} + k).rc == 0;
    const out g = run(QStringList{"--compact", s} + k2);
    chk(ok && g.rc == 0 && lst(s, k2) == "hushed later." && run(QStringList{"--sync", t, s, "--two-way", "--replica", "t"} + k2).rc == 0 && run(QStringList{"-v", s} + k2).rc == 0,
        "R1f --rotate where a folder syncs both ways: the list and what the folder agreed on go under the new key, and the archive compacts");
}

// R1e-2 (22.140): a one-way sync's owners: which are the same, what fills them, what keeps them out, and where
// a name may be read. The owners are a test switch's (STRATAZIP_OWNER), so the names are none of this machine's.
void
owners(const chkf& chk) {
    auto mb = [](quint32 u, quint32 g, const char* un, const char* gn) { Z::mbr m; m.own_ = true; m.uid_ = u; m.gid_ = g; m.usr_ = un; m.grp_ = gn; return m; };
    const Z::mbr a = mb(1000, 100, "bob", "users"), non;
    chk(Z::ownsam(a, mb(1001, 200, "bob", "users")) && !Z::ownsam(a, mb(1000, 100, "ann", "users")) && !Z::ownsam(a, mb(1000, 100, "bob", "staff")) && Z::ownsam(a, mb(1000, 100, "", ""))
        && !Z::ownsam(a, mb(1001, 100, "", "users")) && Z::ownsam(mb(7, 7, "", ""), mb(7, 7, "", "")) && !Z::ownsam(a, non) && Z::ownsam(non, non),
        "R1e owners: the same by name where both have one, whatever the numbers; else by number; known and not known are not the same");

    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", x = D + "/x.stz", s = D + "/s.stz", pw = D + "/pw";
    stratazip::sel::sbf s1(6);
    std::memcpy(s1.dat(), "owners", 6);
    const QStringList k{"--pwfile", pw};
    const QStringList wren{"STRATAZIP_OWNER=5150:5250:wrenfordham:tillerhouse"}, wren2{"STRATAZIP_OWNER=6150:6250:wrenfordham:tillerhouse"}, num{"STRATAZIP_OWNER=5150:5250::"}, larch{"STRATAZIP_OWNER=5150:5250:larchminster:tillerhouse"};
    bool ok = put(pw, "owners\n") && put(t + "/open/a.txt", "open\n") && put(t + "/open/empty", "") && put(t + "/vault/b.txt", "sealed\n") && QFile::link("a.txt", t + "/open/l");
    auto sync = [&](const QString& arc, const QStringList& env, const QStringList& more = {}) { return run(QStringList{"--sync", t, arc} + more, env); };
    // how many paths a sync wrote by their owner alone, -1 if it said none; and that it wrote no file data and nothing else
    auto alone = [](const out& r) { const int i = r.e.indexOf(" by their owner alone; 0 bytes in"); return r.rc != 0 ? -2 : !r.e.contains("0 new, 0 changed (0 patched), 0 same data, 0 deleted;") ? -3 : i < 0 ? 0 : r.e.left(i).mid(r.e.left(i).lastIndexOf(' ') + 1).toInt(); };
    auto who = [&](const QString& arc, const QStringList& more = {}) {   // the names in an archive, one line each kind
        std::map<QByteArray, int> n;
        for (const QByteArray& l : run(QStringList{"--list", arc, "--jsonl"} + more).o.split('\n')) { const QJsonObject o = QJsonDocument::fromJson(l).object(); if (!o.isEmpty()) ++n[(o["user"].toString() + ":" + o["group"].toString() + ":" + (o["uid"].isNull() ? QString() : QString::number(o["uid"].toInt()))).toUtf8()]; }
        QByteArray r;
        for (const auto& [w, c] : n) r += (r.isEmpty() ? "" : " ") + w + "=" + QByteArray::number(c);
        return r;
    };
    // an archive an older sync made (no owners, and no word of keeping them out): the test switch's trees have none
    ok = ok && run({"-c", t, x, "-q"}, {"STRATAZIP_NOOWN=1"}).rc == 0;
    const QByteArray w0 = who(x);
    const out p = sync(x, num, {"-n"}), f1 = sync(x, num), f1b = sync(x, num), f2 = sync(x, wren), f3 = sync(x, wren2), f4 = sync(x, num), f5 = sync(x, larch);
    chk(ok && w0 == "::=6" && alone(p) == 6 && p.o.count("\nO ") + p.o.startsWith("O ") == 6 && alone(f1) == 6 && f1.e.contains("6 path(s) get their owners recorded") && f1.e.contains("[ownaddnte]") && alone(f1b) == 0 && !f1b.e.contains("ownaddnte"),
        QString("R1e owners: an archive with none (%1): the next one-way sync records every path's (%2), no file data, a note that names enter; the one after finds nothing (%3)").arg(QString::fromUtf8(w0)).arg(alone(f1)).arg(alone(f1b)));
    chk(alone(f2) == 6 && !f2.e.contains("ownaddnte") && alone(f3) == 0 && alone(f4) == 0 && alone(f5) == 6 && who(x) == "larchminster:tillerhouse:5150=6",
        QString("R1e owners: a number that has a name now: recorded (%1); the same names under other numbers: nothing (%2); a machine that has no names for them: nothing (%3); another name: recorded (%4)").arg(alone(f2)).arg(alone(f3)).arg(alone(f4)).arg(alone(f5)));

    // kept out: said when the archive is made or compacted, kept to by later syncs and compactions, undone by --owners
    const QString n = D + "/n.stz", m = D + "/m.stz";
    ok = run({"-c", t, n, "-q", "--no-owners"}, wren).rc == 0;
    const out g1 = sync(n, wren), gi = run({"--info", n, "--json"});
    ok = ok && put(t + "/open/new", "new\n");
    const out g2 = sync(n, wren), g3 = run({"--compact", n}, wren), g4 = sync(n, wren);
    const QByteArray wn = who(n);
    const out h1 = sync(n, wren, {"--owners"}), h2 = sync(n, wren);
    chk(ok && alone(g1) == 0 && gi.o.contains("\"owners_kept_out\": true") && g2.rc == 0 && g2.e.contains("1 new,") && g3.rc == 0 && alone(g4) == 0 && wn == "::=7",
        QString("R1e owners: an archive made with --no-owners keeps them out: a plain sync adds none, nor a compaction, nor the sync after it (%1)").arg(QString::fromUtf8(wn)));
    chk(alone(h1) == 7 && !h1.e.contains("ownaddnte") && alone(h2) == 0 && who(n) == "wrenfordham:tillerhouse:5150=7" && run({"--info", n, "--json"}).o.contains("\"owners_kept_out\": false"),
        QString("R1e owners: --owners records them again (%1), and the next plain sync keeps to it").arg(alone(h1)));
    ok = QFile::copy(x, m) && run({"--compact", m, "--no-owners", "-q"}).rc == 0;
    const out i1 = sync(m, wren), i2 = run({"--compact", m, "--owners"}), i3 = sync(m, wren);
    const auto nm = stratazip::aud::ins({"larchminster", "tillerhouse"}, {});
    QString w1;
    ok = ok && put(t + "/open/z", "z\n") && run({"--compact", m, "--no-owners", "-q"}).rc == 0;
    const bool gon = stratazip::aud::fnd(m, nullptr, stratazip::aud::ins({"wrenfordham", "larchminster", "tillerhouse"}, {}), w1).empty() && w1.isEmpty();
    chk(ok && i1.rc == 0 && !i1.e.contains("owner alone") && i2.rc == 0 && alone(i3) == 7 && gon, QString("R1e owners: --compact --no-owners takes them out (nowhere in the archive after it) and keeps them out; --compact --owners undoes it (%1)").arg(alone(i3)));

    // under the seal: a sealed path's owner is read with the key alone; one in clear is, as before, in clear
    ok = run({"-c", t, s, "-q"}, {"STRATAZIP_NOOWN=1"}).rc == 0 && run(QStringList{"--seal", s, "vault", "--lock", "L", "--kdf", "interactive"} + k).rc == 0 && run(QStringList{"--compact", s, "-q"} + k).rc == 0;
    ok = ok && QDir(t + "/open").removeRecursively() && run(QStringList{"--sync", t, s, "-q", "--no-owners", "--confirm-deletions"} + k).rc == 0;
    const out j1 = sync(s, wren, k);
    const auto nw = stratazip::aud::ins({"wrenfordham", "tillerhouse"}, {});
    const QString e1 = stratazip::aud::chk(s, ring(&s1), nw);
    ok = ok && run({"--compact", s, "-q"}).rc == 0;       // the lock shut
    const QString e2 = stratazip::aud::chk(s, ring(&s1), nw);
    ok = ok && put(t + "/vault/c.txt", "later\n") && sync(s, wren, k).rc == 0 && run(QStringList{"--compact", s, "-q"} + k).rc == 0;
    const QString e3 = stratazip::aud::chk(s, ring(&s1), nw);
    chk(ok && alone(j1) == 2 && e1.isEmpty() && e2.isEmpty() && e3.isEmpty(), QString("R1e the seal's rule: the owners a sync records for sealed paths, user and group: nowhere without the key, in the journal and after a compaction with the lock shut and with it open") + (e1.isEmpty() && e2.isEmpty() && e3.isEmpty() ? QString() : ": " + e1 + e2 + e3));
    ok = put(t + "/clear.txt", "clear\n") && sync(s, larch, k + QStringList{"--plain-ok"}).rc == 0;
    chk(ok && stratazip::aud::chk(s, ring(&s1), nm).startsWith("found without the key"), "R1e the seal's rule, the control: beside them a path in clear: its owner is found without the key");

    // two copies grown apart: an owner only one of them changed comes across, with the other's content
    const QString c1 = D + "/c1.stz", c2 = D + "/c2.stz", v = D + "/v";
    ok = put(v + "/f", "one\n") && put(v + "/g", "one\n") && put(v + "/h", "") && run({"-c", v, c1, "-q"}, wren).rc == 0 && QFile::copy(c1, c2) && run({"--sync", v, c2, "-q"}, larch).rc == 0
        && put(v + "/f", "two, and longer\n") && run({"--sync", v, c1, "-q"}, wren).rc == 0;
    const out mg = run({"--merge", c1, c2});
    chk(ok && mg.rc == 0 && who(c1) == "larchminster:tillerhouse:5150=3" && run({"--get", c1, "f", "-"}).o == "two, and longer\n" && mg.e.contains("everything in it is in"),
        QString("R1e --merge: an owner only the second copy changed comes across, and the first's new content stays (%1)").arg(QString::fromUtf8(who(c1))));
}

// No command takes the place of a file it was not told it may (22.150).
void
overs(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", a = D + "/a.stz", s = D + "/s.stz", o = D + "/o", x = D + "/x";
    auto all = [](const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("gone"); };
    bool ok = put(t + "/a", "archived\n") && put(t + "/d/b", "deep\n") && run({"-c", t, a, "-q"}).rc == 0 && run({"-c", t + "/a", s, "-q"}).rc == 0;
    QStringList w;
    for (const QStringList& c : {QStringList{"-c", t, o}, QStringList{"-c", t + "/a", o}, QStringList{"-c", t, o, "--read-back"}, QStringList{"-d", s, o}, QStringList{"--get", a, "a", o}, QStringList{"--repair", a, o}, QStringList{"--salvage", a, o}}) {
        put(o, "mine\n");
        const out r = run(c);
        const bool kept = r.rc == 2 && r.e.contains("[outxstrfs]") && all(o) == "mine\n";
        const bool done = run(c + QStringList{"--replace"}).rc == 0 && all(o) != "mine\n";
        put(o, "");
        if (!kept || !done || run(c).rc != 0) w << c.join(' ');
    }
    chk(ok && w.isEmpty(), "R1b: a new file onto one already there: refused, done with --replace, and an empty file is no obstacle" + (w.isEmpty() ? QString() : ": not " + w.join("; ")));
    ok = put(x + "/a", "mine too\n") && put(x + "/other", "o\n");
    const out r1 = run({"-d", a, x});
    ok = ok && r1.rc == 2 && r1.e.contains("[filxstrfs]") && r1.e.contains("  a: ") && all(x + "/a") == "mine too\n" && !QFile::exists(x + "/d");
    const out r2 = run({"-d", a, x, "--skip-existing"});
    ok = ok && r2.rc == 4 && r2.e.contains("[filxstomt]") && all(x + "/a") == "mine too\n" && all(x + "/d/b") == "deep\n";
    ok = ok && run({"-d", a, x, "--overwrite"}).rc == 0 && all(x + "/a") == "archived\n" && all(x + "/other") == "o\n" && run({"-d", a, x}).rc == 0;
    chk(ok, "R1b: -d into a folder holding a file that is not the archive's: named, nothing written; --skip-existing leaves it (4), --overwrite replaces it; the archive's own bytes are no conflict");
    ok = QDir().mkpath(D + "/n") && QFile::rename(a, D + "/n/a.stz") && QFile::link("n/a.stz", a) && run({"--compact", a}).rc == 0 && QFileInfo(a).isSymLink();
    ok = ok && QFile::link("nowhere", D + "/l") && run({"-c", t, D + "/l"}).rc == 2 && QFileInfo(D + "/l").isSymLink() && !QFile::exists(D + "/nowhere");
    chk(ok, "R1b: --compact through a link writes the file it leads to and leaves the link; a link that leads nowhere is refused");
}

// What --repair and --get do to what stands where they write (22.149): the archive itself is never lost.
void
mends(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", a = D + "/a.stz", l = D + "/l.stz", h = D + "/h.stz", o = D + "/o.stz";
    auto all = [](const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("gone"); };
    QByteArray x;
    for (int i = 0; i < 20000; ++i) x += QByteArray::number(i * 7919 % 100003) + '\n';
    bool ok = put(t + "/a", x) && put(t + "/b", "b\n") && run({"-c", t, a, "-r", "10", "-q"}).rc == 0;
    const QByteArray good = all(a);
    QByteArray bad = good;
    for (int i = 0; i < 8; ++i) bad[int(bad.size() / 3) + i] = 'X';
    ok = ok && put(a, bad) && QFile::link(a, l) && ::link(stratazip::plt::enc(a).constData(), stratazip::plt::enc(h).constData()) == 0;
    QStringList w;
    for (const QString& n : {a, D + "/./a.stz", l, h})
        for (const QStringList& c : {QStringList{"--repair", a, n}, QStringList{"--repair", a, n, "--read-back"}, QStringList{"--get", a, "b", n}, QStringList{"--salvage", a, n}}) {
            const out r = run(c);
            if (r.rc != 2 || !r.e.contains("[outsamrfs]") || all(a) != bad || all(l) != bad || all(h) != bad) w << c.join(' ');
        }
    chk(ok && w.isEmpty(), "R1b: --repair, --get and --salvage onto the archive itself, a link or a hard link to it: refused, and the archive as it was" + (w.isEmpty() ? QString() : ": not " + w.join("; ")));
    ok = put(o, "older\n") && run({"--repair", D + "/none.stz", o}).rc == 2 && all(o) == "older\n";
    QFile::remove(h);
    ok = ok && QFile::setPermissions(a, QFileDevice::ReadOwner) && run({"--repair", a, o, "--replace"}).rc == 0 && all(o) == good && all(a) == bad && !(QFile::permissions(o) & QFileDevice::WriteOwner);
    chk(ok && QDir(D).entryList({"*stz-tmp*"}, QDir::Files | QDir::Hidden).isEmpty(), "R1b --repair: an older copy stands until the new one is whole, and a read-only archive is mended into a read-only copy");
    const auto oth = QFileDevice::ReadGroup | QFileDevice::ReadOther;
    ok = QFile::setPermissions(a, QFileDevice::ReadOwner | QFileDevice::WriteOwner) && run({"--salvage", a, D + "/v.stz"}).rc == 0 && run({"-c", t, a, "--read-back", "-q", "--replace"}).rc == 0;
    chk(ok && !(QFile::permissions(D + "/v.stz") & oth) && !(QFile::permissions(a) & oth), "R1b: a private archive salvaged, or made again with --read-back: private still");
}

// What is private stays so, and what was one file, or a hole, comes back so (22.151).
void
privs(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", a = D + "/a.stz", s = D + "/s.stz", o = D + "/o";
    auto st = [](const QString& p) { struct stat x{}; ::stat(stratazip::plt::enc(p).constData(), &x); return x; };
    auto all = [](const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("gone"); };
    const mode_t um = ::umask(022);
    bool ok = put(t + "/a", "open\n") && put(t + "/b", QByteArray(1 << 20, '\0') + "end\n") && ::link(stratazip::plt::enc(t + "/a").constData(), stratazip::plt::enc(t + "/c").constData()) == 0;
    ok = ok && run({"-c", t, a, "-q"}).rc == 0 && run({"--sync", t, s, "-q"}).rc == 0 && (st(a).st_mode & 0777) == 0644 && (st(s).st_mode & 0777) == 0644;
    ok = ok && put(t + "/key", "k\n") && ::chmod(stratazip::plt::enc(t + "/key").constData(), 0600) == 0;
    const out r1 = run({"-c", t, a, "-q", "--replace"}), r2 = run({"--sync", t, s, "-q"});
    ok = ok && r1.rc == 0 && r2.rc == 0 && r1.e.contains("[arcprvnte]") && r2.e.contains("[arcprvnte]") && (st(a).st_mode & 0777) == 0600 && (st(s).st_mode & 0777) == 0600;
    ok = ok && run({"--get", a, "key", D + "/k"}).rc == 0 && (st(D + "/k").st_mode & 0777) == 0600;
    chk(ok, "R1b-2: a private file makes the archive its owner's alone, by -c and by a sync that adds one, said once; --get gives it its own mode");
    ok = run({"-d", s, o, "-q"}).rc == 0 && st(o + "/a").st_ino == st(o + "/c").st_ino && st(o + "/a").st_nlink == 2 && all(o + "/b") == all(t + "/b");
    bool hol = false;                                       // asked of the file system: some (ecryptfs) keep no holes
    { QFile h(D + "/h"); if (h.open(QIODevice::WriteOnly) && h.resize(1 << 20)) { h.close(); hol = quint64(st(D + "/h").st_blocks) * 512 < (1 << 19); } }
    ok = ok && (!hol || quint64(st(o + "/b").st_blocks) * 512 < (1 << 20));
    ::umask(um);
    chk(ok, QString("R1b-2: a sync keeps a hard link and -d makes it again for any user; a run of zeros comes back as a hole (%1 of 1048580 bytes on the disk)").arg(quint64(st(o + "/b").st_blocks) * 512));
}

// R1c (22.152): a writer knows its archive, and its folder.
static void
knows(const chkf& chk) {
    using S = stratazip::Sync;
    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", a = D + "/a.stz";
    auto all = [](const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("gone"); };
    auto txt = [](int k) { QByteArray b; for (int i = 0; i < 300; ++i) b += QByteArray::number(k * 1000 + i) + "\n"; return b; };
    auto nz = [](int k) { QByteArray b(1500, 0); QRandomGenerator g(quint32(k) + 7); for (char& c : b) c = char(g.generate() & 0xFF); return b; };
    bool ok = true;
    for (int i = 0; i < 6; ++i) ok = ok && put(t + QString("/n%1").arg(i), txt(i));
    ok = ok && run({"--sync", t, a, "-q"}).rc == 0;
    // the change guard, and what it lets by
    const QByteArray a0 = all(a);
    for (int i = 0; i < 6; ++i) ok = ok && put(t + QString("/n%1").arg(i), nz(i));
    const out g1 = run({"--sync", t, a, "-q"}), g2 = run({"--sync", t, a, "-q", "-n"});
    ok = ok && g1.rc == 2 && g1.e.contains("[filchgrfs]") && g2.rc == 2 && all(a) == a0;
    const out g3 = run({"--sync", t, a, "-q", "--confirm-changes"});
    for (int i = 0; i < 6; ++i) ok = ok && put(t + QString("/n%1").arg(i), nz(i + 50));
    ok = ok && g3.rc == 0 && run({"--sync", t, a, "-q"}).rc == 0;                       // noise before: no question
    for (int i = 0; i < 6; ++i) ok = ok && put(t + QString("/n%1").arg(i), txt(i + 9));
    ok = ok && run({"--sync", t, a, "-q"}).rc == 0;                                     // noise to text: none
    chk(ok, "R1c: a sync that takes in most of a tree's files turned to noise at once is held (filchgrfs, the archive byte for byte as it was, -n says so too), and goes with --confirm-changes; noise that was noise, and text, pass");
    // --rehash: a file rewritten at its old size and time
    struct stat x{};
    ok = ::stat(stratazip::plt::enc(t + "/n3").constData(), &x) == 0;
    QByteArray w = all(t + "/n3"); w[5] = 'Z';
    ok = ok && put(t + "/n3", w);
    const struct timespec tm[2] = {stratazip::plt::mtims(x), stratazip::plt::mtims(x)};
    ok = ok && ::utimensat(AT_FDCWD, stratazip::plt::enc(t + "/n3").constData(), tm, 0) == 0;
    ok = ok && run({"--sync", t, a, "-q", "--rehash"}).rc == 0 && run({"--get", a, "n3", D + "/g", "--replace"}).rc == 0 && all(D + "/g") == w;
    chk(ok, "R1c: --rehash reads a file whose size and time are as they were, and finds it changed");
    // the watch, in this process: with no folder watched by the kernel the regular pass finds a change; its archive gone, it
    // waits, makes no other, and goes on when it is back; another archive there ends it
    stratazip::Archiver z(4, 4096, 2);
    S::opt o;
    o.reg_ = 1;
    QStringList lg;
    std::mutex mx;
    std::atomic<bool> stp{false};
    auto codof = [](QString q) { const char* c = stratazip::cod::cut(q); return c ? QString::fromLatin1(c) : QString(); };
    auto has = [&](const char* c) { const std::lock_guard<std::mutex> l(mx); int n = 0; for (const QString& q : lg) n += codof(q) == QLatin1String(c); return n; };
    auto til = [](const std::function<bool()>& f) { for (int k = 0; k < 200; ++k) { if (f()) return true; std::this_thread::sleep_for(std::chrono::milliseconds(50)); } return false; };
    auto in = [&](const char* p) { return run({"--list", a, "-q"}).o.contains(p); };
    int rc = -1;
    stratazip::tst::put("STRATAZIP_NOWCH", "1");
    std::thread th([&] { rc = S::watch(z, t, a, o, 1, 0, [&](const QString& l) { const std::lock_guard<std::mutex> g(mx); lg << l; }, [&] { return stp.load(); }); });
    ok = til([&] { const std::lock_guard<std::mutex> l(mx); for (const QString& q : lg) if (q.startsWith("watching")) return true; return false; });
    ok = ok && put(t + "/late", "late\n") && til([&] { return in("late"); });
#if defined(__linux__)
    ok = ok && has("wchlimwrn") == 1;
#endif
    chk(ok, "R1c: a watch the kernel does not tell (its limit reached) says so once, and finds a change by its regular pass");
    ok = ::rename(stratazip::plt::enc(a).constData(), stratazip::plt::enc(D + "/aside").constData()) == 0 && put(t + "/later", "later\n") && til([&] { return has("arcmisrfs") > 0; });
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    ok = ok && !QFileInfo::exists(a) && has("arcmisrfs") == 1;
    ok = ok && ::rename(stratazip::plt::enc(D + "/aside").constData(), stratazip::plt::enc(a).constData()) == 0 && til([&] { return in("later"); });
    ok = ok && run({"-c", t, D + "/b.stz", "-q"}).rc == 0;
    const QByteArray b0 = all(D + "/b.stz");
    ok = ok && ::rename(stratazip::plt::enc(D + "/b.stz").constData(), stratazip::plt::enc(a).constData()) == 0 && put(t + "/last", "last\n") && til([&] { return has("arcrplrfs") > 0; });
    stp = true;
    th.join();
    stratazip::tst::del("STRATAZIP_NOWCH");
    chk(ok && rc == 2 && all(a) == b0, "R1c: a watch whose archive is gone makes no other in its place, says so once, and goes on when it is back; another archive at the path is left byte for byte, and the watch ends with status 2");
}

// what the machine remembers of a folder's archive; a question of an archive; what a commit says of itself.
static void
asks(const chkf& chk) {
    QTemporaryDir td;
    const QString D = td.path(), t = D + "/t", a = D + "/a.stz";
    const QStringList me = {"STRATAZIP_STATE=" + D + "/state"};
    const auto all = [](const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray(); };
    bool ok = QDir().mkpath(t + "/d") && put(t + "/a.csv", QByteArray(3000, 'x')) && put(t + "/d/n", "one\n") && run({"--sync", t, a, "-q"}, me).rc == 0;
    ok = ok && put(t + "/a.csv", QByteArray(9000, 'x')) && run({"--sync", t, a, "-q", "-m", "longer", "--author", "Ada", "--agent", "bot"}, me).rc == 0;
    ok = ok && QFile::rename(t + "/d/n", t + "/d/m") && run({"--sync", t, a, "-q"}, me).rc == 0;
    // --where
    const auto w = [&](const char* q) { const out r = run({"--versions", a, "--where", q, "--show", "path,from_commit"}); return r.rc == 0 ? r.o.trimmed().replace('\n', ' ').replace('\t', ':') : QByteArray("rc ") + QByteArray::number(r.rc); };
    const std::vector<std::pair<const char*, const char*>> qs = {
        {"path:*.csv", "a.csv:0 a.csv:1"}, {"grew>50% & size>8K", "a.csv:1"}, {"gone | renamed", "d/m:2 d/n:0"}, {"at:#1 ^ at:now", "d/m:2 d/n:0"}, {"kind:file & !(new | gone)", "a.csv:1"},
        {"author:A* & note:LONGER & agent:bot", "a.csv:1"}, {"new &", "rc 2"}, {"path:none", "rc 1"}, {"at:#9", "rc 2"}};
    QStringList bad;
    for (const auto& [q, e] : qs) if (w(q) != e) bad << QString("%1: %2").arg(q, QString::fromUtf8(w(q)));
    const out by = run({"--list", a, "--by", "dir", "--show", "dir,bytes"});
    if (by.o != ".\t9004\nd\t4\n") bad << "--by: " + QString::fromUtf8(by.o);
    chk(ok && bad.isEmpty(), "--where answers by where, when and what (nine questions), and --by adds up the folders" + (bad.isEmpty() ? QString() : ": " + bad.join(" | ")));
    const out l = run({"--log", a});
    chk(ok && l.o.contains("    by Ada, with bot\n    | longer\n"), "a commit's note, author and agent, under its line of --log");
    // the memory
    QFile::copy(a, D + "/old");
    ok = ok && put(t + "/new", "new\n") && run({"--sync", t, a, "-q"}, me).rc == 0 && QFile::copy(a, D + "/now") && QFile::remove(a);
    const out g = run({"--sync", t, a, "-q"}, me);
    ok = ok && g.rc == 2 && g.e.contains("[arcmisrfs]") && !QFileInfo::exists(a) && QFile::copy(D + "/old", a) && put(t + "/later", "later\n");
    const out o = run({"--sync", t, a, "-q"}, me), x = run({"--index", a}, me), r = run({"--list", a}, me);
    ok = ok && o.rc == 2 && o.e.contains("[cmtoldrfs]") && x.rc == 2 && x.e.contains("[cmtoldrfs]") && r.rc == 0 && r.e.contains("[cmtoldwrn]") && all(a) == all(D + "/old");
    ok = ok && run({"--sync", t, a, "-q", "--accept-older"}, me).rc == 0 && run({"--sync", t, a, "-q"}, me).rc == 0;
    const out s = run({"--status", "--jsonl"}, me);
    chk(ok && s.rc == 0 && s.o.contains("\"state\":\"as it was left\""), "a sync whose archive is missing, or an older copy, writes nothing and says which; every writer refuses the older one, a reader says it once; --accept-older; --status");
}

void
run(const chkf& chk) {
    tables(chk);
    words(chk);
    audit(chk);
    claims(chk);
    owners(chk);
    excls(chk);
    mends(chk);
    overs(chk);
    privs(chk);
    knows(chk);
    asks(chk);
}

}  // namespace r01
