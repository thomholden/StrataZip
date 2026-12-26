#!/usr/bin/env python3
# Runs every command the README and the guide show, in the order they show them, on material made here, and holds what each
# prints and exits with to what the page says. Numbers, times and ids are free (the material is not the one the pages were
# written from); the words are not. A page that shows a command StrataZip no longer takes, or a line it no longer prints, fails.
#   python3 -I tools/docrun.py <stratazip> [-v]         Linux; the drive's part needs FUSE (fusermount3), and is skipped, said, without
import os, random, re, shutil, subprocess, sys, tempfile, time

BIN = os.path.abspath(sys.argv[1]); SAY = "-v" in sys.argv
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = tempfile.mkdtemp(prefix="docrun-"); BAD = []; RUN = SKIP = 0
rnd = random.Random(2026)

def put(p, t, mode=0o644):
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    open(p, "w").write(t); os.chmod(p, mode)

# ---- the material, a section's folder each
def station():
    t = 14.0; r = ["time,temperature_c,humidity_pct,pressure_hpa,wind_ms"]
    for i in range(40000):
        t += rnd.uniform(-0.05, 0.05)
        r.append("2026-%02d-%02dT%02d:%02d:00Z,%.2f,%d,%.1f,%.1f" % (1 + i // 1440 // 28 % 12, 1 + i // 1440 % 28, i // 60 % 24, i % 60, t, 60 + int(t) % 7, 1012 + t / 9, abs(t) / 5))
    put("station.csv", "\n".join(r) + "\n")
    for d in range(1, 31):
        put("logs/app-2026-06-%02d.log" % d, "".join("2026-06-%02dT%02d:%02d:%02dZ INFO request %d served in %d ms\n" % (d, i // 60 % 24, i % 60, rnd.randrange(60), rnd.randrange(10**6), rnd.randrange(900)) for i in range(1500)))
def project():
    os.makedirs("project")
    for n in sorted(os.listdir(ROOT + "/src")):
        if n.endswith((".cpp", ".h")): shutil.copy2(ROOT + "/src/" + n, "project/" + n)
    put("pw.txt", "a long password for the example\n", 0o600)
def night():                                            # between the backup and the next night: one file changed, one new, one gone
    p = "project/stratazip.cpp"; t = open(p).read(); i = t.index("\n", len(t) // 2); open(p, "w").write(t[:i] + "\n// a line more" + t[i:]); put("project/notes.md", "# Notes\n"); os.remove("project/x86model.h")
def office():
    for n in ("CONTRIBUTING.md", "README.md", "SECURITY.md"): put("office/handbook/" + n, open(ROOT + "/" + n).read())
    put("office/hr/salaries.csv", "name,role,salary\nAvery,engineer,100000\nBlake,designer,90000\n"); put("office/hr/reviews-2026.txt", "Avery: a good year.\n" * 40)
    put("pw.txt", "the office's password\n", 0o600); os.makedirs("office-drive")
def laptop():
    put("laptop/notes/monday.txt", "Plan for Monday\n1. call the bank\n2. fix the gutter\n3. reply to Sam\n4. book the car in\n"); put("laptop/notes/list.txt", "- bread\n- milk\n- coffee\n")
def manuals():
    os.makedirs("manuals")
    for d in (ROOT, ROOT + "/docs"):
        for n in os.listdir(d):
            if n.endswith(".md"): shutil.copy2(d + "/" + n, "manuals/" + n)
def site():
    put("site/index.html", "hello\n"); os.symlink("index.html", "site/home"); put("site/reports/q1.txt", "first quarter\n")
    z("-c", "site", "site.stz"); time.sleep(0.01); put("site/reports/q1.txt", "First quarter\n"); put("site/reports/q2.txt", "second quarte\n"); z("--sync", "site", "site.stz")
    os.remove("site/home"); put("site/reports/q1.txt", "First quarter, corrected\n"); z("--sync", "site", "site.stz")
def prices():
    put("prices.csv", "date,close\n" + "".join("2026-%02d-%02d,%.2f\n" % (1 + i // 28, 1 + i % 28, 100 + i / 7) for i in range(300)))
def research():
    c = ["date,close", "2026-11-24,101.50", "2026-11-25,103.00"]
    put("research/candles.csv", "\n".join(c) + "\n"); z("-c", "research", "research.stz")
    c[2] = "2026-11-25,102.00"; put("research/candles.csv", "\n".join(c + ["2026-11-26,99.00"]) + "\n"); z("--sync", "research", "research.stz")
def work():
    seq = lambda n: "".join("%d\n" % i for i in range(1, n + 1))
    put("work/data/prices.csv", seq(1000)); put("work/data/old/rates.csv", "date,rate\n" + "2026-01-01,1.25\n" * 7 + "2026-02-01,1.5\n"[:13]); put("work/notes/draft.md", "a first draft\n"); put("work/notes/old.md", "old news\n"); z("--sync", "work", "work.stz")
    put("work/data/prices.csv", seq(5000)); z("--sync", "work", "work.stz")
    os.rename("work/notes/draft.md", "work/notes/final.md"); z("--sync", "work", "work.stz")
    os.remove("work/notes/old.md"); z("--sync", "work", "work.stz")
def z(*a): subprocess.run([BIN, *a], check=True, capture_output=True)

MADE = [("README.md", "$ stratazip -l 9 -c prices.csv", prices), ("GUIDE.md", "## 1.", station), ("GUIDE.md", "## 2.", project), ("GUIDE.md", "## 3.", office), ("GUIDE.md", "## 4.", laptop),
        ("GUIDE.md", "### The data as it was known then", research), ("GUIDE.md", "## 5.", manuals), ("GUIDE.md", "## 6.", project), ("GUIDE.md", "## Asking for files", work), ("GUIDE.md", "## Listings as tables", site)]
SUBS = [k for _, k, _ in MADE if k.startswith("### ")]
BEFORE = {"stratazip --sync project backup.stz --sign-with": night, "stratazip --sync project backup.stz -m": lambda: put("project/notes.md", "# Notes\nbrought up to date\n")}   # what the page's words say happened just before a command
FIRST = ("--search", "--info")                          # what these print is the material's own words and make-up: their first line alone

def shape(l):
    l = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z", "T", l); l = re.sub(r"\d{8}-\d{6}", "T", l)
    l = re.sub(r"\b[0-9a-f]{8,}\b", "H", l)
    l = re.sub(r"(context-mixed|LZMA-class|table|text|stored)?\s+(\d+ block\(s\):)", r" M \2", l)
    l = re.sub(r"^lost: \S+:", "lost: F:", l)
    l = re.sub(r"\b[\w-]+:\d+(?= |$)", "W:#", l)          # a commit's name: writer:count
    l = re.sub(r"\d[\d.]*", "#", l); return re.sub(r"\s+", " ", l).strip()

def said(want, got):
    """What differs, or None: each of the page's lines is printed, in that order, and nothing is printed that the page does not
    show (a run of alike lines may be longer or shorter; a line that ends with ... stands for what follows it)."""
    g = [shape(x) for x in got if x.strip()]; i = 0; ws = {shape(w) for w in want}
    if want and not any(w.endswith("...") for w in want):
        for x, y in zip([q for q in got if q.strip()], g):
            if y not in ws: return "it prints a line the page does not show:  " + x
    g = [x for k, x in enumerate(g) if not k or x != g[k - 1]]
    for w in [x for k, x in enumerate(want) if not k or shape(x) != shape(want[k - 1])]:
        s = shape(w); pre = s.endswith("..."); s = s[:-3].strip() if pre else s
        while i < len(g) and not (g[i].startswith(s) if pre else g[i] == s): i += 1
        if i == len(g): return "the page says:  " + w
        i += 1

def blocks(t):
    """(line, section heading, [(command, its lines, its exit)]) for every fenced block that shows commands"""
    sec = ""; ls = t.split("\n"); i = 0
    while i < len(ls):
        if ls[i].startswith("## ") or ls[i] in SUBS: sec = ls[i]   # a part of a section with material of its own
        if ls[i].startswith("```"):
            j = i + 1
            while not ls[j].startswith("```"): j += 1
            b = ls[i + 1:j]; cs = []; k = 0
            while k < len(b):
                if b[k].startswith("$ "):
                    c = b[k][2:]; k += 1
                    while c.count('"') % 2 and k < len(b): c += "\n" + b[k]; k += 1
                    o = []
                    while k < len(b) and not b[k].startswith("$ "): o.append(b[k]); k += 1
                    x = 0
                    if o and re.fullmatch(r"\[exit \d+\]", o[-1]): x = int(o.pop()[6:-1])
                    cs.append((c, o, x))
                else: k += 1
            if cs: yield i + 2, sec, cs
            i = j
        i += 1

env = dict({k: v for k, v in os.environ.items() if not k.startswith(("STRATAZIP_", "XDG_"))}, HOME=W, PATH=W + "/bin:" + os.environ["PATH"], LC_ALL="C.UTF-8", TZ="UTC")
os.makedirs(W + "/bin"); os.symlink(BIN, W + "/bin/stratazip")
fuse = os.path.exists("/dev/fuse") and shutil.which("fusermount3")
bg = None
for page in ("README.md", "docs/GUIDE.md"):
    name = os.path.basename(page); at = None
    for line, sec, cs in blocks(open(ROOT + "/" + page, encoding="utf-8").read()):
        m = next((f for n, k, f in MADE if n == name and (sec.startswith(k) or ("$ " + cs[0][0]).startswith(k))), None)
        if m is None: BAD.append(f"{page}:{line}: no material for this section ({sec or 'the top'}): tools/docrun.py wants a function for it"); continue
        if at != (name, sec):
            at = (name, sec); os.chdir(W); d = tempfile.mkdtemp(dir=W); os.chdir(d); env["HOME"] = d; m()
        for c, want, x in cs:
            for k, f in BEFORE.items():
                if c.startswith(k): f()
            if ("--mount" in c or "~/office-drive" in c) and not fuse: SKIP += 1; continue
            if c.startswith("xz ") and not shutil.which("xz"): SKIP += 1; continue
            RUN += 1
            if c.endswith("&"):                         # the drive: served beside what follows
                f = open("mount.log", "w+"); bg = subprocess.Popen(["bash", "-c", "exec " + c[:-1]], env=env, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
                for _ in range(100):
                    if os.path.ismount(os.path.expanduser(os.path.join(env["HOME"], "office-drive"))): break
                    time.sleep(0.1)
                got = open("mount.log").read(); rc = 0; seen = len(got)
            else:
                r = subprocess.run(["bash", "-c", c], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=600)
                got = r.stdout.decode("utf-8", "replace"); rc = r.returncode
                if "--umount" in c and bg:               # its last words come from the program that served it
                    bg.wait(60); got += open("mount.log").read()[seen:]; bg = None
            got = got.replace(env["HOME"], "~").split("\n"); w = [q for q in want if q.strip()]
            if any(f in c for f in FIRST): w = w[:1]; got = got[:1]
            miss = said(w, got)
            if SAY: print(f"{page}:{line}: $ {c}\n    " + "\n    ".join(got[:6]))
            if rc != x: BAD.append(f"{page}:{line}: $ {c}\n    the page has exit {x}, it ended {rc}: {' / '.join(got[-4:])}")
            elif miss is not None: BAD.append(f"{page}:{line}: $ {c}\n    {miss}\n    it printed:     " + "\n                    ".join(q for q in got[:12] if q.strip()))
if bg: bg.terminate()
os.chdir("/"); shutil.rmtree(W, ignore_errors=True)
for b in BAD: print("DIFFERS  " + b)
print(f"docrun: {RUN} commands of the README and the guide run, {len(BAD)} differ" + (f", {SKIP} skipped (no FUSE or xz here)" if SKIP else ""))
sys.exit(1 if BAD else 0)
