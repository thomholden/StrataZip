# The StrataZip guide: six jobs, start to finish

The [README](../README.md) describes each feature on its own. This guide shows how the
features fit together on real jobs. Every command and every line of output below was copied
from a run of StrataZip 1.2.0 on Linux ("Listings as tables" is 1.3's; the line saying `-c` signed the backup is 1.2.1's,
which signs what `-c` writes). The files are small samples made for the guide: a
day of readings from a made-up weather station, a month of made-up application logs, and
StrataZip's own source code and documents. So the sizes show how each job goes; they are
not benchmarks. For those, see [BENCHMARKS.md](BENCHMARKS.md).

1. [Keep years of data small](#1-keep-years-of-data-small)
2. [A nightly backup you can trust](#2-a-nightly-backup-you-can-trust)
3. [An archive you use as a drive, with one folder locked](#3-an-archive-you-use-as-a-drive-with-one-folder-locked)
4. [Two machines, one archive](#4-two-machines-one-archive)
5. [Find things without unpacking them](#5-find-things-without-unpacking-them)
6. [When a disk goes bad](#6-when-a-disk-goes-bad)
7. [Listings as tables](#listings-as-tables)
8. [Every option](#every-option)

---

## 1. Keep years of data small

Sensor readings, prices, logs: tables and text that pile up and are rarely read, but have to
come back exactly when they are. This is what the strong levels are for.

```
$ stratazip -l 9 -c station.csv station.stz
   context-mixed    1 block(s):      4070134 ->        88527 bytes (2.2%)
$ xz -9e -k -T1 station.csv && wc -c station.csv station.csv.xz station.stz
4070134 station.csv
 250988 station.csv.xz
  88890 station.stz
4410012 total
$ stratazip -v station.stz
station.stz: OK, 4070134 bytes
```

The context-mixing coder knows which column each byte sits in, so a day of readings comes
to under 2.2% of its size, about a third of what `xz -9e` makes of it. `-v` decodes it and
checks it, writing nothing.

A folder works the same way, and one file comes back out without unpacking the rest:

```
$ stratazip -c logs june-logs.stz
30 files, 0 directories, 0 links, 7678001 bytes; 0 stored once for more than one path; 1 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
                    1 block(s):      7678001 ->       553201 bytes (7.2%)
$ stratazip --list june-logs.stz | head -3
- 0644       255923 app-2026-06-01.log
- 0644       255942 app-2026-06-02.log
- 0644       255913 app-2026-06-03.log
$ stratazip --get june-logs.stz app-2026-06-17.log app-2026-06-17.log
$ cmp app-2026-06-17.log logs/app-2026-06-17.log && echo same
same
```

`--info` says what an archive is made of without decoding any of it:

```
$ stratazip --info june-logs.stz
june-logs.stz:
  format HDZ11, blocks of 16384 KiB, a directory, file lists under parity
  recovery: 1 record(s), 1372 bytes
  segment header: 1 record(s), 2044 -> 1283 bytes (62.8%)
  table: 1 record(s), 7678001 -> 553201 bytes (7.2%)
  properties: 2 record(s), 206 bytes
  end: 7678001 bytes in 1 data blocks, checked by the CRC-32 of each and of the whole
  properties (the first copy): level 4; id dbb9faaee640cd5475494d79a172ecfc; generation 0; written by StrataZip 1.2.0; made 2026-11-26T20:03:24Z; recovery 0%; paths UTF-8
  features: must-read: none; must-write: none; may-ignore: owners
  state: whole: every commit reached, nothing read from a copy; the data is not decoded here (-v checks it; -v --quick without decoding)
```

**Worth knowing:** levels 9 and 10 are as slow to open as to make. Keep them for data you
store; for data you open every day, the default level 4 is about the size of `xz -6`.

---

## 2. A nightly backup you can trust

A backup has to survive a bad disk, prove nobody changed it, and give back last Tuesday's
file. Make it once with recovery records (`-r 5`: 5% more, and damage can be mended) and a
signature, then add each night's changes to it.

```
$ stratazip --keygen me --pwfile pw.txt
me.key (secret, locked by its password) and me.pub (to share); key id 38e90f1e4c244416
$ stratazip -r 5 -c project backup.stz --sign-with me.key --sign-pwfile pw.txt
52 files, 0 directories, 0 links, 2928277 bytes; 0 stored once for more than one path; 1 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
      LZMA-class    1 block(s):      2928277 ->       627077 bytes (21.4%)
backup.stz: signed by key 38e90f1e4c244416
```

The next night, one file has changed, one is new and one is gone. `--sync` adds just that, as
one commit, and signs it:

```
$ stratazip --sync project backup.stz --sign-with me.key --sign-pwfile pw.txt
synced: 1 new, 1 changed (0 patched), 0 same data, 1 deleted; 21026 bytes in; quick check spared 50, hashed 2 (21026 bytes); commit #1; 0.02 s
$ stratazip --log backup.stz
backup.stz: 1 commit(s), #1 to #1, since the archive was made (2026-11-26T20:03:57Z)
the base is 0:0; each commit is named writer:count
#1  home:1 · 2026-11-26T20:03:59Z  +1 ~1 -1  22442 bytes; 52 member(s) after it; signed
(signed: a signature record reaches the commit; --verify-sig <key> checks it)
$ stratazip --verify-sig me.pub backup.stz
signature at 652103 (to commit #0): good, but commits since are not covered
signature at 679671 (to commit #1): good, of everything
signed through commit #1, the last: everything is covered
```

The 50 files whose size and modification time had not changed were not read again. Anyone with `me.pub` can check
the signature; it is Ed25519 and ML-DSA-65 together, so it stays sound if either one falls.

Every commit stays readable until you compact the archive. Here is the file deleted last
night, taken from the archive as it stood before (`--at 0` is the archive as first made; a
time works too, such as `--at 2026-11-25T23:00`):

```
$ stratazip --log backup.stz x86model.h
backup.stz: 1 commit(s), #1 to #1, since the archive was made (2026-11-26T20:03:57Z)
the base is 0:0; each commit is named writer:count
#1  home:1 · 2026-11-26T20:03:59Z  +1 ~1 -1  22442 bytes; 52 member(s) after it; signed
    D x86model.h
(signed: a signature record reaches the commit; --verify-sig <key> checks it)
$ stratazip --at 0 --get backup.stz x86model.h x86model.h
backup.stz: as it stood at its base
$ stratazip -v backup.stz
backup.stz: OK, 52 files, 0 directories, 0 links, 2922254 bytes; 0 stored once for more than one path, every SHA-256 checked
```

**What a commit costs.** About 600 bytes of its own, besides the data: a change of one line in a small file measured 550 to
650. `--watch` commits at most every 30 seconds (`--commit-interval`), so a folder that changes all day long adds under
2 MB a day in commits. `--compact` folds them in, and with them the history they hold.

**Saying why.** `-m` keeps a note with a commit, `--author` who answers for it, and `--agent` the software that made its
changes for them, such as a coding assistant; `--log` shows all three. `STRATAZIP_AUTHOR` and `STRATAZIP_AGENT` in the
environment give the last two for every command, so a tool that runs StrataZip can name itself once. Nothing is written that
is not given, and nothing checks it: it is the writer's word. `--compact` folds the commits, and says how many notes
went with them.

```
$ stratazip --sync project backup.stz -m "Notes brought up to date" --author "Ada Holt" --agent "an assistant" --sign-with me.key --sign-pwfile pw.txt
synced: 0 new, 1 changed (0 patched), 0 same data, 0 deleted; 31 bytes in; quick check spared 51, hashed 1 (31 bytes); commit #2; 0.02 s
```

A note is under a lock where everything its commit changes is under one (or several: under each), and in clear otherwise, so
don't put in one what a lock is meant to hide.

**To run it every night:** put the `--sync` line in a cron job or a systemd timer, or let
`stratazip --watch project backup.stz --unit` write a systemd user unit that syncs on every
change. A sync that would delete more than half of the files stops and asks for
`--confirm-deletions`, so an emptied folder does not empty the backup. One that finds more than half of them changed
at once, and most of those it looks at turned to noise, as a program that encrypts files leaves them, stops too, and
asks for `--confirm-changes`: the archive still holds them as they were.

**If the backup's disk is not there.** This machine remembers which archive each folder syncs with, and how far it had
come. If the archive is missing at the next sync, or another archive stands at the path, or an older copy of the right
one, the sync ends with status 2, says which, and writes nothing. If it is meant: `--new` takes whatever is at the path,
or makes an archive there, and `--accept-older` goes on from the older copy. (A folder's first sync has nothing to
remember, and makes the archive.) A `--watch` whose archive goes away while it runs waits, and goes on when it is back.

`--status` lists the folders: the archive of each, when it last synced and at which commit, how the archive stands to that
now, and why the last run did nothing, if it did.

```
$ stratazip --status
~/project
  ~/backup.stz: as it was left
  last synced 2026-12-26 02:31:07, at commit #1
```

The others are `further on` (commits from elsewhere), `another version` (written elsewhere, without the last commits made here), `went back`,
`another archive`, `not there`, `not readable`, and `far, not looked at` for one over ssh. `--jsonl` and `--csv` give the list
[as a table](#listings-as-tables).

Every other command that writes (`--seal`, `--sign`, `--index`, `--merge`, a writable drive and the rest) refuses an older
copy the same way, where this machine has written to the archive at that path before, and takes `--accept-older` too. A
command that reads one, `-d` or `--list` say, does its work and says once that it read an older copy (`cmtoldwrn`). A copy
kept at a path of its own is its own archive, and nothing is said of it.

The memory is one small file for each folder and archive, in `~/.local/state/stratazip`, readable by you alone. It holds
their paths, the archive's id and its last commit's hash, and no file's name or content. `STRATAZIP_STATE=<folder>` keeps
it elsewhere, and `STRATAZIP_STATE=off` keeps none: a sync then does as 1.2 did. Removing it costs only what it guards.

**A long history.** Every commit since the last compaction is read and checked when an archive is opened. Where they come to
4 MiB or more, that is done once: the memory also keeps how far it came (where each commit lies, and its hash, some 45 bytes
a commit), and the commands after it read what is new, and 2 MiB or so of the old, so that all of it is read and
checked again every seven days (every 28 on a network or cloud mount, where it has to be fetched). `--status` says since when
all of it was. Nothing is given out unchecked for this: every block read is checked by its CRC, and every file extracted by its
SHA-256, as always. What it changes is when damage in an old commit is *noticed*, if no file asked for lies in it: within the seven
days, not at the next command. `-v` reads everything, whenever it is asked, and so does whatever signs, mends, seals or compacts.

**What the sync does not read.** A file whose size and modification time are as the archive has them is taken as
unchanged, unless its change time says it was touched since the last sync. No program can set a change time, so a file
rewritten and given its old size and time (VeraCrypt does that to its containers, unless told not to) is read all the
same. The change time helps only where this machine remembers the last sync, and on a file system that keeps one (FAT and
exFAT do not). `--rehash` reads every file.

**A signed archive** is signed as far as its last signature. A sync without `--sign-with` still commits, says whose
signature no longer covers everything, and ends with status 4.

**Owners.** `-c` and `--sync` record who owns each file, by number and by name, so **user and group names of this
machine are in the archive**; for a sealed path they are under the seal with the rest of it. A changed owner is a
change, committed without the file's data ("N by their owner alone"), and a file archived without an owner, as every sync
before 1.3 left what it wrote, gets one at the next sync: once, about 40 bytes a path, until a compaction folds
them. When an archive that held no owners at all gets them, the sync says so (`ownaddnte`). `-d` gives them back as root,
or with `--same-owner`: by name first, by number where the machine has no such name, and by the same rule the same name
under another number is the same owner. To keep them out, `--no-owners`. An archive made with it, or compacted with it,
remembers: later syncs and the drive record none in it, whoever runs them, until a sync or a compaction with `--owners`.
A compaction cannot reach what a shut lock holds, and says so (`lckclsomt`): give the key with it.
Given to a sync into an archive that has owners, it leaves them out of what that sync writes, and says nothing for later. A sync both
ways (`--two-way`) neither looks at owners nor records any past the first archive it makes; a file it changes is without one until
a one-way sync.

**What is private.** An archive that holds, in clear, a file or folder not everyone may read is its owner's alone (mode
`600`), and the command says so once (`arcprvnte`). A sync, a merge, an unsealing or the drive closes an archive when it puts such
a thing in it, and nothing opens it again: `chmod` it if others are to read it. What is sealed does not count, since whoever has the archive
cannot read it without the key.

**Hard links.** Two names of one file come back as one file, whoever extracts, and a one-way sync keeps them so ("N by their hard
links alone" when nothing else changed). `--no-hard-links` writes a file for each name.

---

## 3. An archive you use as a drive, with one folder locked

A folder archive can be mounted and used like any folder (Linux, FUSE). Each change is
committed into the archive, so a crash costs only what was written since the last commit.
For a drive in everyday use, make it at level 4 or below and with small blocks, since a read
decodes the whole block it falls in.

```
$ stratazip -b 4096 -c office office.stz
5 files, 2 directories, 0 links, 42945 bytes; 0 stored once for more than one path; 1 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
      LZMA-class    1 block(s):        42945 ->        14978 bytes (34.9%)
$ stratazip --mount office.stz ~/office-drive --rw &
office.stz: 8 members indexed in 0.001 s; blocks of 4096 KiB
mounted at ~/office-drive, writable; unmount with --umount ~/office-drive or Ctrl-C
locks: --unlock ~/office-drive <lock>, --lock ~/office-drive <lock>; --seal, --unseal, --seal-dir <path in ~/office-drive> --lock <lock>
$ ls ~/office-drive ~/office-drive/hr
~/office-drive:
handbook
hr

~/office-drive/hr:
reviews-2026.txt
salaries.csv
$ echo 'Fridays: no meetings after 2 pm.' > ~/office-drive/handbook/fridays.txt
$ stratazip --umount ~/office-drive
unmounted; 1 commit(s) this time; journal 0.0 MB, 4% of the archive; to fold it in: --compact office.stz
$ stratazip --log office.stz
office.stz: 1 commit(s), #1 to #1, since the archive was made (2026-11-26T20:04:25Z)
the base is 0:0; each commit is named writer:count
#1  home:1 · 2026-11-26T20:04:27Z  +1 ~1 -0  618 bytes; 8 member(s) after it
```

Now lock the `hr` folder under a password (or a key: `--keygen`, then `--to <name>.pub`). The
plain copies stay in the file until the next `--compact`, and the command says so:

```
$ stratazip --seal office.stz hr --lock hr --pwfile pw.txt
sealed 2 file(s), 1 folder(s), 0 link(s), 884 bytes; commit #2, a new lock
warning: the plain copies stay in the file until --compact (and in any older copy of it, such as a backup) [selcpywrn]
$ stratazip --compact office.stz
office.stz: compacted at level 4 (recorded in the archive): 2 commit(s) folded in; 19374 -> 18235 bytes (94.1%); 5 member(s), 42094 bytes of data; 0 segment(s) copied still compressed, 1 coded again; 0.03 s; locks: 2 sealed segment(s) copied shut, 0 lock(s) written afresh, 0 dropped (no ways in, no paths); folded home:1 to home:2 (2026-11-26T20:04:27Z to 2026-11-26T20:04:31Z); 1 of them had their own names or times, gone with them; the base's summary (94 bytes, --log) says what they changed
$ stratazip --list office.stz
omitted: office.stz: lock hr not opened (no password or key given for it): 2 sealed segment(s), 980 bytes; its ways in: a password, its contents not read [lckclsomt]
d 0755            0 handbook
- 0644         1828 handbook/CONTRIBUTING.md
- 0644        32527 handbook/README.md
- 0644         7706 handbook/SECURITY.md
- 0644           33 handbook/fridays.txt
4 files, 1 directories, 0 links, 42094 bytes; 0 stored once for more than one path
[exit 4]
$ stratazip --locks office.stz
hr: 1 way(s) in (a password), 2 sealed segment(s), 980 bytes sealed; closed (no password or key given for it); id abd1cc39753c34e5e33b3c29f0f1b02d
in clear: 5 path(s)
$ stratazip --get office.stz hr/salaries.csv salaries.csv --pwfile pw.txt && head -2 salaries.csv
name,role,salary
Avery,engineer,100000
```

Without the password, what is in `hr` is not listed: only that the lock is there, and the status is 4, since something was left out. Anyone with the file can still see that there is a lock
called `hr`, that a password opens it, how many sealed records it holds, how long they are, and when each
commit was made; not the files' names, how many there are, or anything in them. If the password gets out,
`--rotate office.stz --lock hr -p --add-password` asks for the old one and a new one and makes a new
key; then `--compact office.stz -p`, with the new one, drops the records under the old key. A copy of the
archive made before that still opens with the old password, so replace your backups too. On a mounted archive, `--unlock ~/office-drive
hr` opens it and `--lock ~/office-drive hr` shuts it again, with the drive still mounted.

**If the archive is deleted while it is mounted**, the drive says so at once and still serves everything, and what you
write stays on it; nothing more is committed. Unmount it, and all it held, those changes too, goes into a new file beside
the old path, `office-kept-<date>-<time>.stz` (status 1). Until then the running drive holds the only copy, so don't
stop it by force. An archive that was moved is written on where it now is.

The lock is for `hr` from then on, and `--locks office.stz -p` says so: a file put there later, by `--sync` or on the
drive, is sealed, and so is one deleted and made again, until `--unseal`. To seal everything, and what comes later,
`-c <folder> <archive> -p` from the start, or `--seal office.stz . --lock hr -p`. A new file that no lock is for goes in
clear; in an archive with nothing in clear it goes under the one lock there is, or, if there are several, is
refused until `--lock <name>` says which. One limit, on the drive: an editor that saves by writing a new file and
renaming it over the old one may have that new file committed in clear, under its own name, before the rename; the drive then says
so (`selcpywrn`), and the next `--compact` drops that copy. In a sealed
folder it is sealed from its first byte, so keep what must stay sealed in one.
[SECURITY.md](../SECURITY.md) says what a lock protects and what it does not.

---

## 4. Two machines, one archive

`--two-way` keeps several folders in step through one archive: a laptop and a desktop, or a
folder at home and one at work. Each folder is a *replica*, named here with `--replica`.
Nothing is written into the folders but their own files; what each folder last agreed to is
kept in the archive.

```
$ stratazip --sync laptop shared.stz --two-way --replica laptop
synced: made; 3 new, 0 changed (0 patched), 0 same data, 0 deleted; into the folder 0 written, 0 removed; 0 converged, 0 merged, 0 conflicts kept; 119 bytes in; quick check spared 0, hashed 2 (119 bytes); 0.01 s
$ mkdir desktop; stratazip --sync desktop shared.stz --two-way --replica desktop
synced: 0 new, 0 changed (0 patched), 0 same data, 0 deleted; into the folder 3 written, 0 removed; 0 converged, 0 merged, 0 conflicts kept; 0 bytes in; quick check spared 0, hashed 0 (0 bytes); commit #2; 0.01 s
```

Both machines edit the same note, on different lines. The text edits are merged:

```
$ sed -i 's/call the bank/call the bank before noon/' laptop/notes/monday.txt
$ sed -i 's/book the car in/book the car in (Thursday)/' desktop/notes/monday.txt
$ stratazip --sync laptop shared.stz --two-way --replica laptop
synced: 0 new, 1 changed (0 patched), 0 same data, 0 deleted; into the folder 0 written, 0 removed; 0 converged, 0 merged, 0 conflicts kept; 98 bytes in; quick check spared 1, hashed 1 (98 bytes); commit #3; 0.01 s
$ stratazip --sync desktop shared.stz --two-way --replica desktop
synced: 0 new, 0 changed (0 patched), 0 same data, 0 deleted; into the folder 0 written, 0 removed; 0 converged, 1 merged, 0 conflicts kept; 109 bytes in; quick check spared 1, hashed 1 (97 bytes); commit #5; 0.01 s
$ cat desktop/notes/monday.txt
Plan for Monday
1. call the bank before noon
2. fix the gutter
3. reply to Sam
4. book the car in (Thursday)
```

When both change the same place, neither change is lost: the second is kept beside the file,
and the sync exits 1 so a script notices.

```
$ echo '- eggs' >> laptop/notes/list.txt; echo '- oat milk' >> desktop/notes/list.txt
$ stratazip --sync laptop shared.stz --two-way --replica laptop
synced: 0 new, 1 changed (0 patched), 0 same data, 0 deleted; into the folder 1 written, 0 removed; 0 converged, 0 merged, 0 conflicts kept; 40 bytes in; quick check spared 1, hashed 1 (40 bytes); commit #7; 0.01 s
$ stratazip --sync desktop shared.stz --two-way --replica desktop
synced: 0 new, 1 changed (0 patched), 0 same data, 0 deleted; into the folder 0 written, 0 removed; 0 converged, 0 merged, 1 conflicts kept; 44 bytes in; quick check spared 1, hashed 1 (44 bytes); commit #9; 0.01 s
failed: 1 conflict(s): changed on both sides, both kept, the other beside it: notes/list.txt (the archive's as notes/list.stz-conflict-20261126-163450-archive.txt) [cflkptfal]
[exit 1]
$ ls desktop/notes
list.stz-conflict-20261126-163450-archive.txt
list.txt
monday.txt
```

A file's content and its permissions are settled each on its own: one made private in one folder (`chmod 600`) while it is
edited in the other, text or not, is edited and private in both afterwards, and that is no conflict. Where both changed the
permissions, and not to the same, the folder's stay and the other's are named (`mbrkptwrn`), as `--merge` does for permissions
and for owners, keeping the first copy's.

**What stays out of it:** `--exclude .env` once, with `-c` or a sync, and the archive remembers. Every later sync of it, from
any folder on any machine, leaves out what matches, so the one time it isn't typed doesn't put a password file in. It is said
when the list changes; `--info` shows the list, and `--sync ... --no-exclude .env` takes one back.

```
$ stratazip --sync laptop shared.stz --two-way --replica laptop --exclude .env --exclude node_modules
note: the archive remembers to leave out .env, node_modules: every later sync of it keeps to that, from any folder ...
```

- Each folder keeps its own `.env`: none is written into another folder, and none is removed.
- What was in the archive before it was left out stays there as it was. `--exclude` is about what goes in from now on.
- In an archive where everything is under a lock, the list is under the lock too, since it could say what you would rather it
  didn't. A sync without the key is then refused, `--plain-ok` or not.
- The drive (`--mount --rw`) takes such a file, since refusing it could cost you what you were saving, and says so as it goes in and
  again at the unmount (`excaddwrn`). To take it out, delete it on the drive, then `--compact`.
- StrataZip 1.2 doesn't know the list. It leaves out only what it is told to each time, and compacting with it forgets the list.

**Across the network:** give the archive as `ssh://user@host/path/shared.stz` and only the
archive's tail crosses the wire. For that, a whole copy of the archive is kept on this machine
too, in `~/.cache/stratazip` (or `$STRATAZIP_CACHE`), readable by you alone; the first sync says
where. It may be removed when no sync runs: the next one fetches the archive whole. If the far archive is ever lost, that
copy is it as the last sync left it: the refusal names the file, and copying it back is enough. `--watch` syncs on every change, at most every 30 seconds;
each line it logs carries its code as any message does, a pass that fails is said and the watch
goes on (it ends with status 1), and a first pass refused (a folder not there) ends it.

### A server no client can erase

On the server, give each machine's key one command and nothing else, in `~/.ssh/authorized_keys`:

```
command="stratazip --serve /srv/backups/laptop.stz",restrict ssh-ed25519 AAAA... laptop
```

The laptop then syncs with `--sync project ssh://backup@server/laptop.stz`. Whatever path it asks for, it gets that archive,
and no shell. It can only add commits: one that deletes every file leaves them all in the history, where `--at` reads
them, and no client can compact the archive. So a laptop that is stolen, or runs something that encrypts its files,
cannot take the backup with it. Compact on the server, by hand, once you know the latest commits are good. A client can still fill the
server's disk.

### The data as it was known then

A backtest, or any study run again later, should see only what was known at the time. Keep the data folder in an archive with
`--watch research research.stz`, and mount it as it stood:

```
stratazip --mount research.stz then --at 2026-11-25T23:00
```

`then` is the whole folder as of the last commit before that moment, read-only: files corrected or added since are not in
it. `--log research.stz` lists the moments there are. A compaction ends the history before it, so don't compact an archive kept
for this.

One file is enough for a question, and `-` writes it to the next program. Here a price was corrected and a day added after
the archive was made (`--at 0`), so the average differs:

```
$ stratazip -q --at 0 --get research.stz candles.csv - | awk -F, 'NR > 1 { s += $2; n++ } END { print s / n }'
102.25
$ stratazip -q --get research.stz candles.csv - | awk -F, 'NR > 1 { s += $2; n++ } END { print s / n }'
100.833
```

---

## 5. Find things without unpacking them

`--index` keeps an index of the words in an archive's text files, and every later commit keeps
it current. Here, StrataZip's own documents:

```
$ stratazip -c manuals manuals.stz --index
11 files, 0 directories, 0 links, 131766 bytes; 0 stored once for more than one path; 1 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
search index brought up to date in commit #1: 11 document(s) (11 text; 0 from the index by SHA-256, nothing read), 0 deletion(s); 11 file(s) read, 131766 bytes (11 from the folder); 1 segment(s), 39015 -> 11412 bytes; 0.03 s
      LZMA-class    1 block(s):       131766 ->        42000 bytes (31.9%)
$ stratazip --search "damaged archive repair" manuals.stz --top 3
8 of 11 text file(s) match; 3 shown; 0.8 ms
  1     4.2977  README.md
  2     4.0511  FORMAT.md
  3     3.3696  CHANGELOG.md
```

The ranking decodes nothing. `--snippets` decodes each hit's best line:

```
$ stratazip --search "commercial licence price" manuals.stz --top 3 --snippets
7 of 11 text file(s) match; 3 shown; 3.3 ms
  1     3.9967  COMMERCIAL.md
            1: # Commercial licence
  2     3.0020  README.md
            7: <a href="COMMERCIAL.md"><img alt="Commercial licence available" src="https://img.shields.io/badge/commercial-licence%20available-D1AA55"></a>
  3     2.1951  CLA.md
            6: separately, under a commercial licence; the commercial licence is what pays for the
```

**For a language model:** `--passages` hands back the paragraphs that answer a question,
within a budget of words, ready to paste into a prompt (`--json` for a program):

```
$ stratazip --passages --search "repair a damaged archive with recovery records" manuals.stz --top 2 --budget 220
1 passage(s), 195 words of a budget of 220, from 8 file(s) read (191 passages cut, 113 holding a word of the query); 8 of 11 text file(s) match; 7.7 ms
---   1  1.0000  README.md:157-170 (bytes 9167+1113, 195 words)
**Damage is not a torn tail.** If a byte inside the journal is damaged, the commits after
it cannot be reached, and StrataZip says so rather than cutting them:

- `--info` shows the archive's state: whole, a torn tail, needs repair (something was read
  from its copy; nothing is lost), or damaged (with the byte and the commits out of reach).
- `-v` says NEEDS REPAIR (exit **3**) when the recovery records mend the damage (it mends it
  in memory and reads every commit through it; nothing is lost), and FAIL (exit **1**) when
  they cannot. Every command that reads does the same: `-d`, `--get` and the listings read
  through the recovery records and exit **3**, or read what they can reach, say what is lost,
  and exit **1**.
- No command writes to a damaged archive, or to one that needs a repair, until it is mended.
- `--repair <archive> <copy>` mends the copy: commit records from their second copies,
  everything else from the recovery records. With recovery records (`-r 5` for 5%) a
  damaged byte comes back as the original; without them, damage is found and reported.
- `--salvage <archive> <new>` writes a new archive of every file that can still be read,
  each checked by its SHA-256, and lists what was lost.
- Both take `--with <another archive>`, a copy or a backup that holds the same (section 6).
```

`--similar <path> <archive>` finds the files most like a given one.

---

## 6. When a disk goes bad

Here 32 bytes in the middle of an archive are overwritten, as a failing disk might.
With recovery records, nothing is lost:

```
$ stratazip -r 5 -c project safe.stz
26 files, 0 directories, 0 links, 2095258 bytes; 0 stored once for more than one path; 1 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
      LZMA-class    1 block(s):      2095258 ->       434642 bytes (20.7%)
$ printf 'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX' | dd of=safe.stz bs=1 seek=300000 conv=notrunc status=none
$ stratazip -v safe.stz
safe.stz: NEEDS REPAIR, 26 files, 0 directories, 0 links, 2095258 bytes; 0 stored once for more than one path, every SHA-256 checked; damaged (block 0 (bytes from 0): LZMA-class block corrupt), within its recovery records' reach: mended in memory, every commit read whole through them, nothing lost (--repair <archive> <copy> writes it back) [arcdmgrpr]
[exit 3]
$ stratazip --repair safe.stz mended.stz
1 damaged shard(s) rebuilt
$ stratazip -v mended.stz
mended.stz: OK, 26 files, 0 directories, 0 links, 2095258 bytes; 0 stored once for more than one path, every SHA-256 checked
```

`-v` exits 3, NEEDS REPAIR: everything was read, through the recovery records. `-d`, `--get` and the
listings read through them too, and exit 3. `--repair` writes a mended copy and leaves the damaged
one alone.

Without recovery records, damage is still found, never decoded into wrong bytes. `--salvage`
then keeps every file it can prove whole by its SHA-256, and names the ones it cannot. Smaller
blocks (`-b`, in KiB) mean a damaged block costs fewer files:

```
$ stratazip -b 256 -c project plain.stz
26 files, 0 directories, 0 links, 2095258 bytes; 0 stored once for more than one path; 3 segment(s) coded, 0 copied from the base, 0 file(s) not read again; 0 left out (not files, directories or links)
      LZMA-class   10 block(s):      2095258 ->       491732 bytes (23.5%)
$ cp plain.stz copy.stz
$ printf 'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX' | dd of=plain.stz bs=1 seek=300000 conv=notrunc status=none
$ stratazip -v plain.stz
plain.stz: FAIL block 5 (bytes from 1081581): LZMA-class block corrupt [arcdmgfal]
[exit 1]
$ stratazip --salvage plain.stz rescued.stz
lost: shardtest.cpp: its bytes cannot be read whole
lost: stratazip.cpp: its bytes cannot be read whole
salvaged into rescued.stz: 24 file(s), 1292577 bytes, 24 member(s) in all, from 0 commit(s); 2 item(s) lost
[exit 1]
```

**From another copy.** Most archives have a twin somewhere: last night's backup, the copy on another
machine, the one a sync service keeps. `--with` takes what is damaged from it, and only bytes that the
twin can prove by its own hashes. It can be older or newer than the damaged one, and it can be damaged
too, somewhere else: each mends the other. `--salvage --with` takes whole files, by their SHA-256, from
any archive that holds them, however it was made.

```
$ stratazip --repair plain.stz whole.stz --with copy.stz
1 place(s), 32 bytes, taken from copy.stz (the same archive, its base); nothing else is damaged
read back: the repaired copy checks
$ cmp whole.stz copy.stz
```

**In place.** `--repair --in-place` mends the archive under its own name. The copy it mends is read back
whole before it takes the name, by one rename, so a crash leaves the damaged archive or the mended one.
The damaged one is kept beside it, with the day in its name, for 30 days (`--keep-damaged 7d`, or `0` for
not at all). What cannot be mended whole is left as it was.

```
$ stratazip --repair --in-place safe.stz
safe.stz: mended in place, and read back whole: 1 damaged shard(s) rebuilt
the damaged one is kept as safe.stz.damaged-2026-12-26 until 2027-01-26 (after that a later --in-place of this archive removes it; it can go sooner)
```

**A whole file gone.** Recovery records mend damage inside an archive; they can't help when the archive itself is lost with
its disk. `--shards` writes a folder as several archives and a catalog that says what is in which; `--parity` adds files made
from all of them, so that what any one (or two, or `m`) of the files held can be made again from the rest. Put them on
different disks or machines; `--shard-dir <folder>`, once for each, says where they are:

```
$ stratazip -q -c project set.stz --shards 4 --parity 1
$ rm set.s2.stz
$ stratazip -q -v set.stz >said 2>&1; echo $?
4
$ stratazip --repair --in-place set.stz >said; echo $?
0
$ stratazip -q -v set.stz >said; echo $?
0
```

A parity file is about the size of the largest shard, and the shards are made about equal, so four shards with one parity file
cost a quarter more; that is less than a second copy of everything, and it survives the loss of any one file. The catalog may be
lost as well: every parity file carries a copy. Damage counts block by block (1 MiB): every file of the set may be damaged somewhere,
as long as no more than `m` of them are damaged in the same block.

Each shard is an ordinary archive, and you can go on syncing into it. The parity stays good for what it covered: a shard lost
later comes back as it was when the parity was made, and `-v set.stz` says which shards have grown since. `--reparity set.stz`
covers them as they are now; run it after a compaction, which writes a shard anew and takes it out of the set until then.

**On its own.** A disk can lose a byte in a file nobody opens for a year. `--sync` and `--watch` can look:

```
stratazip --sync ~/notes /backup/notes.stz -r 5 --verify-every 7d --auto-repair
```

Once a week every byte of the archive is checked against its own hashes, with nothing decoded: about as
long as reading the file. `--auto-repair` mends what is found, as `--in-place` does. Without it, a sync
at a terminal mends a copy, reads it back, and only then asks whether to put it in place: yes, no, or
always, which this machine remembers (`--no-auto-repair` takes it back). A timer or a script is never
asked: the sync says what is damaged and ends with status 3 or 1. `--status` says when each archive was
last found whole.

**The lesson:** for anything you cannot make again, add `-r 5`. It costs about 5% and turns a
bad sector from lost files into a repair.

---

## Asking for files by where, when and what

An archive holds every version of every file since it was made or last compacted. `--where` takes a question and gives
the versions that answer it: `--versions` asks it of all of them, `--list`, `--sums` and `-d` of the files there now, or
at `--at`.

```
$ stratazip --versions work.stz --where 'path:*.csv & size>1K'
work.stz: 2 version(s) of 1 path(s) of the 9 held, over 3 commit(s) since the archive was made
#0 until #1  - 0644         3893 data/prices.csv
#1 and now   - 0644        23893 data/prices.csv
$ stratazip --versions work.stz --where 'gone | renamed'
work.stz: 3 version(s) of 3 path(s) of the 9 held, over 3 commit(s) since the archive was made
#0 until #2  - 0644           14 notes/draft.md
#2 and now   = 0644           14 notes/final.md
#0 until #3  - 0644            9 notes/old.md
$ stratazip --versions work.stz --where 'at:#1 ^ at:now'
work.stz: 3 version(s) of 3 path(s) of the 9 held, over 3 commit(s) since the archive was made
#0 until #2  - 0644           14 notes/draft.md
#2 and now   = 0644           14 notes/final.md
#0 until #3  - 0644            9 notes/old.md
$ stratazip --list work.stz --where 'kind:file' --sort -size --top 1
- 0644        23893 data/prices.csv
1 of 6 path(s) (3 answer), 23893 bytes
$ stratazip -d work.stz csv --where 'path:data/**/*.csv'
2 files, 0 directories, 0 links, 24028 bytes; 0 stored once for more than one path
```

Each part of a question is a name and what is asked of it:

| Where | |
|---|---|
| `path:<pattern>` | the path; a pattern with no `/` is held against the name alone. `*` and `?` stay within a name, `**` crosses folders, `[a-c]` is one of a set, `[!a-c]` none of it |
| `under:<folder>` | that folder and all in it |
| `depth<=2` | how many names the path has |

| When | |
|---|---|
| `at:<time>` | there at that time; a day or a month means its end, as with `--at` |
| `during:<a..b>` | there at any time of it |
| `changed:<a..b>` | became what it is in that time: new, or with another content, mode, time, owner or link |
| `new`, `new:<a..b>` | the path was not there just before |
| `gone`, `gone:<a..b>` | deleted, and nothing took its place |
| `modified:<a..b>` | by the file's own modification time |
| `version:3` | its place among the versions held of its path, 1 the oldest |
| `writer:<pattern>` | the machine that committed it, by its name or number |
| `author:<pattern>`, `agent:<pattern>` | who answers for the commit, and the software that made it, where that was said |
| `note:<words>` | the commit's note holds these words, in any case |

| What | |
|---|---|
| `kind:<kind>` | `file`, `folder`, `link`, `pipe`, `socket` or `device` |
| `size>1M` | a file's length; `K`, `M`, `G` and `T` are of 1024; `size:1K..2K` is a range |
| `hash:<digits>` | its SHA-256 begins with these (four or more) |
| `same-as:<path>` | the content that some version of that path had |
| `grew`, `shrank` | than the version before it; `grew>50%`, `grew>1M` |
| `renamed` | its content left another path in the same commit |
| `copied` | its content was at another path already, and stayed there |
| `reverted` | its content is one the path had before, with another in between |
| `lock:<pattern>` | under that lock, its key given |

**Joining them:** `&` both, `|` either, `^` one and not the other, `!` not, with parentheses where they are needed; `!`
binds first, then `&`, `^` and `|`. So `at:#1 ^ at:now` is what differs between two times. `>`, `>=`, `<`, `<=` and `!=`
work where a number is asked for. Put a value with a space, a bracket or a sign in it in double quotes, and the whole
question in single ones, so the shell leaves it alone: `--where 'path:"my notes/*"'`.

**Times:** `now`, a commit (`#12`, or its name in `--log`), a year, a month, a day, a minute (`2026-12-26T09:30`, local
unless it ends in `Z`), or `@<seconds>`. `a..b` takes in all of both, `a..<b` stops before `b`, and `a..` and `..b` are
open.

**What it can't answer.** A compaction folds the history before it: a file that stood in the new base came from
somewhere, but the archive no longer says when or from what. `new`, `changed`, `grew`, `renamed` and the like are then
neither yes nor no of it. It isn't shown, and the count of such files is said (`whrunknte`). What a closed lock holds is
not asked at all, and that is said too.

`--sort` takes `path`, `kind`, `size`, `mtime`, `from` and `to`, joined by commas, `-` before one that goes down; `--skip`
and `--top` cut the list. With nothing to show, the status is 1. All of these work without a question too.

**Adding up:** `--by` gives a row a group instead of a row a file: `dir` (every folder with all beneath it, as `du` adds
them), `dir:2` (the first two names of the path), `kind`, `type` (a name's ending), `lock`, `writer`, `year`, `month`,
`day` (of the commit a version began at) and `content`, joined by commas.

```
$ stratazip --versions work.stz --by dir --sort -bytes
  versions    paths  contents           bytes  dir
         9        8         5           27958  .
         5        4         3           27921  data
         2        2         1             135  data/old
         4        4         2              37  notes
$ stratazip --list work.stz --by type --where 'kind:file'
  versions    paths  contents           bytes  type
         2        2         2           24028  .csv
         1        1         1              14  .md
```

`--versions` counts history: here `data` holds two versions of `prices.csv`. A folder's bytes are what its files hold, not
what they take in the archive.

**For a script:** `--show` names the columns wanted, in order. With `--jsonl` or `--csv` it cuts the table to them; alone,
it prints bare values with a tab between. `--distinct content` keeps one file for each content.

```
$ stratazip --list work.stz --where 'path:*.csv' --show size,path
135	data/old/rates.csv
23893	data/prices.csv
```

## Listings as tables

`--list`, `--sums`, `--diff`, `--log`, `--versions` and `--status` give their rows for another program with
`--jsonl` (JSON Lines, one object a line) or `--csv` (a first line of column names). A command has one
set of columns, the same in both forms and in every row; a later version may add columns at the end
of a row, before `escaped` where there is one, and never renames or removes one.

`--versions` shows a history at once: each version of each file the archive still holds, and the
commits it lived between. `#0` is the archive as first made, or as last compacted.

```
$ stratazip --versions site.stz
site.stz: 7 version(s) of 5 path(s), over 2 commit(s) since the archive was made
#0 until #2  l 0777            0 home -> index.html
#0 and now   - 0644            6 index.html
#0 and now   d 0755            0 reports
#0 until #1  - 0644           14 reports/q1.txt
#1 until #2  - 0644           14 reports/q1.txt
#2 and now   - 0644           25 reports/q1.txt
#1 and now   - 0644           14 reports/q2.txt
$ stratazip --versions --jsonl site.stz reports/q1.txt | python3 -c "
import sys, json
for v in map(json.loads, sys.stdin):
    print(v['from_commit'], v['to_commit'], v['size'], v['sha256'][:12])"
0 1 14 a9f51ebd5a4c
1 2 14 1376e3c8494b
2 None 25 2a9299e14ede
```

To read one of them back, give its commit: `--at 1 --get site.stz reports/q1.txt q1.txt`.

| Command | Columns, in order |
|---|---|
| `--list` | `path` `kind` `size` `mode` `mtime` `sha256` `target` `same_data` `lock` `uid` `gid` `user` `group` `device` `shard` `escaped` |
| `--sums` | `path` `size` `sha256` `escaped` |
| `--diff` | `path` `change` `by_time` `old_kind` `old_size` `old_mode` `old_mtime` `old_sha256` `old_target` `new_kind` `new_size` `new_mode` `new_mtime` `new_sha256` `new_target` `old_uid` `old_gid` `old_user` `old_group` `new_uid` `new_gid` `new_user` `new_group` `escaped` |
| `--log` | `number` `name` `writer` `writer_label` `count` `time` `own_clock` `author_time` `committer_time` `added` `changed` `deleted` `members` `data_bytes` `bytes` `attic` `key_records` `sealed_unread` `signed` `closing` `replica` `index_only` |
| `--versions` | `path` `kind` `size` `mode` `mtime` `sha256` `target` `lock` `from_commit` `from_name` `from_time` `to_commit` `to_name` `to_time` `escaped` |
| `--status` | `folder` `archive` `state` `commit` `time` `error` `error_time` `escaped` |

What they hold:

- **A value that is not there** is `null` in JSON and an empty field in CSV: a folder has no size, a
  file still held has no `to_commit`, a commit of a 1.2 archive has no name.
- **`kind`** is `file`, `directory`, `link`, `pipe`, `socket`, `character device` or `block device`
  (`device` is then its two numbers, `1:3`). `mode` is the permissions in octal, as text.
- **Times** are UTC to the nanosecond, always the same length, so they sort as text:
  `2026-12-23T12:40:44.101058934Z`.
- **A version lives from `from_commit` until just before `to_commit`.** The rows alive at commit *n* are
  those with `from_commit` ≤ *n* and `to_commit` above it or absent: the tree `--at n` gives.
- **`lock`** names the open lock a file is in, absent for the plain tree. A file sealed at a commit ends
  there in the plain tree and begins in the lock. `shard` is the shard's file, for a catalog.
- **`change`** (`--diff`) is `added`, `removed`, `changed`, `kind`, `permissions`, `owner`, or `unknown` for a path
  that may be under a lock not open. `by_time` is true when only size and time were compared.
- **`same_data`** is true for a file whose content is stored once for more than one path.
- **`sealed_unread`** (`--log`) counts the commit's sealed parts of locks not open; `added`, `changed`
  and `deleted` do not know what those did.
- **Order**: by path, a path's versions by time; `--log` by commit.

**Names.** A name is written exactly wherever the form can hold it, so two tables join on `path`. JSON
holds any name that is UTF-8. CSV holds any that is UTF-8 without a control character (a line break
in a name would break the row for many programs). Any other row has its names as messages print
them (`\n`, `\x1b`, a backslash doubled), and says so: `escaped` is true.

**What is omitted is never a row.** A lock not open, or a shard not found, is named on standard error
with its code, and the status is 4, as for any reader. A pipe hides that status: in a shell script use
`set -o pipefail`, or `--strict`, which refuses instead of leaving a lock's files out.

`--json`, where a command has it (`--diff`, `--log`, `--info`, `--search`), is one document with the
whole answer, as before.

---

## Every option

This is `stratazip --help all` from `main` (1.3, in development), in full. `stratazip --help` alone is
the first commands to know, and `stratazip --help <command>` one command's form with every option it takes.
An option a command cannot keep is refused (`optcmbusg`), never ignored.

```
StrataZip 1.2.90: format HDZ11 at every level (HDZ9 at 1 to 3 with --format 9); reads HDZ6 to HDZ10
usage: stratazip <command> <paths> [options]
One command a line; options before or after it. An option given twice counts as given last, unless it is
repeatable. A path that starts with - is written ./-name. An option a command cannot keep is refused.

make and open:
  -c, --compress <in> <out>      archive a file or a folder; "-" for stdin or stdout. A folder given
                                 -p or --to is sealed whole.
  -d, --decompress <archive> <out> [path...]
                                 extract it: a folder's archive into the directory <out>; with
                                 paths, only those files and folders.
  --get <archive> <path> <out>   one member of a folder's archive; a folder is written as the
                                 directory <out>.
  --compact <archive>            fold the commits appended to an archive into a new one at the
                                 archive's own level (or -l), unchanged segments copied still
                                 compressed; it replaces the old by one rename, so a crash leaves
                                 the old or the new. A signature it was not asked to renew
                                 (--sign-with) is named, and the status is 4.
  --upgrade <archive>            give an archive an older version made lasting names for its
                                 commits; after it, StrataZip 1.2 can read the archive but no longer
                                 write it. With --compact, as it compacts.

list and look back:
  --list <archive>               the members of a folder's archive.
  --sums <archive>               every file's SHA-256 as sha256sum writes it, from the archive's
                                 index, decoding nothing: for sha256sum -c.
  --diff <a> <b>                 what changed from a to b, each an archive or a folder, without
                                 unpacking: A added, D removed, M changed, T another kind, P
                                 permissions only, O the owner only, ? perhaps under a lock not
                                 open; by size and time as the quick check, or with --hash by
                                 SHA-256; exit 0 the same, 1 not.
  --log <archive> [path]         every commit the archive holds: its number, time, what it added
                                 (+), changed (~) and deleted (-), its bytes, whether a signature
                                 reaches it, the replica that made it, whether it is the search
                                 index's own; with a path, the commits that touched it or anything
                                 under it. After a compaction the history starts again (it says so).
  --versions <archive> [path]    every version of every path (or of one, or a folder's) that the
                                 archive still holds: what it was, and from which commit until
                                 which.
  --info <archive>...            what an archive is made of, without decoding it: its coders,
                                 properties and feature bits, its state (whole, a torn tail, needs
                                 --repair, damaged), the journal, the locks, how far the signatures
                                 reach, the attic, the replicas and the search index; with --json,
                                 all of it as JSON, and a directory's members with their sizes,
                                 times and SHA-256s.
  --analyze <path>               what the analysis sees in a file (or each file of a folder) and the
                                 coder each level takes; "cut as" is the kind a file is given in a
                                 folder (text, table, picture, audio, DNA, code, binary, compressed
                                 or stored by signature); "shares blocks with" names the files it
                                 would share a block with at the level given (-l).
  -k, --check <file>...          round trip in memory, and report ratio and speed.

check and mend:
  -v, --verify <archive>...      decode and check, writing nothing; exit 0 OK, 3 NEEDS REPAIR
                                 (nothing lost: damage the recovery records mend is mended in memory
                                 and read through, as -d, --get and the listings do; --repair writes
                                 it back), 1 FAIL.
  -x, --repair <archive> <out>   a copy repaired from the recovery records (and commit records from
                                 their copies); damage no record reaches is named, exit 1.
  --salvage <archive> <new archive>
                                 a new archive of every file that can still be read from a damaged
                                 one, and a list of what was lost.

the drive:
  --mount <archive> <dir>        serve a folder's archive as a drive (Linux), until --umount <dir>
                                 or Ctrl-C; read-only unless --rw (a one-stream archive does not
                                 mount: archive a folder).
  --umount <dir>                 end a mount.

sync:
  --sync <folder> <archive>      the folder into the archive: one commit of what changed (the quick
                                 check, then the hash); a missing archive is made. Each path's owner
                                 goes in with it, the user's and the group's name included
                                 (--no-owners: none). <archive> may be
                                 ssh://[user@]host[:port]/path: only the archive's tail crosses.
  --watch <folder> <archive>     --sync on every change, at most every --commit-interval seconds
                                 (30).
  --status                       the folders this machine syncs, as it remembers them
                                 (~/.local/state/stratazip): the archive of each, how far it had
                                 come and when, whether it stands so now (not there, another, gone
                                 back, further on), why the last run did nothing, if it did, and
                                 since when all of a long history was read and checked.
  --merge <a> <b>                b's changes since their common commit fused into a.
  --serve <archive>              the far side of a remote sync (stdin and stdout).

locks and signatures:
  --keygen <name>                a key set: <name>.key (secret, locked by a password) and <name>.pub
                                 (to share).
  --pubkey <key>                 the public key (hcy4pub) of a secret key file.
  --seal <archive> <path>... --lock <name>
                                 seal files or folders under a lock (-p, --to for a new one), and
                                 what is at those paths from then on; . is everything. On a mount:
                                 --seal <path>... --lock <name>.
  --unseal <archive> <path>...   open them back (-p or --key); . is everything, and what comes later
                                 (a lock for everything stays one until then). On a mount: --unseal
                                 <path>...
  --relock <archive> --lock <name>
                                 add a way in (--add-password, --to), or remove one
                                 (--remove-password, --remove-pwfile, --remove-key); removing a way
                                 in is not revocation (who had it may have kept the key): --rotate
                                 is.
  --rotate <archive> --lock <name>
                                 a new key for a lock; its ways in are --add-password, --to.
  --locks <archive>              the locks, their ways in and sizes, and (with a key) what each is
                                 for.
  --unlock <mountpoint> <lock>   open a lock on a mounted archive (-p or --key).
  --lock <mountpoint> <lock>     shut a lock on a mounted archive. (Given first; anywhere else
                                 --lock is the option.)
  --seal-dir <path in a mount> --lock <name>
                                 a folder of a mounted archive sealed, and what is put in it from
                                 then on.
  --sign <key> <archive>         sign an archive as it stands: Ed25519ph and ML-DSA-65; verifying
                                 needs both.
  --verify-sig <pub> <archive>   check the signatures by a public key, and say how far they reach.

search:
  --index <archive>              index an archive's text files, or bring its index up to date. With
                                 -c or --sync, as they write.
  --search "words" <archive>     the files that match, ranked by BM25, nothing decoded; -p or --key
                                 reaches the sealed files of open locks too.
  --similar <path> <archive>     the files most like that one (by a hashed embedding of words).

archives built on others, and shards:
  --fingerprint <archive>        the content fingerprint a --ref names an archive by.
  --embed-refs <archive>         carry the reference files its blocks read inside it (every saving
                                 kept).
  --add-shard <catalog> <archive>...
                                 archives added to a catalog (made if missing), or refreshed when
                                 listed; each has its own writer, newest wins.
  --reparity <catalog>           its parity files made again from the shards as they are now (the
                                 first time with --parity <m>). Parity covers each shard to its last
                                 commit then, and goes on doing so while more are written; a
                                 compaction of a shard takes it out until this.

StrataZip itself:
  --test, --test=quick, --test=medium, --test=full, -t
                                 the self-test: quick (seconds: the golden archives, round trips,
                                 the ciphers' known answers, damage found and mended); =medium more
                                 (minutes: damage at every byte of small archives, crash loops,
                                 locks and signatures); =full, or -t, all of it (about an hour; what
                                 each build is checked with). What needs a mount or more is said and
                                 skipped if unavailable.
  --kernels                      the processor paths this machine takes, each checked against the
                                 plain one.
  --version                      the version, and the formats it writes and reads.
  --help, -h [<command> | all]   the first commands to know; one command's form and options; or
                                 everything.

options, making an archive:
  -l <1-10>                      the level (default 4): 1 to 3 fast both ways; 4 about xz -6's size,
                                 slower to make, as fast to open; 5 and 6 smaller on text and
                                 tables, slower to open; 7 for strength, 9 for the smallest file at
                                 a practical pace; 10 is -e. With -c, --sync, --watch, --merge,
                                 --compact, --salvage, --seal, --unseal, --rotate, --seal-dir,
                                 --embed-refs, --add-shard, --analyze and -k.
  -e, --extreme                  level 10: every resource for the last bits; tables sized to the
                                 free memory (at most 75% of it); decoding needs the same memory per
                                 thread, and fewer threads if memory is short; a reader refuses only
                                 when the machine's whole memory is too small, and says so when what
                                 is free now is short. With -c, --sync, --watch, --compact,
                                 --salvage, --analyze and -k.
  -F, --compress-all             code everything, even data as dense as noise (archives, encrypted
                                 data), which levels 1 to 9 store as it is. With -c, --sync,
                                 --watch, --compact, --salvage, --analyze and -k.
  -b <KiB>                       the block size, 64 to 1048576 (default 4096; 16384 at level 4;
                                 65536 at levels 5 and 6; 8192 at level 9; 262144 at level 10). An
                                 archive keeps the one it was made with. With -c, --sync, --watch,
                                 --analyze and -k.
  -r <percent>                   recovery records, 0 to 100 (default 0): with one, --repair mends a
                                 damaged byte to the original; without, damage is found and said, no
                                 writer touches the archive, --salvage keeps the rest. An archive
                                 keeps the percentage it was made with. With -c, --sync, --watch,
                                 --salvage, --add-shard, --reparity and -k.
  --from <archive>               the archive this one replaces, for speed: what has not changed is
                                 copied from it. With -c of a folder.
  --exclude <glob>               leave out what matches a name or a path (a folder and all under
                                 it); repeatable. The archive remembers it: every later sync keeps
                                 to it, from any folder (--info lists what it remembers). What is in
                                 it already stays. With -c of a folder, -c of a folder given -p or
                                 --to, -c with --shards, --sync and --watch.
  --exclude-from <file>          the same, one glob a line. With -c of a folder, -c of a folder
                                 given -p or --to, -c with --shards, --sync and --watch.
  --no-exclude <glob>            take back one the archive remembers, given as it lists it;
                                 repeatable. With --sync.
  --no-owners                    no owners in what it writes. (-c and a one-way sync record each
                                 path's owner, the user's and the group's name with it, and a sync
                                 adds them to files archived without; what a sync both ways writes
                                 later has none.) An archive made or compacted with it keeps owners
                                 out from then on, whoever writes it. With --diff, owners are not
                                 compared. With -c of a folder, -c of a folder given -p or --to, -c
                                 with --shards, --sync, --watch, --merge, --compact, --salvage,
                                 --seal, --unseal, --rotate and --diff.
  --owners                       record owners again, in an archive that keeps them out. With
                                 --sync, --watch and --compact.
  --one-file-system              enter no file system mounted inside the folder. With -c of a
                                 folder, -c of a folder given -p or --to, -c with --shards, --sync
                                 and --watch.
  --cross-mounts                 enter network and FUSE mounts inside it too (else omitted, named).
                                 With -c of a folder, -c of a folder given -p or --to, -c with
                                 --shards, --sync and --watch.
  --group-alike                  near-copies of dense files (images, archives, noise) kept together
                                 across the whole tree, so they are coded as one. With -c of a
                                 folder, -c with --shards, --sync, --watch, --compact, --salvage and
                                 --analyze.
  --no-group-alike               never (as today, unless --group-alike is given). With -c of a
                                 folder, -c of a folder given -p or --to, -c with --shards, --sync,
                                 --watch, --compact, --salvage and --analyze.
  --replace                      the new file takes the place of the one there. Without it a command
                                 that writes a new file refuses a name already taken (but for an
                                 empty file). An archive replaced takes its history with it: --sync
                                 adds to one. With -c, -d, --get, -x and --salvage.
  --with <archive>               and what the archive cannot mend by itself taken from another that
                                 holds the same: a copy of it, a replica, the backup before it, one
                                 made from it (--from). Only bytes that archive's own hashes prove,
                                 and the result read back whole; given again for each. With -x and
                                 --salvage.
  --in-place                     the archive mended where it stands (--repair --in-place <archive>):
                                 a copy beside it is mended and read back whole, and takes its name
                                 by one rename; the damaged one is kept as <archive>.damaged-<day>.
                                 Where it cannot be mended whole, nothing changes. Of a catalog with
                                 parity: every file of the set, those that are lost made again. With
                                 -x.
  --auto-repair                  an archive found damaged that can be mended whole is, as --repair
                                 --in-place does it, and the sync goes on; the damaged one is kept.
                                 What cannot be mended whole is left as it is, and said. Without it
                                 a --sync at a terminal asks, once it has mended a copy and read it
                                 back; "always" is remembered on this machine, and a timer or a
                                 script is never asked. With --sync and --watch.
  --no-auto-repair               not that, and an "always" said before is taken back. With --sync
                                 and --watch.
  --verify-every <time>          the archive checked when its last check is this old (7d): every
                                 byte of it against its own hashes, nothing decoded. When that was
                                 is remembered by this machine (--status says it). With --sync and
                                 --watch.
  --keep-damaged <time>          how long --in-place and --auto-repair keep the damaged one: 30d; 0
                                 for not at all. With -x, --sync and --watch.
  --read-back                    the new archive read back and checked before it takes its name: on
                                 a failure the old one stands and the command says why. With -c of
                                 one file, -c of a folder, -c of a folder given -p or --to,
                                 --compact, -x and --salvage.
  --format <9|11>                9: StrataZip 1.1's format (levels 1 to 3), for an archive that must
                                 go to a 1.1: no properties, journal, locks or sync. With -c of one
                                 file, -c of a folder, -c of a folder given -p or --to, -c with
                                 --shards and -k.
  --resolve-refs                 compact an archive built on references into one that needs none.
                                 With --compact.
  --replica-age <days>           a compaction forgets a folder not synced for that long (180; 0
                                 keeps every one). With --compact, --sync, --watch and --mount --rw.
  --forget-replicas              a compaction forgets every folder: an archive to give away. With
                                 --compact, --sync, --watch and --mount --rw.

options, reading one:
  --at <commit|time>             the archive as it stood after that commit (0 the base; now; a time,
                                 2026-11-18T23:15 local or with Z, or @<seconds>: the last commit at
                                 or before it). A time before the archive began is refused, with
                                 when it began. --diff takes it twice: the old side's, then the new
                                 side's (one: what changed since). A mount at a commit is read-only.
                                 With -d, --get, --list, --sums, --diff, --info and --mount.
  --where <question>             only what answers: 'path:**/*.csv & size>1M & changed:2026-12'.
                                 Where: path, under, depth. When: at, during, changed, new, gone,
                                 modified, version, writer. What: kind, size, hash, same-as, grew,
                                 shrank, renamed, copied, reverted, lock. Joined by & (both), |
                                 (either), ^ (one and not the other), ! (not) and parentheses;
                                 docs/GUIDE.md has each. --list, --sums and -d ask it of the paths
                                 there now (or --at), --versions of every version held. Status 1
                                 where nothing answers. With --list, --sums, --versions and -d.
  --sort <column,...>            by path, kind, size, mtime, from, to (the commits it began and
                                 ended at); - before one that goes down: -size,path. With --by: its
                                 columns. With --list, --sums, --versions and -d.
  --by <key,...>                 a row a group: how many versions, paths and contents, and their
                                 bytes. dir (every folder with all beneath it), dir:2 (the first two
                                 names), kind, type (a name's ending), lock, writer, year, month,
                                 day (of the commit it began at), content. With --list and
                                 --versions.
  --show <column,...>            only those columns of the table (docs/GUIDE.md names them), in that
                                 order; with neither --jsonl nor --csv, bare values with a tab
                                 between. With --list, --sums and --versions.
  --distinct content             one file for each content: the first, by path. With --list, --sums,
                                 --versions and -d.
  --skip <n>                     without the first n (after --sort, before --top). With --list,
                                 --sums, --versions and -d.
  --overwrite                    files in the folder that are not as the archive has them are
                                 replaced. Without it, or --skip-existing, they are named and
                                 nothing is written; a file with the same bytes is none of them. The
                                 archive being read is never written over. With -d and --get.
  --skip-existing                those files are left as they are, named (status 4), and the rest is
                                 written. With -d and --get.
  --same-owner                   owners (by name, else number) given back, as root always. With -d
                                 and --get.
  --no-hard-links                a file with several names written once for each, not linked. With
                                 -d and --get.
  --jsonl, --csv                 the listing as a table, a row a line, the same columns always
                                 (docs/GUIDE.md names them); what is omitted is said on standard
                                 error with its code (status 4), never as a row. With --list,
                                 --sums, --diff, --log, --versions and --status.
  --json                         one JSON document. With --diff, --log, --info, --analyze, --search
                                 and --similar.
  --hash                         compare contents by SHA-256. With --diff.
  --estimate                     add sizes at levels 4, 5 and 9 from samples. With --analyze.
  --quick                        without decoding: every record framed, every CRC no decoder is
                                 needed for, the base's digest, each commit's SHA-256, each recovery
                                 record's shards; says what it did not check. DAMAGED where only a
                                 decoder can say whether a file is lost (exit 1). With -v.
  --pubkey <key>                 after -v --quick: the signatures too. With -v.
  --expect-commit <n[:sha256]>   refuse an archive whose last commit is older than the one named, or
                                 another: it may have been rolled back. With the commands that open
                                 an archive, --sign and --verify-sig.

options, the drive:
  --rw                           writable: changes go into a journal appended to the archive,
                                 committed on fsync, every --commit-interval seconds and at unmount;
                                 a crash costs only what was written since. With --mount.
  --commit-interval <seconds>    the drive's: default 5; 0 commits only on fsync, 256 MiB staged,
                                 unmount. --watch's: default 30. With --mount --rw and --watch.
  --fast-fsync                   an fsync commits its file alone; a patch's SHA-256 is left pending
                                 until the next whole commit (the archive gets the must-read bit
                                 "pending hashes" until --compact). With --mount --rw.
  --allow-other, --no-allow-other
                                 other users may enter, their permissions checked against the owners
                                 kept (on as root; otherwise needs user_allow_other). With --mount.
  --journal-level <1-9>          the level changes are coded at (default 4). With --mount --rw.
  --compact-on-unmount           compact the archive when the mount ends (as --compact). With
                                 --mount --rw.
  --cache <MiB>                  decoded blocks kept, 16 or more (default a quarter of free memory,
                                 at most 1 GiB). With --mount.
  --no-use-record                keep no record of which files are read. With --mount --rw.
  -v, --verify                   check a file's SHA-256 before serving any of it. With --mount.

options, the sync:
  -n, --dry-run                  the plan only: nothing written. With --sync, --watch, --merge,
                                 --compact, --list, --log, --versions, --sums, --diff, --analyze,
                                 --info, -k, -v, --locks, --verify-sig, --pubkey, --fingerprint,
                                 --search and --similar.
  --two-way                      both ways through the archive, which remembers what each folder
                                 last agreed to (nothing is written in the folder but its files);
                                 one change propagates, the same change converges, texts merge
                                 (diff3), other conflicts keep both. With --sync and --watch.
  --replica <name>               names the folder (else machine and path). With --sync and --watch.
  --confirm-deletions            allow a sync that deletes more than half of the tree's files. With
                                 --sync and --watch.
  --rehash                       read every file: without it, one whose size and time are as the
                                 archive has them is taken as unchanged. With --sync, --watch and -c
                                 of a folder.

options, what a commit says of itself:
  -m, --note <text>              a note kept with the commit this makes (or with the archive -c
                                 makes), and shown by --log; under the lock where all that changes
                                 is under one, in clear otherwise. With -c of a folder, -c of a
                                 folder given -p or --to, --sync, --merge, --seal, --unseal,
                                 --relock and --rotate.

options, what a commit says of itself:
  --author <text>                who answers for the commit, as --log shows it. Without it,
                                 STRATAZIP_AUTHOR of the environment; without either, none is
                                 written. With -c of a folder, -c of a folder given -p or --to,
                                 --sync, --watch, --merge, --mount --rw, --seal, --unseal, --relock
                                 and --rotate.

options, what a commit says of itself:
  --agent <text>                 the software that made its changes for them: claude-opus-5-6 via
                                 Code, say (else STRATAZIP_AGENT; else none). With -c of a folder,
                                 -c of a folder given -p or --to, --sync, --watch, --merge, --mount
                                 --rw, --seal, --unseal, --relock and --rotate.
  --new                          the archive given is this folder's from now on, though this machine
                                 remembers another one for it, or that one is missing (a new one is
                                 made then). With --sync and --watch.
  --accept-older                 go on from an archive that has come less far than this machine
                                 remembers (an older copy put back). With --sync, --watch, --merge,
                                 --mount --rw, --seal, --unseal, --relock, --rotate, --sign, --index
                                 and --embed-refs.
  --confirm-changes              allow a sync that takes in more than half of the tree's files
                                 changed at once, most of them turned to noise (as a program that
                                 encrypts them leaves them). With --sync and --watch.
  --compact                      compact after it. With --sync and --watch.
  --prefer <newer|local|archive>
                                 which side keeps the name in a conflict. With --sync, --watch and
                                 --merge.
  --no-merge                     no text merge: a file changed on both sides is a conflict. With
                                 --sync, --watch and --merge.
  --fsync                        sync each file it writes into the folder. With --sync and --watch.
  --patch-min <MiB>              files this large are patched, not written whole (default 1). With
                                 --sync and --watch.
  --plain-ok                     a new path may go in clear: a lock not open may hold it, or
                                 everything else is under a lock (it is sealed under that one, or
                                 refused). With --sync, --watch, --merge and --mount --rw.
  --ssh <command>                the ssh to run. With --sync with ssh://.
  --remote-cmd <program>         stratazip's name on the far side. With --sync with ssh://.
  --compact-every <time>         compact as it goes: 90s, 30m, 12h, 7d. With --watch.
  --unit                         print a systemd user unit for this watch, with the options given.
                                 With --watch.
  --poll                         a pass every interval (always so on macOS), for a network or FUSE
                                 mount whose changes the kernel misses. With --watch.

options, locks and signatures:
  -p, --password                 a password, asked for. With the commands that open an archive, -c
                                 of a folder given -p or --to, --unlock and --seal-dir.
  --pwfile <file>                a password read from a file: the lock's, --key's or --sign-with's.
                                 With the commands that open an archive, -c of a folder given -p or
                                 --to, -c of a folder, --unlock, --seal-dir, --keygen, --sign and
                                 --pubkey.
  --key <file>                   a secret key that opens a lock; repeatable. With the commands that
                                 open an archive, --unlock and --seal-dir.
  --to <pub>                     a public key that will open the lock; repeatable. With -c of a
                                 folder given -p or --to, --seal, --relock, --rotate and --seal-dir.
  --lock <name>                  the lock meant; for a reader, the one lock to open (else every lock
                                 the key opens); for a writer, the lock a new path goes under when
                                 none is for it. With the commands that open an archive, -c of a
                                 folder given -p or --to and --seal-dir.
  --kdf <interactive|moderate|sensitive>
                                 what a guess at a password costs (moderate). With -c of a folder
                                 given -p or --to, --seal, --relock, --rotate, --seal-dir and
                                 --keygen.
  --pad                          a new lock padded: sealed lengths say little (at most 12% more).
                                 With -c of a folder given -p or --to, --seal, --rotate and
                                 --seal-dir.
  --add-password                 a new password as a way in, asked for. With --relock and --rotate.
  --remove-password              a password's way in removed, asked for. With --relock.
  --remove-pwfile <file>         the same, read from a file. With --relock.
  --remove-key <id|pub>          a key's way in removed; repeatable. With --relock.
  --paper                        print a paper key too, which makes the whole key set again. With
                                 --keygen.
  --restore <file>               make the key set from a paper key. With --keygen.
  --sign-with <key>              the command signs once, after its last commit; the drive at
                                 unmount, when a lock is shut, and every --sign-every seconds.
                                 Ed25519ph and ML-DSA-65; verifying needs both, and so an hcy4pub
                                 key: --pubkey <key>. With -c of a folder, -c of a folder given -p
                                 or --to, -c of one file, --sync, --watch, --merge, --compact,
                                 --upgrade, --mount --rw, --seal, --unseal, --relock, --rotate,
                                 --index and --embed-refs.
  --sign-pwfile <file>           the signing key's password from a file of its own (--pwfile is then
                                 the lock's or --key's; with --sign-with alone it is the key's).
                                 With -c of a folder, -c of a folder given -p or --to, -c of one
                                 file, --sync, --watch, --merge, --compact, --upgrade, --mount --rw,
                                 --seal, --unseal, --relock, --rotate, --index and --embed-refs.
  --sign-every <seconds>         how often the drive signs (300; 0: every commit). With --mount
                                 --rw.

options, search:
  --index                        index the text files as it archives (every commit after keeps the
                                 index current; compaction writes it again). With -c of a folder, -c
                                 of a folder given -p or --to, -c with --shards and --sync.
  --top <n>                      how many (--search: 20 files, 10 passages; 0: all). With --search,
                                 --similar, --list, --sums, --versions and -d.
  --snippets                     each hit's best line, decoded. With --search.
  --brute                        from the files themselves, no index needed: slow, and what the
                                 index is checked against. With --search and --similar.
  --passages                     passages for a language model instead of files: the best files'
                                 text cut into paragraphs, ranked (BM25 and the embedding) and
                                 spread (MMR: a passage like one chosen gives way); with --json,
                                 each with its path, bytes, lines, scores and text. With --search.
  --files <n>                    with --passages: how many files are read (20). With --search.
  --budget <words>               with --passages: at most this many words. With --search.

options, references and shards:
  --ref <archive>                an archive this one is built on (repeatable: a collection), named
                                 in it by its content fingerprint; for a reader, where to find it.
                                 With the commands that open an archive, -c of a folder, -c of a
                                 folder given -p or --to and -c with --shards.
  --shards <n>                   n shard archives (<out>.s1.stz ...) of about equal bytes, and <out>
                                 a catalog routing each path to its shard. With -c with --shards.
  --parity <m>                   m parity files (<out>.p1.stz ...) beside the shards, each of about
                                 one shard's size: what any m of the files held can be made again
                                 from the rest (--repair --in-place <catalog>), and the catalog.
                                 With -c with --shards and --reparity.
  --shard-dir <dir>              where shards and parity files are looked for when not beside the
                                 catalog; repeatable, a folder for each disk they lie on. With -d,
                                 --get, --list, --info, -v, --diff, --mount, --search, --similar,
                                 --reparity and -x.
  --upgrade                      lasting names for the commits, as it compacts. With --compact.

options, every command:
  -j <threads>                   worker threads, at most (default 0: all).
  --memory <size>                the memory budget (MiB, or with K, M, G or T: --memory=12G);
                                 otherwise what the system says is available, or a container's
                                 limit. Making keeps to it: at levels 7 to 10 with smaller tables,
                                 for a file up to a few percent larger. Reading takes fewer threads,
                                 but at least what one block needs.
  --strict                       refuse, writing nothing, where something would be omitted.
  -q, --quiet                    no report. What was omitted, and every line with a code, is still
                                 said.

exit status: one table for every command; each message on stderr ends with its code, whose
  last three letters give the status:
  0 done (a note, a warning); 1 failed after it started, or the answer was no: nothing found
  (--get, --search, --salvage that lost a file), damage the recovery records cannot mend, --diff
  found a difference, a sync or a merge kept a conflict, or a remote sync's connection broke;
  2 refused before it started: nothing written (a usage mistake, another writer holding the
  archive, an archive not there or not an archive, one a later version wrote that this one cannot
  read or write faithfully, an output it cannot write, a wrong key, a commit not the one
  --expect-commit names, too little memory, a shard or a reference it needs not found, --strict);
  3 done, but the archive needs --repair: a commit, the properties or a record header was read from
  its copy, or damage was mended in memory from the recovery records, and nothing is lost;
  4 done, but not whole: something omitted and named on stderr (a file it cannot read or make,
  one that changed while read, a mount not entered, a folder it cannot open, with --format 9 a
  name that is not UTF-8, a lock not open or of a later version, a member a later version must
  read, a shard of a catalog not found or not the one listed, paths a route sends to a shard that
  no longer holds them, files a search could not reach, a signature a compaction was not asked to
  renew)
```

<!-- codes -->
## Messages and their codes

Every message StrataZip prints on stderr ends with a code in brackets: three three-letter parts, the thing the message is about, what about it, and what happened (`filbsyomt`: a file, busy, omitted). Its name is the same read the other way round (OMITTED-BUSY-FILE). The last part gives the exit status: `nte` NOTE (0), `wrn` WARNING (0), `omt` OMITTED (4), `fal` FAILED (1), `rpr` REPAIR (3), `rfs` REFUSED (2), `usg` USAGE (2). A line of `-v` ends with its code too (`NEEDS REPAIR` with `arcdmgrpr`, `FAIL` with its failure's own). A code is never renamed or reused; this table is written from the program's own list.

| Code | Name | Status | Cause | What to do |
|---|---|---|---|---|
| `arcbsyrfs` | REFUSED-BUSY-ARCHIVE | 2 | another writer holds the archive (a writable mount, a watch, a sync or a compaction): nothing written | run it again when the other writer is done; --umount a writable mount |
| `arcdfrrfs` | REFUSED-DIFFERENT-ARCHIVE | 2 | the two archives are not copies of one archive (their bases differ: a compaction makes a new one), so they cannot be merged | sync the folder into the one you keep instead |
| `arcdmgfal` | FAILED-DAMAGED-ARCHIVE | 1 | a block, record or header of the archive was found damaged once reading had begun (its CRC, a length, a field out of range) | -v says how much; --repair mends it if the archive has recovery records (-r), --salvage keeps every file that still reads |
| `arcdmgrfs` | REFUSED-DAMAGED-ARCHIVE | 2 | a writer met an archive that needs --repair (a commit, the properties or a header read from its copy): nothing was written over it | --repair <archive> <copy>, then write to the copy |
| `arcdmgrpr` | REPAIR-DAMAGED-ARCHIVE | 3 | the archive is damaged, but nothing is lost: a commit, the properties or a header read from its copy, damage the recovery records mend, a byte no decoder reads, or the recovery records' own parity | --repair <archive> <copy> writes it back whole |
| `arcirrfal` | FAILED-IRREPARABLE-ARCHIVE | 1 | --repair cannot mend the damage: no recovery record, or more damage in a group than its recovery records cover | --salvage <archive> <new> keeps every file that still reads; an older copy of the archive |
| `arckndrfs` | REFUSED-KIND-ARCHIVE | 2 | the archive is the wrong kind for the command: one stream where a directory archive is needed, or the other way round, or a pipe where a file is needed | use the command for its kind (-d for both; --list, --log and the journal's commands for a directory archive in a file) |
| `arckptwrn` | WARNING-KEPT-ARCHIVE | 0 | an option that shapes only a new archive was given with one that exists, which keeps what it was made with (its recovery records, its block size): done, without it | -c makes a new archive with it; --info says what this one keeps |
| `arcmisfal` | FAILED-MISSING-ARCHIVE | 1 | a drive's archive was deleted, or another file put in its place, while it was mounted: the drive held the last copy, and commits no more into it | --umount the drive: it writes all it holds to a new file beside the path (the line names it); move that where it belongs |
| `arcmisrfs` | REFUSED-MISSING-ARCHIVE | 2 | the archive named is not there; a --sync or --watch says it of the archive this machine remembers for the folder, and makes no new one in its place | check the path, or mount its disk; --new makes a new one |
| `arcmiswrn` | WARNING-MISSING-ARCHIVE | 0 | a drive's archive was moved while it was mounted: the drive goes on writing into it where it is now | nothing to do; --compact and later mounts take the new path |
| `arcnewrfs` | REFUSED-NEWER-ARCHIVE | 2 | the archive holds what a later version wrote, which this version cannot read, or cannot write back without losing it | update StrataZip; this version still reads what it can, and writes nothing over what it cannot keep |
| `arcnotrfs` | REFUSED-NOT-ARCHIVE | 2 | the file named is not a StrataZip archive | check the path; a damaged header is --repair's or --salvage's |
| `arcoldrfs` | REFUSED-OLDER-ARCHIVE | 2 | the archive is format 9 (StrataZip 1.1's), which has no journal, lock, sync, writable mount, index or merge | --compact <archive> makes it format 11 (StrataZip 1.1 then no longer opens it) |
| `arcprvnte` | NOTE-PRIVACY-ARCHIVE | 0 | the archive holds, in clear, a file or folder that not everyone may read, so the archive was made readable by its owner alone | chmod it if others may read what it holds: it is not changed again until something private is added; --seal keeps it from whoever holds a copy |
| `arcrplrfs` | REFUSED-REPLACED-ARCHIVE | 2 | another archive stands at the path than the one this folder syncs with, as this machine remembers it, or a running watch saw it: nothing was written into it (a watch ends) | put the right archive back (or mount its disk) and run it again; --new goes on with the one that is there |
| `arcrplwrn` | WARNING-REPLACED-ARCHIVE | 0 | a --sync or a watch found another version of its archive at the path, written elsewhere, without the last commits made here (a sync service does this when two machines wrote at once): it went on with that one | if the service kept the other version beside it as a conflicted copy, --sync or --merge takes in what it holds |
| `arctrnfal` | FAILED-TRUNCATED-ARCHIVE | 1 | the archive ends before its records do: a copy cut short, or a write that stopped | copy it whole again; -v says where it ends, --salvage keeps what is there |
| `arcunrfal` | FAILED-UNREADABLE-ARCHIVE | 1 | the archive could not be read once reading had begun (an I/O error, or a seek it refused) | check the disk or the device it is on; -v reads it all |
| `arcunrrfs` | REFUSED-UNREADABLE-ARCHIVE | 2 | the archive cannot be opened for reading | check its permissions |
| `arcunwfal` | FAILED-UNWRITABLE-ARCHIVE | 1 | the archive could not be written once writing had begun (the disk full, an I/O error); a commit not whole is not kept | free space or fix the device, then run it again: the archive holds its last whole commit |
| `arcunwrfs` | REFUSED-UNWRITABLE-ARCHIVE | 2 | the archive cannot be opened to write (its permissions, or a read-only file system) | check its permissions and the file system's |
| `catkndrfs` | REFUSED-KIND-CATALOG | 2 | a shard catalog was given to a command that does not take one (yet): nothing done | give the command a shard, or use a command the catalog takes (--list, -d, --get, --search, --similar, --diff, -v, --info, --mount, --add-shard) |
| `catnotrfs` | REFUSED-NOT-CATALOG | 2 | a shard catalog was wanted, and this is an archive that is not one: nothing done | name a catalog, or another path for a new one |
| `cchaddnte` | NOTE-ADDED-CACHE | 0 | a remote sync keeps a whole copy of the far archive on this machine, and has just made it (said once) | nothing to do; it may be removed when no sync runs: the next one then fetches the archive whole |
| `cchunrfal` | FAILED-UNREADABLE-CACHE | 1 | the remote sync's local copy (its cache) could not be read | check the cache folder ($STRATAZIP_CACHE, else the user's cache folder); removing the copy makes it fetch again |
| `cchunwfal` | FAILED-UNWRITABLE-CACHE | 1 | the remote sync's local copy (its cache) could not be written, synced, set aside or copied | free space, or check the cache folder's permissions ($STRATAZIP_CACHE, else the user's cache folder) |
| `cflkptfal` | FAILED-KEPT-CONFLICT | 1 | a change made on both sides that could not be merged: both kept, the other beside it under a .stz-conflict- name | keep the one you want and remove the other; the next sync records it |
| `cmdargusg` | USAGE-ARGUMENTS-COMMAND | 2 | a command was given the wrong number of paths (or none where it needs some): nothing done | the line gives the command's own form; --help <command> gives its form, --help all every command |
| `cmdmisusg` | USAGE-MISSING-COMMAND | 2 | words were given, but no command among them: nothing done | --help gives the first commands to know, --help all every one |
| `cmdmnyusg` | USAGE-MANY-COMMAND | 2 | two commands were given in one line: nothing done | one command at a time; --help <command> gives its form |
| `cmpunwfal` | FAILED-UNWRITABLE-COMPACTION | 1 | the compaction failed, and the archive is as it was (what the command wrote before it stands) | --compact <archive> again; the reason says why |
| `cmtclknte` | NOTE-CLOCK-COMMIT | 0 | the archive's last commit is dated ahead of this machine's clock: one of the clocks is wrong | check this machine's clock |
| `cmtdfrrfs` | REFUSED-DIFFERENT-COMMIT | 2 | --expect-commit: the archive's commit of that number is not the one expected (another history, or a copy rolled back and written again) | check where the archive came from; the number and commit you expected are the last ones you trusted |
| `cmtmisfal` | FAILED-MISSING-COMMIT | 1 | --log <archive> <path>: no commit the archive holds touched that path | --list shows what it holds; a compaction starts the history again |
| `cmtmisrfs` | REFUSED-MISSING-COMMIT | 2 | there is no such commit in the archive: nothing done | --log lists the commits it holds |
| `cmtoldrfs` | REFUSED-OLDER-COMMIT | 2 | the archive has come less far than it had (as --expect-commit says, as this machine remembers it, or as a watch wrote it): an older copy was put in its place, or its end is damaged (the message says which) | check where the archive came from: nothing was written. A damaged end: --repair --with a copy. --accept-older goes on from this one |
| `cmtoldwrn` | WARNING-OLDER-COMMIT | 0 | the archive read has come less far than this machine left it at that path: an older copy was put in its place, or its end is damaged (said once) | put the newer one back if it was not meant, or --repair --with a copy; a command that writes into it refuses until --accept-older |
| `cmtunwfal` | FAILED-UNWRITABLE-COMMIT | 1 | a commit could not be written; the archive holds the one before it | check the disk; what was written since is in the mount's log |
| `cmtwrgnte` | NOTE-WRONG-COMMIT | 0 | the archive's newest commit index does not match its tree (a writer's wrong word): opened by the whole replay instead | nothing to do; --compact writes it again |
| `ctlcnxfal` | FAILED-CONNECTION-CONTROL | 1 | the drive's control socket did not answer the command | check the mount is still running; run it again |
| `ctlunwwrn` | WARNING-UNWRITABLE-CONTROL | 0 | the drive is mounted, but its control socket could not be made: locks cannot be opened or shut on this mount | set XDG_RUNTIME_DIR to a short folder of yours, or open locks with -p at --mount |
| `delmnyrfs` | REFUSED-MANY-DELETION | 2 | the sync would delete more than half of the archive's files (and at least five): a folder emptied by mistake, or a drive not mounted, must not empty the archive | if that is meant, run it again with --confirm-deletions |
| `diroldnte` | NOTE-OLDER-DIR | 0 | a .stratazip folder an older build left inside the tree: nothing reads it now, and it is left alone | delete it when you like |
| `dirprvomt` | OMITTED-PRIVACY-DIR | 4 | a folder in the tree that macOS's privacy settings keep from this program | allow the terminal (or the program running it) in System Settings, Privacy & Security, Files and Folders or Full Disk Access |
| `dirrplnte` | NOTE-REPLACED-DIR | 0 | the folder is not the one this archive last synced at its path (deleted and made again, or another one): met as a new folder, nothing deleted | nothing to do, if that is meant |
| `dirunromt` | OMITTED-UNREADABLE-DIR | 4 | a folder in the tree cannot be opened (its permissions) | give read and search permission, or --exclude it |
| `drvblknte` | NOTE-BLOCK-DRIVE | 0 | the drive's archive has large blocks: a random read decodes a whole block | for an everyday drive, make the archive with -b 4096 |
| `drvbsyrfs` | REFUSED-BUSY-DRIVE | 2 | the drive cannot be unmounted: something is using it (or it is not a mount): still mounted | close what is open in it, then --umount again |
| `drvcnxfal` | FAILED-CONNECTION-DRIVE | 1 | the drive's connection to the kernel (FUSE) failed while serving: the mount ended | --mount it again; a writable mount's journal holds every commit made |
| `drvdfrrfs` | REFUSED-DIFFERENT-DRIVE | 2 | the paths given are on different drives: nothing done | one command per drive |
| `drvmisrfs` | REFUSED-MISSING-DRIVE | 2 | the path is not in a StrataZip drive of this user's (no control socket there): nothing done | --mount the archive first, or name a path inside the mount |
| `drvpltrfs` | REFUSED-PLATFORM-DRIVE | 2 | the drive cannot be made on this system (FUSE is not there: on Linux, fuse3; elsewhere the drive is planned): nothing done | install fuse3 on Linux; every other command works everywhere |
| `drvunwrfs` | REFUSED-UNWRITABLE-DRIVE | 2 | the drive cannot be written: the folder refused the mount, or the mount is read-only: nothing done | mount on an empty folder of yours; --rw to write on it |
| `excaddwrn` | WARNING-ADDED-EXCLUSION | 0 | a file the archive was told to leave out was put in it on the drive (said as it is committed, and at the unmount if it is still there) | if it should not be there, delete it on the drive, then --compact (its earlier versions go too) |
| `excchgnte` | NOTE-CHANGED-EXCLUSION | 0 | what the archive remembers to leave out has changed: --exclude added to it, or --no-exclude took from it (said once, when it changes) | nothing to do; --info lists it, --no-exclude <glob> takes one back |
| `excclsrfs` | REFUSED-CLOSED-EXCLUSION | 2 | the archive remembers what is to be left out of it in a list under a lock not open here (or one a later version wrote), or would have to: a file it was told to keep out could go in, so nothing was written | give the key (-p, --key) |
| `exclimwrn` | WARNING-LIMIT-EXCLUSION | 0 | the exclusions given are too long a list for the archive to remember (32 KiB): this command kept to them | give them again each time, or say the same with fewer globs |
| `excmisrfs` | REFUSED-MISSING-EXCLUSION | 2 | --no-exclude named an exclusion the archive does not remember: nothing written | give it as --info lists it |
| `filbsyomt` | OMITTED-BUSY-FILE | 4 | a file changed while it was read, so no consistent copy was taken | it is taken at the next pass once it is still; stop the program writing it, or snapshot it first |
| `filchgrfs` | REFUSED-CHANGED-FILE | 2 | more than half of the archive's files changed in one pass (and at least five), most of them turned to noise, as a program that encrypts files leaves them: nothing written, the archive holds them as they were | look at the files named; if it is meant, run it again with --confirm-changes |
| `filprvomt` | OMITTED-PRIVACY-FILE | 4 | a file in the tree that macOS's privacy settings keep from this program | allow the terminal (or the program running it) in System Settings, Privacy & Security, Files and Folders or Full Disk Access |
| `filspcomt` | OMITTED-SPECIAL-FILE | 4 | a device node, FIFO or socket that this user cannot make here | extract as root, or with --same-owner where allowed |
| `filunromt` | OMITTED-UNREADABLE-FILE | 4 | a file in the tree cannot be read (its permissions, or an I/O error) | give read permission, or --exclude it; --strict refuses instead |
| `filxstomt` | OMITTED-EXISTS-FILE | 4 | a file in the folder is not the archive's, and was left as it is (--skip-existing), or it is the archive being read, which is never written over | --overwrite to have the archive's; extract the archive's own older copy into another folder |
| `filxstrfs` | REFUSED-EXISTS-FILE | 2 | files in the folder extracted into are not as the archive has them: they are named, and nothing is written | --overwrite replaces them, --skip-existing leaves them, or extract into another folder |
| `frkskpnte` | NOTE-SKIPPED-FORK | 0 | a file beside the archive looks like a conflicted copy of it, but was not merged (the reason follows): left as it is | if it is not a copy of this archive, move or rename it |
| `jrndmgfal` | FAILED-DAMAGED-JOURNAL | 1 | the journal is damaged and -v found no way to mend it: the commits after the damage are out of reach | --salvage <archive> <new> keeps every file that still reads; readers show the tree before the damage |
| `jrndmgrfs` | REFUSED-DAMAGED-JOURNAL | 2 | a writer met a damaged journal: writing would cut off the commits after the damage, so nothing was written | --repair <archive> <copy> with recovery records; without, --salvage <archive> <new> |
| `jrndmgrpr` | REPAIR-DAMAGED-JOURNAL | 3 | the journal is damaged: the commits after the damage are out of reach, and what was read is the tree before it | --repair <archive> <copy> mends it from recovery records; --salvage keeps every file that still reads |
| `jrnlimrfs` | REFUSED-LIMIT-JOURNAL | 2 | a journal entry would hold more than it can (members, or its header's size): nothing written | write fewer paths at once |
| `jrnprtnte` | NOTE-PARTIAL-JOURNAL | 0 | an archive not opened for some days, on a slow disk or a cloud mount: its older commits are due to be read again, and a command's second was not enough for all of them | nothing to do: the commands after it go on; -v reads all of it now |
| `jrntrnnte` | NOTE-TRUNCATED-JOURNAL | 0 | bytes past the last commit that no commit accounts for: a write cut short before its commit (a crash, a full disk), or a newest commit whose own records are damaged past reading, which leaves the same | after a crash nothing: nothing committed is lost, and the next writer cuts it. If --log ends sooner than it did, --repair --with a copy of the archive |
| `keykndrfs` | REFUSED-KIND-KEY | 2 | the key given is the wrong kind for the work: verifying both signatures needs the signer's hcy4pub key, which carries the ML-DSA-65 half | give the signer's .pub file of the hcy4pub kind |
| `keymisrfs` | REFUSED-MISSING-KEY | 2 | a password or key the command needs was not given: a new lock's ways in, a way to add, a password file's line, or a terminal to ask on | give -p (or --pwfile), --key or --to as the message says |
| `keymlfrfs` | REFUSED-MALFORMED-KEY | 2 | a key given is not well formed: a public key, a paper key, a secret key file or a key id that does not read as one | check the key's text or file; a paper key has 56 letters and a checksum |
| `keynewrfs` | REFUSED-NEWER-KEY | 2 | a key file written by a later version, which this version cannot read | update StrataZip |
| `keysamwrn` | WARNING-SAME-KEY | 0 | ways in were removed, but the lock's key is the same: whoever had them may have kept it | --rotate the lock if they must lose the data |
| `keywrgrfs` | REFUSED-WRONG-KEY | 2 | the password or key given opens none of the locks it was meant for, or the key file's password is wrong (or the file altered): nothing done | check the password or key; --locks lists each lock's ways in |
| `keyxstrfs` | REFUSED-EXISTS-KEY | 2 | --keygen never writes over a key: every archive sealed only to it would be lost with it | choose another name, or remove the old key by hand if it is truly no longer needed |
| `lckaddrfs` | REFUSED-ADDED-LOCK | 2 | the second copy made a lock the first does not have: merging a new lock comes in a later version | seal again in the first copy, or sync the second's folder into it |
| `lckclsnte` | NOTE-CLOSED-LOCK | 0 | a lock in the archive is not open, and holds nothing sealed | nothing to do; -p or --key opens it |
| `lckclsomt` | OMITTED-CLOSED-LOCK | 4 | a lock in the archive is not open, so what it holds is not read or written | give its password with -p or its key with --key; --locks lists them |
| `lckclsrfs` | REFUSED-CLOSED-LOCK | 2 | a lock not open here would be written past or into: nothing written (on a drive: a new file at the top, everything else being under a lock not open) | give its password (-p) or key (--key), on a mount with --unlock; for --sync and --mount --rw, --plain-ok to write anyway |
| `lckdmgfal` | FAILED-DAMAGED-LOCK | 1 | a lock's key record is damaged or does not agree with the archive: what the lock holds is out of reach | -v says how much; --repair if the archive has recovery records |
| `lckfrnrfs` | REFUSED-FOREIGN-LOCK | 2 | a key record of another archive met by a writer: nothing written | a lock belongs to its archive; seal again in this one |
| `lcklimusg` | USAGE-LIMIT-LOCK | 2 | a lock's limits: a name of 1 to 64 bytes, 1 to 1024 ways in | shorten the name, or give fewer ways |
| `lcklstrfs` | REFUSED-LAST-WAY-LOCK | 2 | removing these ways would leave the lock with none: nobody could open it again | add a way first (--relock --add-password or --to), or --rotate |
| `lckmisrfs` | REFUSED-MISSING-LOCK | 2 | no lock by that name in the archive; or a sync was given a password or key, and there is no lock to hold what it writes (an archive not there yet): nothing written | --locks lists them; -c <folder> <out> -p makes an archive sealed whole |
| `lckmiswrn` | WARNING-MISSING-LOCK | 0 | a password or key was given to a writer, and the archive has no locks: it opened nothing, and what was written is in clear | --seal <archive> <path>... --lock <name> locks what should be, or -c <folder> <out> -p makes the archive sealed |
| `lckmnyrfs` | REFUSED-MANY-LOCK | 2 | everything in the archive is under a lock, several hold something, and none is for the new path: which is meant is not known, so nothing was written | --lock <name> says it, once; --seal <archive> . --lock <name> says it in the archive, for good; --plain-ok has it in clear |
| `lcknewomt` | OMITTED-NEWER-LOCK | 4 | a lock sealed with a cipher or key exchange from a later version: not opened, what it holds omitted, the rest read | update StrataZip to open it; --strict refuses instead |
| `lcknewrfs` | REFUSED-NEWER-LOCK | 2 | a writer met a lock from a later version, which it cannot write past without losing it: nothing written | update StrataZip |
| `lckxstrfs` | REFUSED-EXISTS-LOCK | 2 | the archive has a lock of that name already: nothing done | unlock it and seal under it, or give the new lock another name |
| `mbrclsfal` | FAILED-CLOSED-MEMBER | 1 | no member by that path where this version could look: a lock not open may hold it | give the lock's password (-p) or key (--key); --locks lists them |
| `mbrdmgfal` | FAILED-DAMAGED-MEMBER | 1 | a file read from the archive is not what was archived: its bytes do not give its SHA-256 (nothing wrong is written; the drive refuses the read) | -v says what else is damaged; --repair if the archive has recovery records |
| `mbrkndrfs` | REFUSED-KIND-MEMBER | 2 | the member named is a folder or a link where a file is needed | --get a folder into a directory; a link is listed by --list |
| `mbrkptwrn` | WARNING-KEPT-MEMBER | 0 | a mode or an owner given to one path on both sides of a merge, and not the same: a path has one, so the first copy's (or, in a sync both ways, the folder's) was kept, and the other is named | set it again if the other was meant; the next sync records it |
| `mbrmisfal` | FAILED-MISSING-MEMBER | 1 | no member by that path in the archive (at the commit read), or nothing that answers --where | --list shows what it holds |
| `mbrmisrfs` | REFUSED-MISSING-MEMBER | 2 | the member the command starts from is not in the archive: nothing done | name a path --list shows |
| `mbrnewomt` | OMITTED-NEWER-MEMBER | 4 | a member holds a field a later version wrote that this version must read to extract it faithfully: omitted, the rest extracted | update StrataZip to extract it; --strict refuses instead |
| `memalcfal` | FAILED-ALLOCATION-MEMORY | 1 | memory could not be had for a buffer the work needs | close something, or run it again with fewer threads (-j) |
| `memlowrfs` | REFUSED-LOW-MEMORY | 2 | not enough memory to start: the archive's level needs more than the machine has (or --memory allows), or the system says memory is under critical pressure | close something, use a lower level, or set --memory=N; nothing was written |
| `mntentnte` | NOTE-ENTERED-MOUNT | 0 | a file system mounted inside the tree, entered | --one-file-system stops at every mount |
| `mntnetomt` | OMITTED-NETWORK-MOUNT | 4 | a network or FUSE file system mounted inside the tree, not entered | --cross-mounts enters it |
| `mntstpnte` | NOTE-STOPPED-MOUNT | 0 | a file system mounted inside the tree, not entered: --one-file-system | leave out --one-file-system to enter it |
| `namfldfal` | FAILED-FOLDED-NAME | 1 | two names in the archive that this folder's file system takes for one, met once writing had begun: stopped before the second replaced the first | write onto a file system that keeps both names (ext4, a case-sensitive APFS volume), or rename one where the archive was made |
| `namfldnte` | NOTE-FOLDED-NAME | 0 | pairs of names in the tree that a file system ignoring case, Unicode form or trailing dots would take for one: the archive keeps both | rename one to keep both everywhere |
| `namfldrfs` | REFUSED-FOLDED-NAME | 2 | two names in the archive that this folder's file system takes for one | extract into a folder on a file system that keeps both (ext4, a case-sensitive APFS volume) |
| `namunsrfs` | REFUSED-UNSAFE-NAME | 2 | a name this command would write holds what it cannot keep (a line break): nothing done | rename it |
| `namutfnte` | NOTE-NOT-UTF8-NAME | 0 | the archive now holds a name that is not valid UTF-8 (or begins with a byte order mark), kept as its bytes: StrataZip 1.2 and earlier refuse such an archive, for they would write the name out as another (said once) | nothing, unless an older StrataZip must read it: then --strict, which refuses, and rename what it names |
| `namutfomt` | OMITTED-NOT-UTF8-NAME | 4 | a name that is not valid UTF-8 (or begins with a byte order mark), left out with --format 9, which an older StrataZip reads; with --strict nothing is written | rename it, or leave --strict or --format 9 out |
| `optcmbusg` | USAGE-COMBINATION-OPTION | 2 | an option that does not go with this command, or with another option given: nothing done | the line says what it goes with |
| `optmisusg` | USAGE-MISSING-OPTION | 2 | the command needs an option that was not given: nothing done | give it (the line names it) |
| `optmnyusg` | USAGE-MANY-OPTION | 2 | an option given more times than the command takes it: nothing done | give it once (--diff takes --at twice: the old side's, then the new side's) |
| `optunkusg` | USAGE-UNKNOWN-OPTION | 2 | a word that starts with - is no option StrataZip knows: nothing done | --help all lists the options, --help <command> one command's; a path that starts with - is written ./-name |
| `optvalusg` | USAGE-VALUE-OPTION | 2 | an option's value is not one it takes, or the option was given none: nothing done | the line says what it takes |
| `outflgfal` | FAILED-FLAGS-OUT | 1 | a file in the output is locked by its flags (chflags: uchg, schg or append-only) | chflags nouchg (or noschg, as root) on it, or write elsewhere |
| `outkndrfs` | REFUSED-KIND-OUT | 2 | the output named is the wrong kind for what is written: a folder for one stream, or standard output for a folder | name a file for one stream and a directory for a folder |
| `outprvrfs` | REFUSED-PRIVACY-OUT | 2 | the output folder is one that macOS's privacy settings keep from this program | allow the terminal in System Settings, Privacy & Security, or write elsewhere |
| `outsamrfs` | REFUSED-SAME-OUT | 2 | the output named is the input itself, and the command writes a new file: nothing done | give the new file another name |
| `outunwfal` | FAILED-UNWRITABLE-OUT | 1 | the output could not be written once writing had begun (the disk full, an I/O error, something in the way); what was written whole stays | free space, fix the device or move what is in the way, then run it again |
| `outunwrfs` | REFUSED-UNWRITABLE-OUT | 2 | the output cannot be written there (its permissions, or a folder in the way) | check the folder's permissions |
| `outxstrfs` | REFUSED-EXISTS-OUT | 2 | the output named is there already, and a new file would take its place: nothing done | --replace to replace it, or give another name; to add to an archive that keeps history, --sync |
| `ownaddnte` | NOTE-ADDED-OWNER | 0 | a one-way sync into an archive that held no owners records them now, user and group names included (for a sealed path, under the seal) | nothing to do; if the names should not be in it, --compact <archive> --no-owners takes them out, and the archive then keeps them out |
| `prtdmgrpr` | REPAIR-DAMAGED-PARITY | 3 | a parity file, or the catalog's list of the set, cannot be read as one, or is of another set: nothing is lost, and fewer files' loss can be survived | --repair --in-place <catalog> makes it again |
| `prtirrfal` | FAILED-IRREPARABLE-PARITY | 1 | more of a catalog's files are lost or damaged than its parity can give back; what could be was | the line names them; a copy of the file, given to --repair --with, may do |
| `prtmisrfs` | REFUSED-MISSING-PARITY | 2 | --repair --in-place of a catalog that is not there or not whole, and no parity file of it is here | name the folder they are in (--shard-dir), or put a copy of the catalog back |
| `prtmisrpr` | REPAIR-MISSING-PARITY | 3 | a parity file the catalog lists was not found: nothing is lost, and fewer files' loss can be survived | put it back beside the catalog, or --repair --in-place <catalog> makes it again |
| `prtoldnte` | NOTE-OLDER-PARITY | 0 | shards have had commits since the parity was made: a lost one comes back as it was then | --reparity <catalog> covers them, as often as you like |
| `prtoldwrn` | WARNING-OLDER-PARITY | 0 | a shard was written anew since the parity was made (a compaction): it is not covered, and cannot help the others | --reparity <catalog>, now |
| `pthkndrfs` | REFUSED-KIND-PATH | 2 | the path is not the kind this command takes (the drive's top folder itself cannot be sealed): nothing done | name what is in it |
| `pthlngomt` | OMITTED-LONG-PATH | 4 | a path longer than the system lets a program open | shorten the folders above it |
| `pthplnwrn` | WARNING-PLAIN-PATH | 0 | new paths were written in clear in an archive with locks, and no lock says whether that was meant (or part of the archive on a drive is in clear) | --list with no key shows all that is in clear; --seal <archive> <path>... --lock <name> puts it under a lock, then --compact drops the plain copies |
| `pthunsfal` | FAILED-UNSAFE-PATH | 1 | a path in the archive that would climb out of the output folder (.., an absolute path); nothing is written outside it | the archive was made to mislead, or is damaged: -v and --list show it |
| `refdmgfal` | FAILED-DAMAGED-REFERENCE | 1 | a reference's file does not read as its blocks need (the reference is damaged, or another archive) | give the reference the archive was built on; -v it |
| `reflckrfs` | REFUSED-LOCK-REFERENCE | 2 | a reference holds locks, and a reference must be readable without a key: nothing done | build on an archive with no locks |
| `reflimusg` | USAGE-LIMIT-REFERENCE | 2 | more references than an archive can name (255): nothing done | build on fewer, or on a collection made of them |
| `refmisfal` | FAILED-MISSING-REFERENCE | 1 | a block needs a file of a reference that is not given, so what it holds was not read | give the reference with --ref, or put it beside the archive |
| `refmisrfs` | REFUSED-MISSING-REFERENCE | 2 | the archive is built on a reference that is not here, and this command must read all of it: nothing written | give the reference with --ref, or put it beside the archive |
| `refmiswrn` | WARNING-MISSING-REFERENCE | 0 | the archive is built on references that were not found: blocks that need them will not read | give them with --ref, or put them beside the archive |
| `refunrrfs` | REFUSED-UNREADABLE-REFERENCE | 2 | a reference named cannot be opened or read: nothing done | check the path and its permissions |
| `rmtchgfal` | FAILED-CHANGED-REMOTE | 1 | the far archive changed while this sync ran (another machine's commit or compaction): nothing was written there | run it again |
| `rmtcnxfal` | FAILED-CONNECTION-REMOTE | 1 | the connection to the far side broke once the sync had begun: nothing past it was written there | check the network and run it again |
| `rmtcnxrfs` | REFUSED-CONNECTION-REMOTE | 2 | the far side could not be reached, or did not answer as stratazip --serve: nothing written | check ssh to the host, and that stratazip is installed there (--remote-cmd names it) |
| `rmtdmgfal` | FAILED-DAMAGED-REMOTE | 1 | what crossed the connection did not read whole as an archive or as commits after the far side's: nothing was written there | run it again; if it recurs, -v both archives |
| `rmtmlfusg` | USAGE-MALFORMED-REMOTE | 2 | a remote archive is written ssh://[user@]host[:port]/path | check the address |
| `rmtoldrfs` | REFUSED-OLDER-REMOTE | 2 | the far side, an older StrataZip, refused, and said why without a code | read its reason; updating StrataZip there gives it a code |
| `rmtunkrfs` | REFUSED-UNKNOWN-REMOTE | 2 | the far side did not understand a request: the two sides are different versions | use the same version of StrataZip on both |
| `rndunrfal` | FAILED-UNREADABLE-RANDOM | 1 | the system gave no random numbers, which every key and seal needs | check the system's random source (getrandom, /dev/urandom) |
| `rtedmgfal` | FAILED-DAMAGED-ROUTE | 1 | the catalog's route is damaged (cut short, or a line that does not read) | make the catalog again with --add-shard from its shards |
| `rtenewrfs` | REFUSED-NEWER-ROUTE | 2 | the catalog's route is of a later version than this one reads | update StrataZip |
| `rteoldomt` | OMITTED-OLDER-ROUTE | 4 | paths the catalog routes to a shard are no longer in it (the shard changed after it was added): they were not written | --add-shard <catalog> <shard> refreshes the route |
| `runprtomt` | OMITTED-PARTIAL-RUN | 4 | the run finished what it could; the things named above were omitted | see each line's own code |
| `runstrrfs` | REFUSED-STRICT-RUN | 2 | --strict, and something would have been omitted | fix what is named, or drop --strict |
| `selcpywrn` | WARNING-COPIES-SEAL | 0 | the plain (or old key's sealed) copies stay in the file until --compact, and in any older copy of it, such as a backup | --compact with the lock open; replace or destroy older copies |
| `selkatrfs` | REFUSED-KAT-SEAL | 2 | a seal primitive failed its known-answer self-check, so nothing is sealed or signed | report it: the build or the machine computes it wrongly |
| `sellimusg` | USAGE-LIMIT-SEAL | 2 | more paths than one seal, unseal or rotation takes at once: nothing done | do it in parts |
| `selmisrfs` | REFUSED-MISSING-SEAL | 2 | the path named is not sealed: nothing to unseal, nothing done | --list shows the sealed paths of open locks |
| `selxstrfs` | REFUSED-EXISTS-SEAL | 2 | the path named is sealed already (under this lock or another): nothing done | --unseal it first to seal it under another lock |
| `sgnbadfal` | FAILED-BAD-SIGNATURE | 1 | a signature does not check: the archive is not what was signed | treat the archive as altered; an older copy, or ask its signer |
| `sgndmgfal` | FAILED-DAMAGED-SIGNATURE | 1 | a signature record is damaged (its length, its count, a signature of the wrong size, two by one key) | -v says what else is damaged; the archive's signer can sign it again |
| `sgnmisfal` | FAILED-MISSING-SIGNATURE | 1 | no good signature by the key given: the archive is not signed, or not by this key, or one of the two signatures is missing | check the key is the signer's; --info says how far signatures reach |
| `sgnmisomt` | OMITTED-MISSING-SIGNATURE | 4 | the archive was signed, and what was written now is not (or a compaction folded what the signature covered): it is not signed as it stands | --sign <key> <archive>, or give --sign-with to the command that compacts |
| `sgnmisrfs` | REFUSED-MISSING-SIGNATURE | 2 | --sign-with was given, but the archive does not end signed by that key, and nothing was written to sign | --sign <key> <archive> signs it as it stands |
| `sgnnewrfs` | REFUSED-NEWER-SIGNATURE | 2 | a signature record or algorithm of a later version, which this version cannot check | update StrataZip |
| `sgnoldrfs` | REFUSED-OLDER-SIGNATURE | 2 | a signature record of the first version (development builds before 1.2), which this version does not check | --sign the archive again |
| `sgnunwfal` | FAILED-UNWRITABLE-SIGNATURE | 1 | the work was done but its signature could not be made or written: the archive stands unsigned | --sign <key> <archive> signs it as it stands |
| `shddfromt` | OMITTED-DIFFERENT-SHARD | 4 | another archive stands where the catalog's shard should be (its id is not the one listed): its paths were not reached, the other shards' were | put the right shard there; --add-shard refreshes the catalog if the shard was replaced on purpose |
| `shddfrrfs` | REFUSED-DIFFERENT-SHARD | 2 | another archive stands where the shard that holds what was asked for should be: nothing done | put the right shard there; --add-shard refreshes the catalog if the shard was replaced on purpose |
| `shdmisomt` | OMITTED-MISSING-SHARD | 4 | a shard the catalog lists was not found (beside the catalog or in --shard-dir): its paths were not reached, the other shards' were | put the shard beside the catalog, or name its folder with --shard-dir |
| `shdmisrfs` | REFUSED-MISSING-SHARD | 2 | the shard that holds what was asked for was not found: nothing done | put the shard beside the catalog, or name its folder with --shard-dir |
| `shdmnyrfs` | REFUSED-MANY-SHARD | 2 | what was asked for lies in more than one shard, and this command takes it from one | -d <catalog> <out> <path> writes it from each |
| `shdoldrpr` | REPAIR-OLDER-SHARD | 3 | a shard ends sooner than it did when the parity was made: an older copy, or one cut short | --repair --in-place <catalog> gives back the rest |
| `shdunromt` | OMITTED-UNREADABLE-SHARD | 4 | a shard the catalog lists cannot be read: its paths were not reached, the other shards' were | check the shard's permissions; -v it |
| `srckndrfs` | REFUSED-KIND-SOURCE | 2 | the input named is the wrong kind: a file where a folder is needed, or a stream where a file is needed | name a folder to --sync, and an archive file where the command reads one |
| `srcmisrfs` | REFUSED-MISSING-SOURCE | 2 | the input named is not there | check the path |
| `srcprvrfs` | REFUSED-PRIVACY-SOURCE | 2 | the input named is one that macOS's privacy settings keep from this program | allow the terminal in System Settings, Privacy & Security, Files and Folders or Full Disk Access |
| `srcunrrfs` | REFUSED-UNREADABLE-SOURCE | 2 | the input named cannot be read (its permissions, or an I/O error) | give read permission, or check the path |
| `srhdmgfal` | FAILED-DAMAGED-SEARCH | 1 | a search segment does not read (cut short, a piece of a bad size, out of order, its CRC) | --index <archive> indexes its files again |
| `srhdmgomt` | OMITTED-DAMAGED-SEARCH | 4 | search segments that would not read: their files were not searched, the rest were | --index <archive> indexes their files again |
| `srhmisomt` | OMITTED-MISSING-SEARCH | 4 | a shard has no search index: its files were not searched, the other shards' were | --index the shard |
| `srhmisrfs` | REFUSED-MISSING-SEARCH | 2 | the archive has no search index: nothing searched | --index <archive> makes one |
| `srhnewrfs` | REFUSED-NEWER-SEARCH | 2 | a search segment is of a later version than this one reads | update StrataZip; --index writes segments this version reads |
| `srholdnte` | NOTE-OLDER-SEARCH | 0 | files changed or added since the search index was brought up to date: their new words are not in it | --index <archive> brings it up to date |
| `srholdwrn` | WARNING-OLDER-SEARCH | 0 | the write is done, but the search index was not brought up to date with it | --index <archive> does it |
| `srhprtnte` | NOTE-PARTIAL-SEARCH | 0 | a text file longer than 16 MiB: the search index has the words of its first 16 MiB alone | nothing to do; --search does not find what comes after |
| `srhunwfal` | FAILED-UNWRITABLE-SEARCH | 1 | the search index could not be written (what was committed before it stands) | --index <archive> again; the reason says why |
| `sttunwnte` | NOTE-UNWRITABLE-STATE | 0 | the machine's memory of what its folders sync with (~/.local/state/stratazip) could not be written; the sync itself was done | check that folder's permissions and space, or keep it elsewhere with STRATAZIP_STATE=<folder> (off keeps none) |
| `wchlimwrn` | WARNING-LIMIT-WATCH | 0 | a watch could not watch every folder (the system lets a user watch only so many): a change in the others is found by the regular pass, or with the next change elsewhere | raise fs.inotify.max_user_watches (sysctl), or --poll |
| `wchnetnte` | NOTE-NETWORK-WATCH | 0 | the folder watched is on a network or FUSE file system: what other machines change there is not reported, and is found by the regular pass | nothing to do, or --poll for a pass every interval |
| `wchpasfal` | FAILED-PASS-WATCH | 1 | a pass of --watch failed (named above with its own code); the watch kept going | see each pass's code; the next pass retries |
| `wchpolnte` | NOTE-POLLING-WATCH | 0 | inotify could not be started, so --watch polls: a pass every interval | raise fs.inotify.max_user_instances, or leave it polling |
| `whrunknte` | NOTE-UNKNOWN-WHERE | 0 | --where: some versions answer neither yes nor no, and are not shown: they stood in the archive's base, which does not say who made it, nor, after a compaction, since when and after what | nothing to do; leave out the question they cannot answer (changed, new, grew, writer ...) to see them |
| `wtrdmgfal` | FAILED-DAMAGED-WRITER | 1 | the writer table (.stz-wtr/) does not read, or does not hold a writer whose commits are in the archive | -v the archive; --salvage keeps every file |
| `wtrdmgnte` | NOTE-DAMAGED-WRITER | 0 | the writer table could not be read: writers shown by number | -v the archive |
<!-- /codes -->
