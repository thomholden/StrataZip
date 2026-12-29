<p align="center">
  <img src="assets/banner.png" alt="StrataZip: measured compression, living archives, traceable data" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-8A9199"></a>
  <a href="COMMERCIAL.md"><img alt="Commercial licence available" src="https://img.shields.io/badge/commercial-licence%20available-D1AA55"></a>
  <img alt="Platform: Linux x86-64; 64-bit ARM and macOS from source" src="https://img.shields.io/badge/platform-Linux%20x86--64%20%C2%B7%20ARM64%20and%20macOS%20from%20source-30A46C">
</p>

**StrataZip.** Measured compression. Living archives. Traceable data.

Each block of your data is tried against several coders, and the one that measures smallest
on *that* block is kept. The archive keeps living: mounted, synced, locked and mended, with
every change a hashed commit you can sign and trace back, and every byte checked on the way
out.

```
$ stratazip -l 9 -c prices.csv prices.stz
$ stratazip -d prices.stz prices-back.csv
```

## What it's for

| The job | The commands |
|---|---|
| **Keep years of tables and logs small**, and take one file back out | `stratazip -l 9 -c logs logs.stz` · `--get logs.stz day-17.log out.log` |
| **A nightly backup** that mends a bad sector, shows it is unchanged since you signed it, and gives back last Tuesday | `-r 5 -c project backup.stz --sign-with me.key`, then nightly `--sync project backup.stz --sign-with me.key` (unattended, the key's password from a file only you can read: `--sign-pwfile`) · `--at <time> --get` |
| **An archive you use as a drive**, with one folder locked | `--mount office.stz ~/office --rw` · `--seal office.stz hr --lock hr -p` |
| **Two machines in step** through one archive, text edits merged | `--sync ~/notes ssh://host/shared.stz --two-way` |
| **Find things without unpacking**, or hand a language model the passages that answer | `-c docs docs.stz --index` · `--search "words" docs.stz --passages` |
| **When a disk goes bad** | `-v` · `--repair bad.stz mended.stz` (`--with copy.stz`) · `--repair --in-place bad.stz` · `-c dir set.stz --shards 4 --parity 1` (a lost file comes back) · `--salvage bad.stz rescued.stz` |

Each one is walked through with real output in **[the guide](docs/GUIDE.md)**.

## Why StrataZip

- **It picks the coder per block, by measurement.** Text, code and tables go to a
  context-mixing model with forty contexts, and twelve more at levels 8 to 10 for words,
  numbers and machine code, among them one that knows where each byte stands in its line
  and field; 16-bit images to a picture coder that finds the width
  and byte order itself; 16-bit audio to a waveform coder; DNA to a two-bit coder that
  learns both strands. Nothing is guessed from a file name.
<!-- bench:readme-measured -->
- **Measured against zpaq, paq8px, xz, 7-Zip and zstd.** On the Silesia corpus level 9 is 11.1% under zpaq's strongest mode and level 10 13.7% under, the smallest of every practical archiver here on all twelve files; the research compressor paq8px is 15.2% under it, at a fraction of the speed. On market data, 38.8% under zpaq; on sensor logs, 10.6% under.
<!-- /bench:readme-measured -->
- **It sees inside ZIP, JAR, DOCX, gzip and PDF files.** Their deflate streams are
  unwrapped and compressed as what they hold, wherever the bundled zlib can rebuild them
  bit for bit on extraction; the rest are kept as they are.
- **Your data, verified.** A CRC-32 on every block and a SHA-256 on every file in a
  tree. A damaged archive is refused, never silently mis-decoded, and optional
  Reed-Solomon recovery records (`-r 5` for 5%) can repair it.
- **A folder compresses as well as its files, and files alike as one.** Pictures, tables,
  audio, DNA, code and data that will not shrink get blocks of their own; files that resemble
  each other (versions, snapshots, rotated logs) share blocks, and at levels 7 to 10 a run of
  them is one block of up to 64 MiB. The Silesia corpus archived as one folder is smaller than
  its twelve files archived one by one at levels 4 to 9; eight versions of a file take little
  more than one.
- **Directory trees, incrementally.** Archive a whole tree with permissions, times, links
  and hard links, and with `--same-owner` owners; identical files are stored once. Give it
  last night's archive (`--from`) and files whose size and modification time are unchanged
  are not read again. Not kept: extended attributes, ACLs and file capabilities.
- **An archive that changes in place, safely.** Mount it as a drive, sync a folder into it
  or both ways through it, seal parts of it under a password or a key: every change is a
  commit appended to the archive, and a crash costs only what was written since the last
  one. Damage is told from a crash (with recovery records or a signature, always): it is
  reported, nothing writes over it, and `--repair` or `--salvage` gets your files back.
- **Locks and signatures.** XChaCha20-Poly1305 locks opened and shut at will, even on a
  mounted archive; signatures by Ed25519 and ML-DSA-65 together, so forging one means
  breaking both. New in 1.2 and not yet reviewed outside the project: see
  [SECURITY.md](SECURITY.md) before you rely on them.
- **Search inside an archive.** An index of its words, kept current by every commit:
  `--search` ranks the files without decoding them, and `--search --passages` hands a
  language model the passages that answer, within a budget of words.
- **One file out of a big archive** (`--get`) decodes only the blocks that hold it, and
  **`--info`** shows what an archive is made of without decoding it (`--json` for tools).
- **Safe writes.** Output goes to a temporary name and is renamed into place only when
  it is complete.

## Benchmarks

One thread per tool, every tool on the same machine, and every result decompressed and
compared byte for byte (FLAC's on their audio samples). The Silesia numbers are reproducible with
[`bench/run.sh`](bench/run.sh) on public data. [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
has the full tables, the machine, and the caveats.

<!-- bench:readme-research -->
The research compressor paq8px (-8) ran too: on Silesia it is 15.2% smaller than level 10, and takes 7 times as long. cmix was not run: it needs over 30 GB of memory and runs at a few kilobytes a second.
<!-- /bench:readme-research -->

### Structured data, genomes and text

<!-- bench:readme-struct -->
| Data | Size | xz -9e | zstd -19 | zpaq -m5 | paq8px -8 | **StrataZip&nbsp;-l&nbsp;9** | **StrataZip&nbsp;-l&nbsp;10** |
|---|---:|---:|---:|---:|---:|---:|---:|
| Bitcoin price history, 2017 to 2025, CSV | 2,209,703 | 199,764 | 240,821 | 136,966 | **78,216** | 83,768 | 83,815 |
| Bike&Safe sensor logs (the dataset as a tar) | 47,544,320 | 15,109,672 | 15,644,369 | 11,575,014 | **8,184,066** | 10,350,714 | 10,100,744 |
| *E. coli* genome (Canterbury large corpus) | 4,638,690 | 1,186,180 | 1,151,087 | 1,114,234 | **1,090,851** | 1,096,679 | 1,096,679 |
| enwik8, 100 MB of Wikipedia | 100,000,000 | 24,831,648 | 26,944,227 | 19,625,015 |  | 19,396,464 | **18,356,215** |

On enwik8 level 9 is 1.2% under zpaq -m5; level 10, which sees the file in two blocks rather than twenty-four, is 6.5% under it.
<!-- /bench:readme-struct -->

### Audio: smaller than FLAC

<!-- bench:readme-audio -->
| Recording (16-bit PCM) | Size | FLAC -8 | **StrataZip** | |
|---|---:|---:|---:|---:|
| Field recordings, ten ESC-50 clips | 4,410,044 | 1,880,800 | **1,784,627** | **−5.1%** |
| Pop song, 30 s (decoded from MP3) | 5,292,162 | 3,613,378 | **3,399,952** | **−5.9%** |
| Pop song, 30 s (decoded from MP3) | 5,292,184 | 3,095,882 | **2,851,396** | **−7.9%** |
<!-- /bench:readme-audio -->

The audio coder runs at every level; these are level 4. FLAC decodes much faster, so
StrataZip is for keeping audio, not for playing it.

### The Silesia corpus: general data

The standard corpus of mixed real data (12 files, 212 MB).

<!-- bench:readme-silesia -->
| Tool | Size (MB) | Ratio | Compress (MB/s) | Decompress (MB/s) |
|---|---:|---:|---:|---:|
| gzip -9 | 67.63 | 3.134 | 11.75 | 249.66 |
| bzip2 -9 | 54.51 | 3.888 | 12.27 | 24.43 |
| zstd -19 | 52.90 | 4.007 | 2.07 | 427.79 |
| zstd --ultra -22 --long | 52.36 | 4.047 | 1.52 | 391.69 |
| brotli -q 11 -w 24 | 49.56 | 4.276 | 0.45 | 236.83 |
| 7z -mx=9 | 48.76 | 4.347 | 2.55 | 101.01 |
| xz -9e | 48.46 | 4.374 | 1.72 | 98.85 |
| 7z PPMd -mx=9 | 47.68 | 4.445 | 6.61 | 6.09 |
| bzip3 | 46.93 | 4.516 | 10.43 | 10.05 |
| bsc -e2 | 46.54 | 4.554 | 14.83 | 18.06 |
| **StrataZip -l 4** | 46.02 | 4.606 | 1.66 | 33.63 |
| **StrataZip -l 6** | 41.15 | 5.150 | 0.67 | 3.32 |
| kanzi -l 9 | 40.79 | 5.196 | 1.97 | 1.92 |
| zpaq -m5 | 39.11 | 5.419 | 0.41 | 0.41 |
| **StrataZip -l 9** | 34.78 | 6.094 | 0.057 | 0.063 |
| **StrataZip -l 10** | 33.76 | 6.278 | 0.043 | 0.065 |
| paq8px -8 | 28.63 | 7.402 | 0.006 | 0.006 |

Levels 9 and 10 are the smallest of the practical archivers, and the slowest: zpaq -m5 compresses at 0.41 MB/s here, StrataZip's level 9 at 0.057, on one thread.
<!-- /bench:readme-silesia -->

Two of the files (`mr`, `x-ray`) are
16-bit medical images, which StrataZip codes with its picture coder at every level, so
even level 4 makes them smaller than any other tool does. Per-file results are
in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

### Choosing a level

| Level | Use it for | Speed |
|---|---|---|
| `-l 1` to `-l 3` | quick archives, fast both ways | the fastest |
| `-l 4` (default) | everyday archives: a little smaller than `xz -9e` (5% on Silesia) | compresses at about the speed of `xz -9e`, 17% slower than `xz -6`; decompresses at about 70 MB/s on one thread (Silesia but for its two images), 25 to 41 MB/s on binaries such as its `sao` and `ooffice` |
| `-l 5`, `-l 6` | smaller on text and tables, still quicker to open than to make: a BWT coder or level 4's, whichever wins each block | slower to compress and to open than level 4 |
| `-l 7` to `-l 9` | the smallest files at a practical pace: context mixing | about as slow to decompress as to compress |
| `-l 10`, `-e` | the last bits: 64 MiB blocks, tables sized to the free memory | slower still; needs the same memory to decompress |

Levels 7 to 10 are symmetric, like zpaq and cmix: opening the archive takes about as long
as making it. Use them for archives you keep, not for files you open every day. Data that
is as dense as noise (archives, encrypted data) is stored as it is at levels 1 to 9;
`-F` codes it anyway.

## The format

StrataZip writes its own format, **`.stz`**, described byte by byte in
[docs/FORMAT.md](docs/FORMAT.md). It is not zip, 7z or tar, and other archivers will not
open it. That is the price of the ratio: none of the common formats can carry these
coders. Every archive StrataZip has ever written stays readable by every later version,
and the format has room to grow: StrataZip 1.2 opens the archives of later versions and
says exactly what, if anything, it cannot read. For an archive that must go to someone
still on StrataZip 1.1, `--format 9` writes 1.1's format at levels 1 to 3 (with no
journal, locks, sync or index).

## Working with archives

### An archive that changes

A folder archive can be changed in place: by a mounted drive, by `--sync`, by sealing or
indexing. Each change is a **commit** appended to the archive's journal and written to the
disk before it is acknowledged; the commit record is written twice, so one damaged copy
loses nothing. A crash leaves at most a **torn tail** (a write cut short before its
commit), which the next writer cuts; nothing acknowledged is lost. `--compact` folds the
journal back into a fresh archive.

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

**The one case where damage and a crash look alike.** In an archive with neither recovery
records nor a signature, a sector of zeros inside the newest commit looks exactly like a
crash in which the disk took the commit record before its data. StrataZip reads it as a torn
tail: you get the archive as it stood before that commit, and the next writer cuts it. With
recovery records (`-r`) or signing (`--sign-with`), the two are told apart, and the damage is
mended or reported. Without either, a newest commit whose own two records are
both damaged reads as a torn tail too, and `-v` says that it may be one. This machine remembers
how far each archive had come, so a sync here refuses such an archive and says its end is
damaged, and `--repair --with` a copy of the archive gives the commit back.

**On a cloud drive.** These promises hold on a disk, where a write reaches the disk before
StrataZip goes on. Through a mount that keeps writes in a local cache and uploads them later
(rclone with `--vfs-cache-mode writes`, for one), "done" means done in that cache, not yet in
the cloud. If the computer is lost before the upload ends, what the cloud keeps depends on the
cloud: storage that replaces a file only when its upload completes (S3, for one) keeps the archive
as it stood before, whole; a server that writes an upload in place as it arrives (rclone's own
`serve webdav` does, with or without its cache) keeps the archive cut short, and because an archive
only grows at its end, StrataZip then reads it as an earlier commit (the later ones are lost) or,
cut inside its first part, reports it damaged. And if the mount has dropped when `--sync`
starts, its folder is an empty local one, and `--sync` makes a new archive there; check the
archive is where you expect (`--info`) before trusting a sync over a mount.

Exit status, the same for every command:

| Status | Means |
|---|---|
| **0** | done (a note or a warning may be said) |
| **1** | failed after it started, or the answer was no: nothing found (`--get`, `--search`, a `--salvage` that lost a file), `--diff` found a difference, damage the recovery records cannot mend, a sync or a merge kept a conflict, or a remote sync's connection broke |
| **2** | refused before it started: nothing written (a usage mistake, another writer holding the archive, an archive not there or not an archive, one a later version wrote that this one cannot read or write faithfully, an output it cannot write, a wrong key, a commit not the one `--expect-commit` names, too little memory, a shard or a reference it needs not found, `--strict`) |
| **3** | done, but the archive needs `--repair`: something was read from its copy or mended in memory from the recovery records, and nothing is lost |
| **4** | done, but not whole: something omitted and named on stderr (a file it cannot read or make, one that changed while it was read, a member a later version must read, a lock a later version sealed, a network or FUSE mount not entered, with `--format 9` a name that is not UTF-8, a folder it cannot open, a lock not open, a shard of a catalog not found or not the one listed, paths a route sends to a shard that no longer holds them, files a search could not reach, a signature a compaction was not asked to renew); `--strict` refuses instead where it can tell before writing |

Every message on stderr ends with a code in brackets, such as `[filbsyomt]`: the thing it is
about, what about it, and what happened (here a file, busy, omitted). Its last three letters
give the status (`nte` and `wrn` 0, `fal` 1, `rfs` and `usg` 2, `rpr` 3, `omt` 4), so a script can act
on the code and leave the words to people. [docs/GUIDE.md](docs/GUIDE.md) lists every code.

**Listings as tables.** `--list`, `--sums`, `--diff`, `--log` and `--versions` give their rows as
JSON Lines with `--jsonl` or as CSV with `--csv`, for a spreadsheet, a database or a script. The
columns are the same every time, and [docs/GUIDE.md](docs/GUIDE.md#listings-as-tables) names them.

**The history is in the archive.** The journal keeps every commit until a compaction, so the
archive as it stood after any of them can be read. `--log <archive>` lists the commits (what
each added, changed and deleted, its size, whether a signature reaches it, the folder that
synced it); `--log <archive> <path>` only those that touched that path. `--versions <archive> [path]` lists
every version of every file that is still held, and from which commit until which. `--at <commit>` (or
`--at <time>`: the last commit at or before it) reads that moment with `--list`, `-d`,
`--get`, `--sums`, `--info` and a read-only `--mount`; `--diff <archive> <archive> --at 10
--at 20` compares two moments, and one `--at` shows what changed since. A changed file is
coded after an earlier version of itself (1.3), so a long history takes a fraction of the room.

`--read-back` (with `-c`, `--compact`, `--repair` and `--salvage`) reads the new archive back
whole before it takes its name; if it does not check, the old one stands. `-v --quick` checks
every byte that can be checked without decoding (the frames, the CRCs, the base's digest, the
commits' SHA-256 and the recovery records' shards) in a fraction of `-v`'s time, and says what
only a decoder could tell it.

### The drive

`stratazip --mount archive.stz ~/mnt` serves a folder archive as a drive (Linux, FUSE),
read-only unless `--rw`; changes are committed on `fsync`, every few seconds and at
`--umount`. A one-stream archive (a single file compressed) does not mount: archive a
folder. On Ubuntu and Kubuntu, whose AppArmor profile for `fusermount3` does not let it
pass a private folder, the mount point must be reachable by passing through every folder
above it: a folder in your home works; one made by `mktemp -d` does not. A read decodes the
whole block that holds what it wants: 4 MiB at most levels, 16 MiB at level 4 and 64 MiB at
levels 5, 6 and 10, and at levels 7 to 9 a run of alike files may be one block of 64 MiB. Level
9 decodes at tens of kilobytes a second, so for a drive in everyday use, make it at level 4 or
below.

### Locks and signatures

- `-c <dir> <out> -p` seals a whole tree; `--seal <archive> <path>... --lock <name>` seals
  part of one, and `--unseal` opens it back. A lock is for what it was given: what is put there later,
  by `--sync` or on the drive, is sealed too (everything, where the whole tree is). A lock opens by password or by key
  (`--keygen`, `--to <pub>`), and on a mounted archive with `--unlock` and `--lock`.
- `--pad`, when a lock is made, pads every sealed length (at most 12% more; about 1.2% on
  Silesia and on Bike&Safe), so the sizes say little about the files. It belongs to the
  lock: every later write to it is padded too.
- **Removing a way in is not revocation; `--rotate` is.** `--relock --remove-password` or
  `--remove-key` stops a way from opening the lock, but whoever had it may have kept the
  key. To make them lose the data, `--rotate` the lock to a new key, then `--compact` with the lock
  open (`-p` or `--key`), which drops the records under the old key. **An old
  copy of the archive still opens with the old key**: a backup or a synced copy made before the
  rotation holds the old records, and no command here can reach it. Replace or destroy those copies.
- **What anyone with the file can see, without a key.** That the archive has a lock, its name, how
  many ways in it has and of which kinds (a password, a key and that key's id); how many sealed records
  it holds, how long each is and where it lies; and when each commit was made. What they cannot see: the
  files' names, how many there are, their sizes, times or owners, or a byte of what is in them. (Files
  sealed where they stood leave their plain copies and names in the file until `--compact`.) Every
  listing says which lock it could not read, and never counts what may be inside as not there.
- `--sign-with <key>`: a command signs once, after its last commit; a mounted drive signs
  every `--sign-every` seconds (300 by default) while commits are unsigned, when a lock is
  shut, and at unmount. `--verify-sig <pub>` says how far the good signatures reach:
  "signed through commit #N; K later commit(s) unsigned", or "everything is covered"; a
  verdict that is not yes ends with its code (`sgnmisfal`, `sgnbadfal`), as `-v`'s lines do.
  A signature record has no copy: if one is damaged, the commits after it need
  `--salvage`, and the archive signing again.

See [SECURITY.md](SECURITY.md) for what a lock and a signature protect, and what they do not.

### Sync

- `--sync <dir> <archive>` puts what changed in a folder into the archive as one commit, each
  file's owner with it, user and group names included (`--no-owners`: none);
  `--two-way` keeps several folders and the archive in step through it: one change
  propagates, the same change converges, texts merge, other conflicts keep both (the
  second as `name.stz-conflict-<date>-<time>-<side>`, then `-2`, `-3` if that is taken).
  `--watch` syncs on every change; `ssh://host/path` syncs with an archive elsewhere,
  sending only its tail, and keeps a whole copy of that archive on this machine to do so
  (in `~/.cache/stratazip`, or `$STRATAZIP_CACHE`). With a key that may only run
  `stratazip --serve <archive>`, that machine can add to the archive and never take from its
  history ([how](docs/GUIDE.md#a-server-no-client-can-erase)).
- **Nothing is written in a synced folder but its files.** What each folder last agreed to
  is a record in the archive itself, so it travels with every copy of the archive. A pass
  that changes both sides commits twice (signed once); a pass with nothing to do writes
  nothing. A file that only grew is sent as its new bytes ("N only grew").
- Each folder is a **replica**, named by the machine and the folder's path, or by
  `--replica <name>` (a folder that moves keeps it). `--info` lists them: where each agreed,
  when it last synced, and how far it knowingly differs.
- Two guards: a folder deleted and made again is met as new, never as a folder whose files
  were all deleted; and a sync that would delete more than half of the tree's files (at
  least five) stops and asks for `--confirm-deletions`.
- A third: a sync that finds more than half of the files changed at once, most of those it
  looks at turned to noise, as a program that encrypts them would leave them, writes nothing
  and asks for `--confirm-changes`.
- **The machine remembers** which archive a folder syncs with, and how far it had come. If it
  is missing (a disk not mounted), another, or an older copy, the sync writes nothing and
  says so; `--new` and `--accept-older` go on by name. `--status` lists every folder. What it
  keeps is in `~/.local/state/stratazip` (`STRATAZIP_STATE` moves it; `off` keeps none).
- **What counts as changed.** A file whose size and modification time are as the archive has
  them is not read, unless its change time is later than the last sync: a program can put the
  first two back after a change, and not the third. `--rehash` reads every file.
- **A commit can say why**: `-m` a note, `--author` who answers for it, `--agent` the software that
  made the change for them; `--log` shows them, and `--where` asks for them.
- `--compact` keeps what a replica that is behind will need; `--replica-age <days>` (180)
  forgets one not synced for longer, and `--compact --forget-replicas` forgets them all, for
  an archive about to be given away (the records name the folders' paths and machines).

### Search

`-c <dir> <archive> --index` (or `--index <archive>` later) indexes the text files; every
commit after keeps the index current. The index is 13 to 19% of a text archive at level 4.

- `--where '<question>'` picks files, and versions of files, by where they are, when they were and
  what they hold: `--versions`, `--list`, `--sums` and `-d` take one, such as
  `'path:**/*.csv & size>1M & changed:2026-12'`; `^` gives what is there at one time and not at
  another ([the guide](docs/GUIDE.md#asking-for-files-by-where-when-and-what)).
- `--search "words" <archive>` ranks the files by BM25 without decoding any of them;
  `--snippets` adds each one's best line; `--json` for tools.
- `--search "words" <archive> --passages` is for feeding a language model: the best files'
  text cut into paragraph-sized passages, ranked, and spread so a passage that repeats one
  already chosen gives way to one that adds something. `--top <n>` passages (10),
  `--files <n>` read (20), `--budget <words>`; with `--json`, each passage's path, bytes,
  lines, scores and text.
- `--similar <path> <archive>` finds the files most like one.

Sealed files are indexed under their lock and found only while it is open.

### Looking without unpacking

`--info` (the coders, properties and feature bits, the state, the journal, the locks, how
far the signatures reach, the attic, the replicas and the index), `--list`, `--sums`
(every file's SHA-256, for `sha256sum -c`), `--log`, `--diff <a> <b>` (archives or folders) and
`--analyze <path>` (what the analysis sees in a file, and the kind it is cut as) all work
from the archive's index without decoding the data.

## Install

**Ubuntu and Kubuntu 24.04 or 26.04:** download the `.deb` from
[Releases](../../releases) and `sudo apt install ./stratazip_*.deb`. Every release is
installed and tested on both before it is published.

**Other Linux (x86-64, glibc 2.34 or later, Qt 6.4 or later):** download the `.tar.gz`
from Releases and run `bin/stratazip` from it, or build from source.

**From source** (Qt 6.4 or later, CMake, a C++17 compiler):

```
sudo apt install qt6-base-dev cmake g++
cmake -B build && cmake --build build -j
build/stratazip --test          # the built-in checks, quick: about 15 seconds
build/stratazip --test=medium   # more: about 12 minutes on two cores
build/stratazip --test=full     # all of them, about 590: about an hour
sudo cmake --install build
```

Releases are built for 64-bit x86 processors (anything from about 2009 on). StrataZip also
builds from source on 64-bit ARM, where every change is checked by CI: it passes the quick
tests there, and an archive made on ARM reads on x86 to the same bytes. It is developed and
tested on Linux. It builds on macOS too (below). Windows builds and a desktop app are planned.

### On a Mac

There is no Mac package yet: StrataZip builds from source with Homebrew's Qt and Apple's
own compiler, and every change is built and checked by CI on Apple silicon (the quick tests,
the golden archives among them). It has been run on macOS 15 so far; an Intel Mac should
build the same way, but has not been tried, and a Mac in everyday hands is next.

```
xcode-select --install                    # Apple's compiler, if it is not there yet
brew install qtbase cmake
cmake -B build -DCMAKE_PREFIX_PATH="$(brew --prefix qtbase)" && cmake --build build -j
build/stratazip --test
```

What is different on a Mac:

- **The drive (`--mount`) is Linux's alone for now**: it speaks Linux's FUSE. Every other
  command works, and the drive is planned.
- **`--watch` polls**, a pass every `--commit-interval` seconds (default 30), where Linux is
  told of each change.
- **A Mac's disk ignores case and Unicode form by default**, so `README` and `Readme`, or a
  name typed in its two Unicode forms, are one name there. An archive made on Linux can hold
  both; extracting or syncing it onto such a disk stops before writing, naming the pair,
  rather than let one replace the other. Where an archive or a sync is made, StrataZip says
  so first (a note, and in `--info`), so the pair can be renamed while that is easy. The same
  holds for FAT and exFAT drives and Windows shares on any system.
- **Privacy settings** guard Desktop, Documents, Downloads, iCloud Drive and removable
  drives. When access there is refused, StrataZip's message names them as the likely
  cause: allow your terminal in System Settings, Privacy & Security.
- **What you download stays checked by Gatekeeper**: whatever comes out of a downloaded
  archive carries the archive's quarantine, as with the Mac's own Archive Utility.
- **Memory** is read as macOS keeps it (little is ever free, by design): an archive is
  refused only when the whole machine could not hold what it needs, and level 10 takes
  smaller tables when the system says memory is tight. `--memory=8G` sets the budget by hand.

## Usage

```
stratazip -c <file-or-folder> <out.stz>        compress (level 4 by default; -l 1 to 10)
stratazip -d <in.stz> <out>                    extract; a folder archive into the folder <out>
stratazip --get <in.stz> <path> <out>          one file out of a folder archive
stratazip --list <in.stz>                      what is in it
stratazip -v <in.stz>                          decode and check, writing nothing
stratazip --info <in.stz>                      what it is made of, decoding nothing
stratazip --sync <folder> <in.stz>             a folder's changes into the archive, as one commit
stratazip --mount <in.stz> <dir> [--rw]        the archive as a drive (Linux)
stratazip --log <in.stz>                       its commits; --at <commit|time> reads any of them
stratazip --help                               the first commands to know
stratazip --help <command>                     its form, and every option it takes
```

Useful options: `-r 5` adds recovery records (5%), so damage can be mended; `-j` sets the
threads; `-q` keeps it quiet. Every option, with what it does, is in
[the guide](docs/GUIDE.md#every-option), in `stratazip --help all`, and once installed in
`man stratazip`. An option a command cannot keep is refused, never ignored.

## Licensing

StrataZip is **dual-licensed**.

- **Open source: [AGPL-3.0](LICENSE).** Free for personal use, research, and any project
  that is itself open source under AGPL-compatible terms. Using the `stratazip` command
  inside your organisation to make and open archives does not, by itself, require you to
  publish anything.
- **Commercial licence.** If you ship StrataZip, or code from it, inside a product or
  service that is not open source, you need a commercial licence: a perpetual licence
  with 12 months of updates, like JetBrains'. See [COMMERCIAL.md](COMMERCIAL.md), or
  [buy one now](https://buy.polar.sh/polar_cl_TdyygtE7vRQPSmICHFd2XKVP4a7QcoTfSLvcU0vBhZL).

Contributions are welcome under the [Contributor Licence Agreement](CLA.md), which is what
lets the project offer both licences. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The logo

For writing about StrataZip: the logo as a vector, [assets/stratazip.svg](assets/stratazip.svg),
and as PNGs in [assets/](assets/) (`icon-32` and `icon-64` are the mark alone; `icon-128`
to `icon-1024` are the mark over the name), with the banner and the social card.

The StrataZip name and logo are trademarks of Steven Thomas Holden. They are not licensed
under the AGPL-3.0 or the commercial licence, which cover the code and its documents. You
may use them to refer to StrataZip: in an article or a review, beside a link to the
project, or for a package of StrataZip as released. You may not use them as the name or
logo of a fork, a modified version or another product; give it a name of its own.

## Support the project

StrataZip is made by one independent developer. Buying a commercial licence, or
sponsoring the project, is what keeps the benchmarks moving.
