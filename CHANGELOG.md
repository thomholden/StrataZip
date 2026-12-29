# Changelog

All notable changes to StrataZip are recorded here. Versions follow
[semantic versioning](https://semver.org); the archive format has its own number, and
every format StrataZip has written stays readable by every later release.

## Unreleased (1.3, in development; builds from `main` say 1.2.90)

Not a release: `main` carries 1.3's work as it lands, and 1.3.0 is tagged when its checks
are met. Archives written by a build of `main` read in 1.2.0, which refuses to change one
that uses a feature it does not know, and says so; one whose history is coded after itself
(below) it refuses to read, and says why.

- **1.2.1's seven fixes** (below) are in `main` too, with what `main` adds around them:
  `--upgrade` refuses `-n`, and a key or password that opens none of an archive's locks;
  `--compact -n` shows each commit by its name, and the name and summary the new base would
  have. A file that only grew is synced as its new bytes from 1 KiB on here too. Since `main`
  codes a changed file after its earlier version, the shortcut saves less space here than in
  1.2.1 and more time: a log growing 1 KB a sync, 300 syncs, came to 0.28 MB against 0.46 MB,
  its syncs 7 s in all against 2 minutes. A file of one-minute candles synced daily saved
  0.44 MB while it was under 1 MiB, the size from which `main` already took its new bytes
  alone (1.84 MB against 2.28 MB after 139 days).
- **Cells: how format 11 grows.** One rule for every place a later version adds something
  (tags from 128, their rule in the tag's two low bits), so an older reader steps over what
  it may and refuses by name what it must. FORMAT.md's chapter "How format 11 grows".
- **Commit names and time.** Every commit has a lasting name, writer:count, read as
  label:count; `--log` shows them and `--at` takes one. A commit's recorded time never goes
  back. `--upgrade` brings a 1.2 archive to commit records.
- **The commit index.** Every 256th entry holds the tree as it stood, so an open of the
  present replays only the entries after it; every entry is still hashed, and `-v` checks
  each index against the whole journal. On a 10,000-commit history an open is about five
  times faster than 1.2.0's; archives 1.2.0 wrote open faster too, without an upgrade. It
  also carries what history coded after itself (below) needs, each live file's earlier
  versions, so a read or a commit after an open from it no longer reads the whole journal
  again (FORMAT.md: feature 6). That makes the index larger: with it, zlib's imported history
  came out 1.6% larger, jq's 0.5%, and a synthetic history of 20,000 one-line commits to 300
  files 10%. In all, the commit indexes (one every 256 commits) are 3.9% of zlib's archive, 2.9%
  of jq's, 13.4% of redis's (its whole history, 10,154 commits) and 18.3% of the synthetic one's.
- **A wrong commit index.** An index is a writer's word, and a damaged one can pass its
  checksum. A writer that opened from one now checks each deletion and patch it writes against
  the segment header that holds the file; where they disagree it opens the archive again from
  the whole journal, leaves out the deletion of a path that is not there, and its commit carries
  a new index. A reader takes the deletion of a path that is not in the tree as nothing, and
  `-v` and compaction name it, so an archive an earlier build of `main` wrote that way reads
  whole (1.2.0 refuses that entry).
- **The compaction summary.** A compaction folds its commits, and their names and times go
  with them; it now leaves a summary in the new base of what it folded: the span and its
  writers, what was added, changed and deleted, the paths changed most, rising and cooling,
  and folders changed together. Each compaction merges into the summary before it, and its
  totals stay exact. `--log` shows it first, `--log --json` and `--info` too, and the
  compaction says what it folded. Sealed data is counted as one figure, never described.
  About half a kilobyte on the histories measured (more where paths are long), built from
  what the compaction already reads.
- **History coded after itself.** When a file changes, its new version is coded after an
  earlier version the archive already holds. Imported commit by commit at level 4, zlib's
  whole history (1,244 commits) takes 5.79 MB against 21.46 MB with each version coded
  alone, as 1.2.0 codes it, and jq's (1,788 commits) 5.89 MB against 28.37 MB; counted file
  by file, a folder of long documents edited many times came out about 20 times smaller.
  Reading a version decodes the earlier ones it was coded after first: at most 16 as
  written; reading zlib's newest tree, at most 8 versions of any file. Extracting the newest
  tree took as long as from the archive coded alone, or less (zlib's less on both machines
  measured; jq's less on one, the same on the other). A commit whose file has earlier
  versions reads the one it is coded after first: at those histories' ends a one-file commit
  took 1.0 (zlib) and 1.3 to 1.5 (jq, two runs) times as long as with each version coded
  alone, on one machine so far. It no longer grows with the journal for the history's sake:
  on a synthetic history of 20,000 one-line commits a commit took about half as long as
  reading the whole journal again (as builds of `main` before this did), on both machines
  measured, and on redis's whole history (10,154 commits) the same on one; against a commit
  with no history, 1.0 to 1.3 times as long. `--info` says how much of the history is coded
  this way. 1.2.0 refuses such an archive by name (must-read bit 5), from the first entry
  that holds a version coded so (an entry whose files gain nothing from their earlier
  versions codes them alone and sets no bit); an archive 1.2 made stays as it was until
  `--upgrade`.
- **macOS, from source.** StrataZip builds on a Mac with Homebrew's Qt and Apple's clang,
  and CI builds and tests it on Apple silicon (the README's "On a Mac"). What differs there:
  the drive is Linux's alone for now; `--watch` polls; memory is read as macOS keeps it.
  On every system, an archive is now refused only when the machine's whole memory could
  not hold what it needs (a note when what is free now is short), and `--memory=N` sets the
  budget; `--poll` makes `--watch` poll on Linux too (for network and FUSE folders).
- **Names a file system takes for one.** A Mac's disk by default, FAT, exFAT and Windows
  shares ignore case (and a Mac's, Unicode form), so `README` and `Readme` are one name
  there. Extracting or syncing such a pair onto one now stops before writing, naming both,
  where the second used to replace the first without a word (and a two-way sync then
  recorded the first as deleted). Where a tree is archived or synced, a note names such
  pairs, and `--info` does too.
- **Extracted files are private until whole.** Every file is written as `0600` and every
  folder made `0700`, each given its archived mode once it is complete, so a private file
  or folder is never readable by others on the way (it was, for the whole extraction, in a
  folder's case).
- **The seal checks itself before it is used.** Each primitive (ten) gives its known answer
  once in a process, before a key is made or anything sealed or signed; one that does not
  refuses by name.
- **Passwords in their composed form.** A password typed in Unicode's decomposed form (as a
  Mac's older disks keep names) opens what was sealed with it composed, and the reverse:
  new locks and key files take the composed form, and opening tries the bytes as given,
  then that form, so every archive sealed before opens as it did.
- **Listings as tables.** `--list`, `--sums`, `--diff` and `--log` give their rows as JSON Lines
  (`--jsonl`) or CSV (`--csv`), the same columns in every row, named in the guide. `--json` keeps
  the one document it gave with `--diff` and `--log`; with `--list` and `--sums`, which have none, it is
  now refused rather than ignored.
- **`--versions`.** Every version of every file an archive still holds, and the commits it lived
  between, for a reader or as a table.
- **A listing that could not be written says so.** Any command whose standard output is refused (a full
  disk) ends with status 1; `--list`, `--sums`, `--log` and `--info` ended 0 with their lines lost.
- **`--log`** prints names escaped, as the other listings do (a name with a line break in it could look
  like a commit); with a path, it ends with status 4 when a lock not open may hide what was done to it; and
  it no longer advises `--upgrade` to an archive that names its commits already.
- **`--sums` leaves out pipes, sockets and devices**, which have no content: `sha256sum -c` waited on a
  pipe for ever.
- **The seal's rule, written down and checked.** FORMAT.md says what may cross a lock's edge (nothing),
  and the self-test looks for it by decoding every structure of an archive. It found one count that
  crossed, in builds of `main` only: a compaction with a lock open counted that lock's own sync records
  in the plain summary (`--log --json`'s `attic`).
- **A lock says what it is for, and new files go under it.** In an archive sealed whole, a new file at the top went
  in clear, by `--sync` and on the drive, and nothing said so (1.2.3, below, mends the 1.2 line). A lock now keeps a sealed
  record of what it is for: everything (`-c -p`, or `--seal <archive> .`), or the paths `--seal` was given. What is made at those
  paths later is sealed, also a file saved by a rename over it on the drive, and a folder deleted and made
  again, until `--unseal`. It costs 661 bytes a lock; 1.2 keeps the record without knowing it. Where no lock is for a new path:
  `--lock <name>` says which takes it, for `--sync`, `--watch` and `--mount --rw`; without it, in an archive with nothing in clear, the one
  lock there is; with several, or one not open, it is refused (`lckmnyrfs`, `lckclsrfs`). `--plain-ok` allows it
  in clear, now on a mount and in a merge too. An archive a 1.2 made, partly in clear, has no such record: a sync names the new
  paths it writes in clear (`pthplnwrn`), and `--seal` settles it.
- **`--locks` says what each lock is for** (with its key), and how many paths are in clear (without).
- **A compaction after `--seal`** takes the sealed path out of the sync's own records, which could keep its name and up
  to 1 MiB of its text in clear (1.2.3, below).
- **`--unseal` of a path on a mount** works again: builds of `main` of 23 December refused it.
- **A one-way `--sync` keeps owners, so a user name now enters an archive a sync writes.** `-c` recorded each file's owner, but a
  file a later sync changed lost its own, a new one never had one, and a `chown` was not seen: restored as root, they came back
  as root's. Now `--sync` and `--watch`, one way, record owners as `-c` does: the numbers, and the user's and the group's
  name. For a sealed path they are under the seal. What was archived without an owner gets one at the next sync, in a commit with no file
  data: 40 bytes a path on a tree of 6,237 (3.4% of its archive), until a compaction folds it. An archive that held none
  says so when they enter (`ownaddnte`). An owner is the same by name, whatever its number.
  **To keep them out: `--no-owners`**, which an archive now remembers when it is made or compacted with it: no later sync, nor the
  drive, puts them in (a `chown` on that drive is refused, as on FAT), until `--owners`. If an archive of yours should hold no
  names, `--compact <archive> --no-owners` once; an archive an older version made with `--no-owners` does not know it. 1.2.3
  reads and extracts such an archive, owners included. A sync both ways is as it was: it looks at no owner.
- **`--diff` shows an owner that differs** where both sides know one: `O`, status 1, and in the tables and JSON;
  `--no-owners` leaves owners out of it.
- **Damaged record lengths** (also in 1.2.4, below): a length asks for no memory the file does not have; a recovery
  record's second head outweighs its stated length; `-v --quick` says what `-v` says of a journal's record headers.
- **A record taken for the archive's end** (also in 1.2.4, below): a damaged kind byte could leave files out without a word.
- **What stays keeps its folders** (also in 1.2.5, below), with 1.2.5's others: a sealed path keeps what each machine
  agreed on through a compaction, a file put in a folder's place is a conflict like any
  other, a read-only folder is synced whole, an archive that may not be written is refused before the folder is touched, and
  `-v --quick` takes a write cut short for no damage.
- **Permissions kept through a merge, and owners** (also in 1.2.4, below). A sync both ways and `--merge` settle a file's
  content and its permissions each on its own, so a file made private on one side while it was edited on the other is both; it went
  back to its old permissions, and nothing said so. `--merge` carries an owner changed in the second copy alone. What both gave, and
  not the same, is settled for the first copy (or the folder), and the other is named (`mbrkptwrn`). An owner alone does not bring
  back a file the other side deleted.
- **The drive says when a file it seals was already committed in clear** (an editor that syncs its new file before renaming it
  over the sealed one), once for the path, as `--seal` does (`selcpywrn`): that copy stays until `--compact`.
- **`--get <archive> <path> -`** of a path that is not there says so, with status 1; it said that a folder cannot go to standard output.
- **No option is dropped without a word.** An option is taken where its command can keep it, and refused
  (status 2, nothing written) where it cannot, naming the commands it goes with. Before, most were
  ignored, and some of that did harm:
  - `--sync` given a password or a key, where the archive was not there yet, made it **in clear**; `-c
    --shards` with a password made plain shards. Both are refused. And a sync given a password for
    an archive with no locks says that what it writes is in clear.
  - `--expect-commit`, the check for a rollback, passed when mistyped, and `--sync`, `--log`, `--info`,
    `--compact` and others ignored it. A mistyped one is refused, and every command on one archive keeps it.
  - `-r 5%` made no recovery records. A number that is none, or out of its range, is refused; `5%` is 5.
  - `--at` with a shard catalog showed today's tree for any date: refused.
  - `--watch --unit` left out every option but `--two-way`: the unit now has them all, `--exclude` too.
  - Two commands in one line: the last won. Refused.
  - `-c -p --exclude` archived what it was told to leave out; `--sync --compact` that found nothing new did
    not compact; `-q` did not silence `-d`, `--compact` and others. Each is kept now.
- **The help.** `--help` is one screen; `--help <command>` gives a command's form and every option it takes;
  `--help all` is everything, and the manual page.
- **Damage, one rule.** Where the recovery records mend it, `-d`, `--get` and the listings read through them,
  as `-v` did, and end with status 3; where they cannot, 1. `--repair` of an archive without recovery
  records looks at what it holds, and says what is damaged (it said "no damage found", status 0).
- **A compaction that drops a signature says so**, whose it was and how far it reached, with status 4,
  unless `--sign-with` signs the new archive.
- **`--at` a time before the archive began**, or before what a compaction folded, is refused, saying when;
  it showed the base as if it had stood then.
- **An archive remembers what to leave out of it.** `--exclude` held for the one command it was typed with: the next sync without it,
  or one from another machine, put the file in. Given once now, with `-c`, `--sync` or `--watch`, it is remembered by the archive, and
  every later sync of it keeps to it, whichever folder it comes from. It is said when the list changes, `--info` shows it, and
  `--no-exclude <glob>` takes one back. In an archive sealed whole the list is under the lock, and a sync without the key is refused.
  `--merge` takes what each copy added and what each took back. What is in an archive already stays in it. The drive
  takes a file put on it by hand, and says so. (StrataZip 1.2 does not know
  the list, and its compaction forgets it.)
- **A rotated lock compacts, and a file moved into a sealed folder leaves no text in clear** (also in 1.2.6, below), where folders sync
  both ways.
- **No command takes the place of a file it was not told it may.** `-c`, `-d` to a file, `--get`, `--repair` and `--salvage` refuse an output
  that is there already (`outxstrfs`, status 2); `--replace` replaces it. An empty file, such as `mktemp`'s, is no obstacle. `-d` and `--get`
  into a folder first compare what stands there with the archive: a file with the archive's bytes is no conflict, whatever its time or mode;
  where others differ they are named, nothing is written (`filxstrfs`, 2), and `--overwrite` replaces them or `--skip-existing` leaves them
  (named, status 4). The archive being read is never written over, whatever was asked. `--sync` is unchanged.
  **A script that runs `-c` over yesterday's archive needs `--replace` now**, or `--sync`, which keeps yesterday's too.
- **An archive of private things is private.** An archive that holds, in clear, a file or folder not everyone may read (a key at `600`, a `.ssh` at
  `700`) is made readable by its owner alone, and says so (`arcprvnte`); it followed the umask before, so a backup of private files could be read by
  everyone. `--sync`, `--merge`, `--unseal` and the drive close an archive when they add such a thing. Nothing opens one again: that is for `chmod`.
  `--get` gives a file its own mode, as `-d` does (a `600` key came out `644`), and what `-d` takes out of a one-file archive is no more open than it.
- **Hard links come back for every user**, not only as root or with `--same-owner`, so a restored tree is the size it was; `--no-hard-links` for a
  file each. A one-way sync keeps them: one that followed a `chmod` lost them.
- **Holes come back as holes.** A run of 64 KiB of zeros or more takes no room on the disk again; every byte reads the same. A file of 200 MiB with
  4 KiB on the disk came back taking 200 MiB.
- **A tree is put on the disk by one flush** on ext4, xfs, btrfs and f2fs, not one a file; a file that replaces another is still on the disk before it
  takes its place. Other file systems, whose flush is not known to reach the disk, keep one a file. Exit 0 means on the disk, as before.
- `-c` passes over a temporary name of ours that a kill left (`.stz-tmp-`), as `--sync` does.
- **A watch and a drive know their archive.** `--watch` made a new archive where its own had gone (its disk unmounted, say), and
  committed into whatever stood at the path. It now waits for its own and says so (`arcmisrfs`); stops, with status 2, at another archive
  or an older copy of its own (`arcrplrfs`, `cmtoldrfs`); and goes on with a version another machine wrote, as a sync service puts there
  (`arcrplwrn`). A writable drive went on committing into an archive that had been deleted, and all of it was lost at the unmount: it now
  says so at once (`arcmisfal`), and the unmount writes everything it held to a new file beside the path. What a drive has to say it says as
  it happens; a commit that failed was said only at the unmount.
- **An archive with a long history opens in far fewer reads.** Every reader took the journal a few bytes at a time; it goes through a window of
  1 MiB now, no byte read twice. `--list` of a 49 MB archive of 20,000 commits made 1.35 million system calls and makes about a thousand; on this disk it
  takes 0.5 s where it took 1.2, and where each read is a round trip (a network or cloud mount) the difference is the calls.
- **And it is read whole once, not at every command.** Where an archive's commits come to 4 MiB or more, the machine keeps how far it read and
  checked them, and the commands after that read what is new and a slice of the old, all of it again every seven days (28 on a network or cloud
  mount). Of an archive of 15,000 commits, 15.5 MB, 1.2.6 gave the list in 4.7 s on this machine; now the first takes 0.06 s and the next 0.02. Of one
  of 900 MB with 100 MB of commits, a `--sync` with one small file to add read 100 MB before it wrote, and reads 3. `-v` and whatever signs,
  mends, seals or compacts reads all of it, as before; `STRATAZIP_STATE=off` keeps nothing, and every command does. `--status` says since when all of
  it was read and checked (a new column, `proved`), and a command whose second was not enough for what is due says so (`jrnprtnte`).
- **On ARM, the processor's own instructions**: SHA-256 and CRC-32 by ARMv8's, the recovery records' arithmetic and the model's sums in NEON,
  where plain loops ran before. The bytes are the same; `--kernels` checks each against its plain form and says which this machine takes.
- **A name that stayed in clear.** A file deleted from a folder, the folder then sealed and the archive compacted: a second folder synced
  both ways with that archive, and not since, had the file's name kept for it in clear, and with it the sealed folder's (no text). In every release
  since 1.2.0. It is kept under the lock now.
- **A commit can say why, and whose it is.** `-m "text"` keeps a note with it, `--author` who answers for it and `--agent` the software that
  made the change for them (`STRATAZIP_AUTHOR` and `STRATAZIP_AGENT` give those two for every command); `--log`, its tables and its JSON show
  them. Where all that a commit changes is under a lock, so is what it says. A merge carries what the second copy's commits said; a compaction
  folds the notes with their commits and says how many. An archive with them reads in 1.2, which steps over them.
- **`--where`: files by where, when and what.** `--versions`, `--list`, `--sums` and `-d` take a question, `'path:**/*.csv & size>1M &
  changed:2026-12'`, joined by `&`, `|`, `^` (one and not the other: `at:#100 ^ at:#200` is what differs between them) and `!`: by path, by
  commit or time, by size, kind, content and writer, and by what became of a file (`new`, `gone`, `grew`, `renamed`, `copied`, `reverted`).
  What a compaction folded is answered with neither yes nor no, and said (`whrunknte`). `--sort`, `--top` and `--skip` order and cut it;
  `--by dir` (or `kind`, `type`, `month`, `writer`, `content`) adds it up, `--show` picks a table's columns, `--distinct content` takes one file of
  each content. On an
  archive of 20,000 commits a question of all 20,300 versions takes as long as listing them. Nothing in the format changes: it asks archives 1.2 made too.
- **`-v` printed a stray byte** before "the base's digest", in builds of `main` only.
- **The machine remembers which archive a folder syncs with**, and how far it had come. A `--sync` whose archive is missing (a disk not
  mounted), another, or an older copy put back made a new archive, or committed into whatever stood there, with status 0. It now writes nothing, says
  which, and ends with status 2 (`arcmisrfs`, `arcrplrfs`, `cmtoldrfs`), as does the first pass of a `--watch`; over ssh too, where the
  refusal names this machine's own copy of the lost archive. `--new` and `--accept-older` go on when it is meant. **A script that deletes an
  archive and syncs it anew needs `--new` now.** Another machine's version, put there by a sync service, is gone on with, and said (`arcrplwrn`).
  Every other command that writes refuses an older copy put back at the path too, and one that reads it says so once (`cmtoldwrn`).
  `--status` lists every folder and how its archive stands. The memory is in `~/.local/state/stratazip`; `STRATAZIP_STATE` moves it, and
  `STRATAZIP_STATE=off` keeps none.
- **What was written is read.** A file rewritten at its old size and time (a VeraCrypt container, a file restored over itself) passed the
  quick check, in a running `--watch` too. A `--sync` and a watch now read every file whose change time has moved since the last pass on this
  machine, which no program can set. `--rehash` reads every file, for `--sync`, `--watch` (its first pass) and `-c --from`.
- **A tree turned to noise is not taken in unasked.** A sync that finds more than half of the archive's files changed at once (five at
  least), and most of those it looks at turned to noise, as files are that a program has encrypted, writes nothing and says so (`filchgrfs`,
  status 2); `--confirm-changes` when it is meant. `-n` now says when the run it plans would be refused, by this or by `--confirm-deletions`.
- **A signed archive says when it no longer is.** A command that writes into an archive that was signed, without `--sign-with`, says whose the
  signature was and how far it reaches, and ends with status 4 (`sgnmisomt`); a watch and a drive say it once.
- **`--watch` says what the system does not tell it**: folders past the number a user may watch (`wchlimwrn`), and a folder on a network
  or FUSE file system (`wchnetnte`). A pass every 10 minutes finds what was not reported.
- **A sync over ssh says that it keeps a whole copy of the far archive** on this machine, once, and where (`cchaddnte`); one that failed left the
  copy it had made behind.
- **Search finds a word in either Unicode form.** An accented word typed on a Mac and one typed elsewhere can be spelled in different bytes, and a
  search found only the files spelled as it was. Words are now indexed in their composed form, and an index an earlier version wrote is searched for
  both. **UTF-16 text with its mark** (a "Unicode" file from Windows) is indexed; `--index` on an older index takes those files in.
- **`--index` says what it leaves out**: the files that are not text, by name, and any text past its first 16 MiB (`srhprtnte`).
- **The guide's commands are run by CI**, every one, and what they print is held to the page (`tools/docrun.py`). The guide has a recipe for a server
  that no client can erase, and one for data as it was known at a time.
- **An archive given by a link**: `--compact`, `-c --to`, `-c --read-back`, `--repair` and `--salvage` replaced the link by a new file, and
  what it led to stayed old. They write the file it leads to. A link that leads nowhere, or in a circle, is refused, by `--sync` too, so
  a link to a disk that is not mounted no longer gets a new archive in the disk's place.
- **`--repair` and `--get` given the archive's own name as their output** deleted it or replaced it (also in 1.2.7, below, with six more
  faults of that kind): refused, `outsamrfs`.
- **`-v` names a torn tail**, as `--info` does: bytes a write cut short left past the last commit. The status is 0, as before: nothing
  committed is lost, and the next writer cuts them.
- **`--salvage` keeps `--no-owners`' word** where the archive was made or compacted with it, so later writers go on keeping owners out.
- **The drive keeps in memory what is dear to decode.** Its cache dropped the block read longest ago, whatever it was; a table at level 4 takes some
  thirty times as long to decode again as text. It weighs the two now. On a folder of tables, code, text and noise in equal parts, 500 random
  reads with room for a quarter of it took 57 s instead of 134, and with room for half, 400 took 10 s instead of 42. Code and text alone: no slower.
- **A memory budget is kept.** `--memory 300` at level 9 took about 700 MiB, and in a container with a memory limit the system stopped the
  program: it read the machine's free memory, not the container's. The limit is read now (cgroup versions 1 and 2), and where there is one, or
  `--memory` says one, levels 7 to 10 size their tables to it: a 6 MB text at level 9 is made in 176 MiB in a container of 400, 0.4% larger.
  The levels below take fewer threads. Without a budget the bytes are the same as before. Reading an archive made at level 9 elsewhere still takes
  what its blocks need, up to about 900 MiB.
- **The compaction summary names less where there is a lock.** It lists the most changed paths of the plain tree. A file moved into a folder that
  was then sealed was still listed under the name it had before. In an archive with a lock, only what the plain tree still holds is named.
- **A name that is not UTF-8 is kept.** Linux lets a name be any bytes; one in Latin-1, from an old disk or a Windows share, was left out and named
  since 1.2.1 (and left out without a word before). It goes in as its bytes now, through `-c`, `--sync`, the drive and the rest, and comes out as
  it was; listings show the bytes as `\xe9`. The first one put into an archive is said: StrataZip 1.2 refuses an archive that holds one, for it would
  write the name out as another. `--strict` refuses to put one in, and `--format 9` leaves them out, named. Archives and folders on the command line can have such names too.
- **`--search` prints a name as the other listings do**, control characters escaped: one could make the terminal show another.
- **An archive mended from another copy of it.** `--repair bad.stz mended.stz --with other.stz` takes what is damaged from a copy, a replica, the
  backup before it or one made since, given once or more. Only bytes the other archive proves by its own hashes are taken; the other may be
  damaged too, elsewhere. Of 3,000 pairs of small archives, both damaged at random in one to four places and one to three, 2,911 came back byte
  for byte, and the other 89 were said not to be whole. A newest commit whose own records are gone, or an
  archive cut short, reads as a write that was cut short; the copy gives its commits back, and `--repair`, `-v` and `--info` no longer say that
  nothing is lost there, for they can't know. With recovery records (`-r`) they do: a newest commit both of
  whose records were damaged was passed over, `-v` saying OK and `--repair` that it found nothing, in every release since 1.2.0; it comes back now, byte
  for byte. A command that cuts such bytes off before it writes says so. `--salvage --with` takes whole files by their SHA-256 from any archive that holds them.
- **Parity across shards.** `-c <dir> set.stz --shards 4 --parity 1` writes one more file than the four shards and the catalog, and
  what any one file of the set held can be made again from the rest: `--repair --in-place set.stz`. `--parity 2` survives two, and so
  on; the catalog may be lost besides. Damage counts block by block, so all the files may be damaged at once in different places.
  Syncing into a shard goes on as before, and the parity stays good for what it covered; `--reparity set.stz` covers what is new. `-v`
  of the catalog says how the set stands. The shards, the catalog and the parity files are ordinary archives to 1.2.
- **A lock for everything stays one.** After `--seal <archive> .`, opening every path in the archive one by one ended the lock's purpose, and the
  next new file went in clear without a word. Only `--unseal <archive> .` ends it now; it opens everything, and was refused before.
- **`-v --quick` of a catalog checks its shards.** It read the catalog alone, and said OK where shards were gone.
- **`--repair` of an archive that holds other archives** took their recovery records for its own and wrote a broken copy, in every release
  up to 1.2.7 (see 1.2.8). It takes none of them now, and ends 1 where damage is left that no recovery record reaches.
- **`--salvage` left out a commit both of whose records were damaged, and said "nothing lost"**, where commits followed it, in every release up to
  1.2.7 (see 1.2.8). It gives the commit's files back now, or names the commit.
- **`--repair --in-place`** mends an archive under its own name: a copy is mended, read back whole, and takes the name by one rename. The
  damaged one is kept beside it for 30 days (`--keep-damaged`). What cannot be mended whole is left as it was.
- **A sync can look after its archive.** `--verify-every 7d` with `--sync` or `--watch` checks every byte of the archive against its hashes when
  the last check is that old; `--auto-repair` mends what is found and goes on. Without it a sync at a terminal asks, once it has mended a copy
  and read it back; "always" is remembered on this machine, and a timer or a script is never asked. `--status` says when each archive was last found whole
  (`checked` and `damage` in its tables).
- **`--repair` said "no damage found" of a damaged recovery record**, where `-v` said NEEDS REPAIR and named `--repair`: a byte changed in the
  first of the two heads of a long file list's own recovery record (also in every 1.2 release). No file was at risk; it makes the record again now.
- **`-v --quick` on an archive that another program cuts shorter while it is read** (a sync service writing it in place, say) ended without a
  word. It says so, with status 1.
- **`--info` and `-v --quick` called a cell record a later version's.** Every archive this version compacts holds one of its own (the summary
  `--log` reads); `--info` names it as `cells` now, and `--info --json` as `cell_records`.
- **Smaller ones.** A sync into an indexed archive names both its commits, and `--log` marks the index's
  (`index_only` in its tables and JSON); a restore stopped by a full disk says how many files were
  written; `--umount` tells a file still open from a folder that is no mount; the drive's top folder has a
  time; a remote sync says when it sends commits an earlier one, cut off, could not.
- **Every message has a code, and the exit status follows it.** Scripts that read a status should look at
  these, which moved since 1.2.1:
  - **1 to 2**, refused before anything was written: an archive that is not there or is not one (`-d`,
    `-v`); an output that cannot be written (`-d`); an archive a later version must read; too little memory
    to decode; `--sums` of one stream; the refusals of `--seal`, `--unseal`, `--relock`, `--rotate`,
    `--restore` and `--expect-commit`; `--verify-sig` with a key of the wrong kind; another writer holding
    the archive; `--umount` and the mount commands' refusals; a shard or a reference one path or a
    compaction needs.
  - **2 to 1**, failed once begun: `--diff` and `--sums` on damage; a remote sync's broken connection;
    written but not signed under `--sign-with`; `--get` of a block whose reference is missing.
  - **To 4**, done but something omitted and named: a lock not open, in every reader (0); a member a later
    version must read (1); a file that cannot be read, in `-c` (it stopped the run); a file that changed
    while it was read; a catalog's missing shard (1); files a search could not reach (0, or 1 when nothing
    was found); a compaction that drops a signature (0).
  - **0 to 2**: `--list` of one stream; the options and numbers above. **0 to 1**: a full disk on standard
    output; `--repair` that leaves damage. **3 to 1**: a damaged journal no recovery record mends. **1 to
    3**: `-d` and `--get` of damage the records mend. **2 to 0**: `--watch` where inotify is used up, which
    now polls.
- **On a Mac**, a refusal the privacy settings could have made names them as the likely
  cause (a file locked by its flags is named as that), and what comes out of a downloaded
  archive carries its quarantine, as with Archive Utility.
- **`--salvage` after one damaged bit.** In an archive without `-r`, a wrong length in one record's header made every record before it "lost": of
  60 files, none came back, in every release since 1.2.0. A header is weighed by itself and by where it leads now, and made again from what stands
  around it; a block whose kind, size or CRC is damaged is read by the others; what a damaged block still gives counts for the files it holds
  whole; and a file is kept, as before, only where its own SHA-256 is right. An archive cut short (with `-r` too) gives back what came before the
  cut, where it gave nothing. Of 300 small archives damaged in 4,500 ways (a header's byte, a cut, a sector
  gone, bytes missing or put in), 1.2.7 lost 27,345 files and this version 12,995.
  An archive that holds others gives back its own files, not theirs, by `--salvage` and by `--repair`: past damage, a file list, a commit and a
  recovery record are taken only where the place they name shows that they are this archive's.
- **`--salvage` where a few bytes are missing from the middle, or were put in.** All that follows stands a little off from where the archive says it
  does, and next to nothing came back. The archive says how far: `--salvage` puts its own copy back in line first. Of 360 MB and 60 syncs with 99
  bytes gone, 1.2.7 gave back 30 of 12,060 files in nine minutes, and this version all of them in 13 seconds.
- **`--repair` of more damage than the parity mends spoiled the parity that was left.** In the copy it writes, it made the recovery record again over
  the bytes that were damaged still. That copy's parity said that they were right, and what the old parity could have told was gone from it. The
  record is left as it is there now. **If a repaired copy still fails `-v`, keep the original: it can hold more than the copy.**
- **A damaged recording could end StrataZip instead of being reported.** Where a block of a WAV's sound was damaged (it is coded as sound at levels 4
  and up), one number read from it as another could stop the program with an "unhandled exception", from `-d`, `-v` or `--salvage`: 15 times of 60
  where the whole block was overwritten. It is refused now like any other damaged block, and `--salvage` goes on to the rest.
- **`--repair` changes nothing in an archive with nothing wrong with it.** Where the sizes of a small archive fell one way (one in 549 tried), it took
  a recovery record for one that begins elsewhere, wrote over the file, and ended 0, in every release since 1.2.0. An archive whose own first
  bytes are gone is said to be damaged still.

## 1.2.7 (2026-12-26)

What a command writes no longer takes the place of what it still needs. Eight faults, three of them `--repair`'s; all are in every 1.2
release. The format is unchanged.

- **`--repair <archive> <archive>`, its own name as the output, deleted the archive.** The output was removed first, to make room, and then
  there was nothing left to copy: "cannot copy", status 2, and the archive gone. It is refused now, with the archive as it was, and so is any
  other name of the same file (a link to it, `./` before it, another spelling on a disk that takes two spellings for one). `--repair` never
  changes an archive: it writes a mended copy.
- **`--repair` over an older copy** removed that one before the new was made: with the disk full, or the archive's name mistyped, neither was
  left. The new copy is made beside it now and takes its place when whole.
- **`--repair` of a read-only archive** (mode `444`) said "cannot open" and left a copy that was not mended. It is mended, and the copy is
  read-only as the archive is.
- **`--get <archive> <path> <archive>`** put the one file in the archive's place, status 0, and everything else in it was lost. Refused now.
- **A sharded archive made again** (`-c <folder> <catalog> --shards <n>` over an older one) replaced its shards one by one: where the disk
  filled partway, the first shards were new, the rest old, and what the first had held was gone. All of it is made beside the old one now
  and takes its place when whole, which needs room for both.
- **`/dev/null`, as root.** An output that is a device or a pipe was replaced by an ordinary file, so `sudo stratazip -c <folder> /dev/null`
  took the machine's `/dev/null` away until the next start. `-c`, `-d` and `--get` write into it now; `--repair`, `--salvage` and `-c` with
  `--read-back`, `--index`, `--to`, `-p` or `--sign-with`, which read back what they wrote, refuse it.
- **A private archive (mode `600`) made readable by others.** `-c --read-back` over one gave it the usual permissions, and `--salvage` of one
  wrote such a copy. Both stay as private as the archive was.

## 1.2.6 (2026-12-26)

Three faults, two of them about sealed paths in an archive that folders sync `--two-way`. Both are in every 1.2 release. The format is
unchanged.

- **`--rotate`, then `--compact`.** Once two folders had synced a sealed path, giving its lock a new key left the archive refusing every
  compaction ("holds paths but has no way in left"), so the old key's copies could never be taken out of it. Nothing was lost, and syncing
  went on. It compacts now, archives already in that state too, and what each folder last agreed to goes on under the new key. **If you
  rotated a key because someone had the old one, compact the archive with this version.**
- **A file moved into a sealed folder, and a machine that had been away.** After the compaction, up to 1 MiB of the file's text as it was
  before the move could still be read in the archive without the key, kept for a merge with a folder that had not synced since. A
  compaction no longer keeps it, and takes out what an earlier one kept. The name the file had in clear stays in that folder's record
  until the folder syncs.
- **`--seal`, `--unseal`, `--index` and others given an archive that isn't there** left an empty file of that name behind.

## 1.2.5 (2026-12-25)

Seven faults, in a sync both ways, `--merge` and `-v --quick`. One came with 1.2.3; the others are in every 1.2 release. **A private folder could come back
readable, and an archive could be left holding a file with other files under it, which `-d` could not extract whole.** The format is
unchanged. If you use `--two-way` or `--merge`, please update.

- **What stays keeps its folders.** Where one synced folder deleted a private folder (mode `700`) and another put a file in it before the
  next sync, the file rightly stayed, but its folder could be made again with ordinary permissions, and the next sync carried those to
  every machine. `--merge` did the same. The folder keeps its own permissions now, whichever machine syncs first.
- **A file or a link put in a folder's place** in one synced folder, while something in that folder was added or changed in another: the
  archive was left with both, `-v` said OK, `-d` stopped partway, and one of the two could not sync again. Nothing was lost
  (`--get` read every file), but nothing said the way out. It is a conflict now, like any other: the folder stays, and the file or link is
  kept beside it, in both. Where only one side changed anything, the folder is simply replaced, in one sync rather than two.
- **A sealed path, and a machine that had been away** (since 1.2.3). Where a path was sealed (`--seal`) and the archive compacted before
  another machine's next sync, that machine no longer knew what it had agreed on for the path. A folder made private in the meantime was
  opened again by it, everywhere, and nothing said so; a file made private, or edited, came out as a conflict; a deleted one came back. What was
  agreed goes with the path into the lock now, where the compaction is given the lock's key or password: give it (`--key`, `-p`).
  Without it the private permissions still stand (next line), but a file deleted meanwhile can come back.
- **Two sets of permissions that meet.** Where two machines gave a folder different permissions between syncs, one was kept and nothing said
  so; the warning that names such a file names a folder too. Where nothing they agreed on is known (two folders made alike, then first
  synced), the one that lets fewer people in is kept, and a file alike but for its permissions is no longer called a conflict.
- **A read-only folder** (mode `555`) could not be synced to another machine at all: "cannot write beside", exit 2, each time. It is
  written whole now, and is read-only when the sync ends.
- **An archive that may not be written** (one a later version alone may change, or one whose journal is damaged), synced both ways:
  the archive's files were put in the folder first, and only then was it refused, with exit 2, which says that nothing was written. It is
  refused first now.
- **`-v --quick` after a write cut short** (by a power cut, say) could say FAIL of an archive in which nothing was lost, and which `-v`
  called OK. It says what `-v` says now. If a nightly `--quick` said FAIL and `-v` said OK, this was why.

**An archive an earlier 1.2 left with a file and other files under it** is set right by the next two-way sync with this version from each
machine: the folder comes back, with the permissions it has on a machine that still holds it, or private (`700`) where none does, and the
file is beside it, said once as a conflict (exit 1).

**To see whether a private folder was opened**: `--list <archive>` shows each folder's permissions, and `--list <archive> --at <commit>`
shows those it had. `chmod` it again, and the next sync carries that to the other machines.

## 1.2.4 (2026-12-25)

Three faults, each in every 1.2 release. **A sync both ways, or `--merge`, could drop a change of permissions, so a file made
private could become readable again. A damaged record could be taken for the archive's end, and files after it left out
without a word.** And a damaged length was believed too far. The format is unchanged. Please update.

- **A file's content and its permissions are settled each on its own.** Where one synced folder changed a file's permissions and
  another edited it before the next sync, a text was merged and the permissions were not: a file set to `600` in one
  folder was `644` again in both, and nothing said so. A file that is not text, or is over 1 MiB, was called a conflict, and the version left in
  place had the old permissions. `--merge` of two copies of an archive did the same. What one side alone changed
  now stands, the edit and the permissions both, and that is no conflict. Two different edits still are one (or are merged, where they are
  text); the file in place then has the permissions one side alone gave it. Where both changed them, and not to the same,
  the folder's (in `--merge`, the first copy's) are kept, and the other's are named in a warning.
- **An owner through `--merge`.** An owner changed in the second copy alone (by `chown` on a drive, or with its text edited in
  the first) was dropped, and the command still said that everything in the second copy was in the first. It comes across now, by the
  same rule, and that line says so where something was not kept.
- **A record taken for the archive's end.** Each record in an archive says its kind in one byte. If that byte was damaged to one
  particular value, the record was taken for the end, and what came after it was left out: a folder came back without some of its
  files, with the words "nothing is lost" (exit status 3), and a single large file came back cut short, which `-v` called OK. With
  another value, some of a folder's files were left out with status 0 (`-v` did say NEEDS REPAIR). `--repair` could leave them out too. It takes one value
  of the 255 a damaged byte can have, in one byte of a record, and no single flipped bit can do it. The end is now
  known by more than its kind; what the archive's recovery records can give back is read through them, and anything else is refused.
- **A damaged length, asked for in memory.** One changed byte in the length of an archive's first record made every command
  ask for up to 4 GB before it looked at the file's size, and in a recovery record's made `-v` do so. With less memory than
  that the command was stopped; with enough it went on, and its answer was right. The size is looked at first now.
- **A recovery record whose length was damaged to one particular value** hid the commits after it: they were whole, and the
  archive was read as it stood before them, called damaged. `--repair` did not bring them back, or wrote the wrong length as if it
  were right. The commits are read now, and `--repair` gives the archive back byte for byte.
- **`-v --quick` says what `-v` says** about a damaged record header in the journal. It could say FAIL where nothing was lost and
  `--repair` mends it; and, where a second byte elsewhere in the same commit was changed too, NEEDS REPAIR where a file was lost. If
  you check archives with `--quick` alone, check them once with `-v`.

**If an earlier 1.2 said NEEDS REPAIR of an archive**, run `-v` and `--repair` again with this one, on the archive as it was
before that repair if you still have it.

**To see whether a file's permissions were affected**: `--log <archive> <path>` names the commits that changed it since the last
compaction, and `--list <archive> --at <commit>` shows the permissions it had at each. `chmod` it again, and the next sync
carries that to the other folders.

## 1.2.3 (2026-12-24)

One fault, in every 1.2 release: **in an archive sealed whole, some new files were written in clear.** The
format is unchanged. If you use `-p`, `--to` or `--seal` with `--sync`, `--watch` or `--mount --rw`, please
update, and look at your archives as below.

- **A new path in an archive sealed whole** (`-c <folder> <archive> -p` or `--to`, or `--seal` of all there is)
  that was in no sealed folder, so a new file or folder at the top, went in clear, exit 0, and nothing said so:
  by `--sync` (one way, two ways, `--watch`, remote) with the lock open, and through `--mount --rw` with the
  lock open or not. On the drive so did a sealed file at the top saved the way most editors save (a new file renamed over the
  old), or removed and made again. Now, when nothing in the archive is in clear and one open lock holds
  everything, such a path is sealed under it, and the sync and the mount say so. When which lock is
  meant cannot be told (several, or one not open), it is refused. `--plain-ok` still has it in clear, and now
  works with `--mount --rw` too.
- **What goes in clear beside a lock is named.** A sync with the key into an archive partly sealed names the
  new paths it writes in clear; a writable mount of one says so once.
- **`--compact` after `--seal` left a trace.** In an archive a folder was synced with `--two-way`, the sync's
  records could keep a sealed file's name and up to 1 MiB of its text in clear after the compaction that drops
  the plain copy. A compaction with the lock open now takes them out, from archives compacted before too.
- `--unseal` on a mount works for a file at the top of an archive sealed whole.

**To see whether an archive was affected**, list it without the key: `--list <archive>`. All it shows is in
clear. To seal it: `--seal <archive> <path>... --lock <name> -p` (the lock `-c -p` makes is named `archive`;
`--locks <archive>` shows the names), then `--compact <archive> -p`, both with 1.2.3. Until the compaction the clear bytes
are still in the file, and they stay in every copy made before it, a backup for one.

**Not changed:** where only some paths are sealed, a new name outside the sealed folders is in clear, as it was:
also a sealed file outside them that is saved by a rename over it on the drive, and a sealed folder deleted and
made again, or renamed. Keep what must stay sealed inside a sealed folder (`--seal-dir`).

## 1.2.2 (2026-12-23)

Three fixes on 1.2.1. The format is unchanged. Two of them refuse, with status 2 and nothing written, what
1.2.1 accepted and did not do.

- **A password or key that would lock nothing is refused.** `--sync` and `--watch` given `-p`, `--pwfile`,
  `--key` or `--to` where the archive was not there yet made it **in clear**, exit 0, and said nothing; `-c
  --shards` with a password, and `-c` with `--key` alone, did the same. If you made an archive so,
  `--locks <archive>` says "no locks": seal what should be sealed (`--seal <archive>
  <path>... --lock <name> -p`) and `--compact` it, which drops the plain copies, or make it again with
  `-c <folder> <archive> -p`; a copy made before then is still in clear. A sync into an archive that is there is unchanged.
- **Two numbers a typo turned off.** `--expect-commit`, the check for a rolled-back archive, read `abc` or
  `9x` as 0 and passed; `-r 5%` was read as 0 and made no recovery records. A value that cannot be read
  is refused; `5%` is 5.
- **A full disk on standard output ended 0.** `-c`, `-d` and `--get` to `-`, and the listings, lost their bytes
  without a word when standard output was refused; the command now ends with status 1 and says so.

## 1.2.1 (2026-12-16)

Seven fixes on 1.2.0. The format is unchanged: 1.2.0 reads every archive 1.2.1 writes, and the
golden archives decode as before. Nothing else in behaviour changes.

- **What a walk cannot keep is said.** `-c`, `--sync` and `--watch` left out, without a word, a
  file or folder whose name is not valid UTF-8, a folder they could not open (mode 000, or 300),
  and the part of a tree deeper than the system's path limit; the run reported "0 left out" and
  exited 0. Each is now named on stderr (its bytes escaped, as `caf\xe9.txt`), counted, and
  the run ends with the new exit status **4**: done, but not whole. A folder refused after it
  was synced is left as the archive holds it, not deleted from it.
- **`--keygen` never writes over a key.** A second `--keygen` (or `--restore`) to a name whose
  `.key` or `.pub` exists replaced the key set, and with it every archive sealed only to the old
  key. It is refused, exit 2, with no option to force it.
- **A lock not opened is never success.** A tree sealed with `--to` or a password, opened with
  the wrong key or password, or none, gave "0 files" and exit 0. A key or password that opens
  none of an archive's locks is now refused by every command, exit 2, nothing written; with
  none, `-d` and `--get` name each lock they do not open, as `--locks` shows it, and end with
  status 4; `--list`, `-v`, `--sums`, `--search` and `--diff` name it and keep their status. An
  archive with no locks ignores a key, as before.
- **`--sign-with` signs what was written.** `-c`, and the `--sync` that makes an archive, signed
  nothing. They sign the archive they made, and a command given `--sign-with` that ends without a
  signature says so and exits 2. `-c` of a single file (one stream) with `--sign-with` is refused.
- **`--at` with a date alone is the day's end**, as the help says; it was the day's start.
- **A file that only grew** is synced as its new bytes from 1 KiB on, not only from
  `--patch-min` (1 MiB); below that it was coded whole at every sync. A log growing 1 KB a sync,
  300 syncs: an archive of 0.28 MB, where 1.2.0 made 4.67 MB. A day of one-minute candles a sync,
  139 days: 1.84 MB, where 1.2.0 made 2.93 MB.
- **`-n` never writes.** `--compact -n` compacted; it now prints the plan (the commits it would
  fold, the signatures that would go, the archive's size) and writes nothing. Every other
  command that writes and has no plan refuses `-n`, exit 2.

The README and the guide say what the quick check reads (size and modification time), and the
README's nightly backup signs every night.

## 1.2.0 (2026-12-03)

Writes format 11; reads formats 6 to 11 (`--format 9` still writes an archive 1.1 opens).
Every archive an earlier release wrote still decodes. An archive is no longer only written
once: it can be changed in place, mounted as a drive, locked, signed, synced and searched,
and it says plainly what state it is in. On the Silesia corpus, level 9 is 34.78 MB, 4.0%
under 1.1's level 9 and 11.1% under zpaq -m5; level 10 is 33.76 MB, 1.2% under 1.1's
extreme level and 13.7% under zpaq -m5. On enwik9, level 10 is 154,654,329 bytes, 2.0%
under 1.1's and 8.3% under zpaq -m5.

**An archive that changes in place:**

- **The journal.** `--sync` adds what changed as an entry ending in a commit (written twice);
  the archive's state is its last good commit. A crash leaves a torn tail that the next
  writer cuts; it never loses an acknowledged commit (checked by killing writers at random,
  1,000 times). `--compact` folds the journal back in. `--log` and `--at` open the history.
- **The drive.** `--mount` serves an archive as a folder (FUSE), read-only or with `--rw`,
  each fsync a commit, several fsyncs grouped. Owners, hard links, special files and
  open-but-deleted files behave as on ext4; pjdfstest passes.
- **Two-way sync and replicas.** `--two-way` keeps folders on several machines in step through
  one archive, merging text edits and keeping conflicts; `ssh://` archives work through a
  local cache; the archive remembers each folder it has met. A synced folder holds the
  user's files and nothing else.

**Damage, found and mended:**

- **Recovery records** (`-r <percent>`) are shaped against the loss of a whole sector: shards
  of at least 4 KiB and at least two parity shards per group, over the base and every journal
  entry. `--repair` rebuilds what they reach, to the byte, and mends scattered bit flips
  beyond the usual limit by decoding each byte column.
- **Without recovery records**, every record that many files hang from (a file list, a key, a
  group's record) carries a small parity record of its own, and the base's two copies of its
  properties mend each other. One damaged byte there costs nothing.
- **What the reader says.** `-v` reads damage the recovery records can mend through the mend,
  in memory, and says NEEDS REPAIR (exit 3, nothing lost) rather than FAIL; `-v --quick`
  checks every record, CRC, commit and signature without decoding a block. Damage nothing can
  mend is reported, and no command writes over it until it is repaired. `--salvage` keeps
  every file that can still be read, and says what was lost.

**The seal:**

- **Locks** keep files or whole folders sealed (names, metadata and data), opened by a
  password (Argon2id), a public key (X25519 together with ML-KEM-768) or both, with many ways
  in and `--rotate` for a new key. XChaCha20-Poly1305 for every record; `--pad` hides lengths.
- **Signatures** (Ed25519ph together with ML-DSA-65) say who vouches for an archive up to a
  byte; a busy drive signs on an interval. `--verify-sig` says how far they reach;
  `--expect-commit` refuses a rolled-back archive.
- Every primitive written from its standard and checked against the standards' published
  answers, NIST's ACVP vectors included. SECURITY.md says what the seal protects and what it
  does not; an outside review is asked for below.

**Compression:**

- **cm10**, the context-mixing coder of levels 7 to 10, with an instruction model for machine
  code, groups of blocks coded together, and a table coder for columns and fields.
- **Level 9's default** is 8 MiB blocks with a wider self-model; level 10's block is 256 MiB.
- **A folder compresses as well as its files**: blocks are cut where the kind of file changes,
  like files share blocks, near-copies are found tree-wide, and stored files go last.
- **References** (`--ref`): an archive coded after the files of another, for collections of
  similar archives; `--embed-refs` makes one stand alone.
- **Shard collections** (`-c --shards`): one tree in several archives behind a catalog, read
  and mounted as one.

**Finding things:** `--search` (a word index inside the archive), `--similar`, `--passages`
for a language model, `--get` of one file, `--sums` that `sha256sum -c` reads, `--diff`,
`--analyze` and `--info --json`.

**The format:** format 11 is written down in full in `docs/FORMAT.md`, with room to grow: the
archive's own properties, feature bits, a step-over range of record modes, and an extension
area in file lists. A reader of 1.2 opens the archives of later versions and says exactly
what, if anything, it cannot read. `lab/wlk.py`, written from that page alone, walks an
archive and gives the reader's verdicts.

**Platforms:** 64-bit ARM builds from source, and CI checks it on every change: it passes the
self-test there, decodes the reference archives to the same bytes, and an archive made on ARM
reads on x86 to the same bytes. Releases stay x86-64.

**Documentation:** `docs/GUIDE.md` walks through six jobs with their real output (data kept
small, a signed nightly backup, an archive as a drive with a locked folder, two machines in
step, search, and damage mended and salvaged). A manual page, written from `--help`, is
installed with the guide, `docs/FORMAT.md` and `SECURITY.md`.

**The benchmark:** `bench/run.sh` covers every public table: Silesia, the classic corpora, a
folder against its files and a folder of alike files, audio, enwik9, and files of your own.
paq8px, bsc, kanzi and 7-Zip's PPMd join the tools (`bench/tools.sh` builds the first three),
and `bench/pages.py` writes every figure on the pages from the results.

**Folders read by columns.** A folder of versions (releases, backups, snapshots, numbered
files) is now written a file's versions at a time instead of folder after folder, so each copy
sits beside the last. Eight zlib releases come out 32% smaller at level 1, 12% at level 5 and
1.6% at level 4, at no cost in time; a folder without such families is written as before.
Archives of every order read the same way, in every release since 1.2; `--format 9` keeps path
order.

**Damaged blocks refused sooner.** A block whose stored length claims more than its data can
hold is now refused as soon as the decoder runs out of data, not after decoding the whole claim:
a 15 KB archive that took minutes to reject takes under a second.

**The self-test** is in every build, in three tiers: `--test` (seconds), `--test=medium`
(minutes) and `--test=full` (about an hour, every check). Its test switches are honoured only
inside a self-test session, so nothing in a user's environment can change what is written.

**The seal has not been reviewed outside the project, and we ask for that.** Locks and
signatures are new in 1.2. `SECURITY.md` says what is claimed and what is not;
`docs/REVIEW.md` is written for a reviewer: what the seal is built from, the ten things we
would attack first, what is tested, and where each part is in the code. If you find something,
report it privately through the repository's Security tab; if you read it and find nothing, say
so too. Until a review is done, treat the seal as you would any new, unreviewed encryption.

**Coming later**, studied but not in 1.2 (each would be a new kind of record behind a must-read
bit, so 1.2 refuses an archive that uses it rather than misreading it): a built-in dictionary,
fields in structured text, a PPM model in the mix, a second mixing stage, and a small neural
model at the strongest level.

## 1.1.0 (2026-10-29)

Writes format 9; reads formats 6, 7, 8 and 9. Every archive an earlier release wrote
still decodes. On the Silesia corpus, level 9 is 36.23 MB, 12.3% under 1.0's level 9
and 7.4% under zpaq -m5, and smaller than zpaq -m5 on every one of the twelve files;
level 4 is 3.8% under 1.0's level 4, and decodes Silesia's two 16-bit pictures, which
held its speed down, about three times as fast. The extreme level, new,
is 34.16 MB, 12.7% under zpaq -m5.

New coders and methods:

- **cm9**, the context-mixing coder of levels 7 to 10: forty models where cm8 had thirty,
  among them a line and field model for tables, logs and source code (nci 21% smaller),
  sparse and indirect contexts, orders 5, 8 and 12, a word trigram, markup contexts and a
  long-match model; a fifth mixer weight set; and a learning rate that falls with use and
  brakes itself when its errors start to cancel.
- **The model choice in one pass**: what each model is worth is estimated from a single
  coding of two samples, in place of up to thirty trial codings.
- **Unused byte values ruled out**: a block's map of the byte values it uses makes the
  decisions those values settle certain, so they are not coded.
- **A picture coder for 16-bit greyscale images** (medical, scientific, raw sensor
  frames), with an analysis that finds a picture's width, byte order and header from the
  data: twelve predictors fused by their recent errors, CALIC's bias cancellation, and an
  adaptive Golomb coder. Against 1.0, Silesia's x-ray is 7% smaller at every level, and
  mr 17% smaller at level 9 and 28% at levels 4 and 6.
- **Groups**: blocks that resemble each other start from a model primed on all of them,
  and text shares one word dictionary, so blocks coded in parallel no longer start from
  nothing. `--get` still decodes only the group's primer and the member's blocks.
- **Deflate streams recompressed**: deflate data inside ZIP, JAR, ODF, DOCX, EPUB,
  gzip and PDF files is unwrapped and coded as what it holds, then made again bit for bit
  on extraction with a bundled copy of zlib 1.3.1 (so it is the same on every machine).
  Streams zlib cannot remake exactly are left as they are.
- **Data as dense as noise stored as it is** at levels 1 to 9 (zip, xz, 7z and other
  archives, encrypted data), found by its entropy, without spending time on a coder.
  JPEG keeps a little structure, so it is still coded, and comes out a little smaller
  than with every other tool tested; MP4 video is stored at levels 1 to 9. Storing JPEG by its signature
  comes later.

New on the command line:

- **`-l 10`, `-e`, `--extreme`**: the extreme level. 64 MiB blocks, the largest tables
  that fit in 75% of the free memory, and every model that helps at all. It decodes as
  slowly as it encodes and needs the same memory; with too little memory the decoder says
  so before it starts.
- **`-F`, `--compress-all`**: code data that would be stored as already compressed.
- **`--info <archive>`**: what an archive is made of (coders, models left out, pictures,
  groups, deflate streams, totals), read from the headers without decoding any data.
  With **`--json`**, the same as JSON, and for a directory archive every member with its
  kind, size, time and SHA-256.
- A report after compressing, on what the input was found to be and which coder took
  which share (`-q` to silence it).
- Threads at levels 7 to 10 are limited so the models fit in 75% of the free memory.

## 1.0.1 (2026-10-24)

- The `.deb` now installs on Ubuntu 26.04 as well as 24.04. Its Qt dependencies are
  declared by hand with both package names (`libqt6concurrent6t64 | libqt6concurrent6`),
  where 1.0.0 demanded the 24.04 name only.
- CI installs the built `.deb` in clean Ubuntu 24.04 and 26.04 containers and runs it,
  so a package that will not install cannot be released.

No change to the program or the format.

## 1.0.0 (2026-10-24)

First public release. Writes format 8; reads formats 6, 7 and 8.

- Per-block choice of coder, by trial: LZ77 with four rANS streams and derivative
  filters (levels 1 to 6), an optimal parse priced in bits (levels 5 and 6), context
  mixing with word, record and picture models (levels 7 to 9), a DNA coder, and a
  16-bit PCM audio coder.
- Directory archives: files, directories, symbolic links, permissions and times; each
  file's SHA-256; identical files stored once; incremental archives with `--from`;
  one member out with `--get`; `--list`.
- Reed-Solomon recovery records (`-r`) and `--repair`.
- Streaming from stdin to stdout; output written to a temporary file and renamed into
  place.
- A built-in self-test (`--test`) with known-answer archives for every format.
