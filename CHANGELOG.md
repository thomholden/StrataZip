# Changelog

All notable changes to StrataZip are recorded here. Versions follow
[semantic versioning](https://semver.org); the archive format has its own number, and
every format StrataZip has written stays readable by every later release.

## 1.2.13 (2027-01-01)

Two faults that 1.2.12 brought, and two older ones. The format is unchanged. **If you make archives with `-r`, please take this version in place of 1.2.12.**

- **With recovery records (`-r`), 1.2.12 could leave out the newest syncs for one damaged byte.** A sync writes its commit twice, and where one copy is damaged the other is read.
  1.2.12 also looked further on for the damaged one, in case bytes had been put in before it, and there it could find an echo. A recovery record's parity is a sum over the parts of what it
  covers, and where all of those but one are zeros, as in a small archive, that one stands in the parity to the byte, a commit and all. The journal was read on from there, in the middle of a
  later recovery record, and called damaged: `-d` gave the files as they were some syncs before and ended 3, and `--sync` refused to write. Nothing was lost by it, and `--repair` gave the
  archive back to the byte. One byte changed in a commit of a small archive did it in 46 of 16,276 tries; a few bytes gone, or put in, where the first backup ends could do it too. What stands
  in a parity is no longer taken for a place, and how far a recovery record reaches, and so where the copy behind it stands, is read from either of its ends. With this version one byte did it
  in none of 17,006 tries, and one or two damaged stretches of up to 200 bytes, in recovery records and single copies of commits, in none of 6,000.
- **Bytes put into a commit could cost the syncs after it.** Where they were more than half as long as all that stood before them, as in a small archive, 1.2.12 took what followed for an
  archive kept inside. `--salvage` left those syncs out, and `--repair` wrote a copy of the commit to where they could no longer be reached. Both keep them, as 1.2.11 did.
- **A newest commit damaged in both its copies was taken for a write cut short**, in every 1.2 release. The two stand side by side, or around a recovery record. A few damaged
  bytes across the border between the two broke the end of the one and the beginning of the other: `-d` gave the files as they were before that sync, said nothing and ended 0, and the
  next `--sync` cut the rest off. What is left of the one and what is left of the other are the whole commit, and it is read from both now: nothing is lost, `-v` says that the archive
  needs a repair, and `--repair` gives it back as it was. The same holds for an earlier commit, which had put every later one out of reach. Of 751 such wounds tried, 1.2.12
  read none whole, and this version every one. Where both copies are damaged in the same place, nothing can tell it from a write cut short; `-v` says so, as before.
- **An archive with a torn tail could bring up lines that are not StrataZip's** (`QFile::at: Cannot set file position …`): with 1.2.12 at about one cut in thirteen, before it in one
  narrow place. A number out of the torn bytes was taken for a place in the file, and gone to without asking whether the file reaches that far. What was read was right, and so was how it
  ended.

## 1.2.12 (2026-12-31)

Faults in what a damaged archive is taken for, and one after a power cut. Each is in every 1.2 release, but where it says otherwise. An archive that is whole was always
read right. Please update if you sync a folder: the first can cost syncs. The format is unchanged.

- **Bytes gone from the middle of an archive, or put in, could be taken for a write cut short.** Where such a gap lay near the beginning of what a sync had written, and
  without recovery records in other places too, that sync and every later one were taken for what a power cut leaves: `-v` said OK, with a note, `-d` gave the files as
  they were before that sync and ended 0, and the next `--sync` cut the rest off. Of 240 archives tried with such a gap, 1.2.11 called 104 whole. This version calls every
  one of them damaged, and no sync writes to it. `--salvage` gives the files back: with recovery records (`-r`) all of them, without them nearly all.
- **One damaged length in the first backup gave that backup for the whole archive.** `-d` wrote the files as they were before the first sync, said that nothing was lost
  and ended 3; `--get` could give a file as it was then, and end 0. What the damage hides is read from a second copy or the recovery records now, or the command says that
  it cannot read it and does not end well.
- **A power cut during a sync could leave an archive that no sync would write to again.** It takes a folder that holds another StrataZip archive: what the cut had left of
  that one's newest part has that one's syncs in it, and they were taken for the outer archive's own, out of reach behind damage. No `--repair` mends what is not damaged.
  Of 1,500 such cuts tried, 269 ended so. This version reads such an archive as the tree before that sync, and goes on from there. **If one of yours is stuck so, update
  and sync again.**
- **Files of an archive kept inside could come out as the outer one's**, under the same names with the wrong contents. It takes a copy of the archive that has gone on by
  itself, a laptop's, say, and was then put into the folder: the two have their first syncs in common, and the next one in each has the same number and follows the same
  one. Where the outer archive was damaged at its own later syncs, the copy's were taken for them. Of 720 such archives, each damaged in its own way, 1.2.11 gave wrong files
  by `--salvage` from 157, by `--repair` from 149 and by `-d` from 15; this version from none. 1.2.9, 1.2.10 and 1.2.11 had another way to it by `--salvage`, with any
  archive kept inside: bytes missing near the end of the first backup, and a last sync of the same number and length in both. **If you repaired or salvaged such an
  archive, do it again from the damaged one.**
- **`--salvage` keeps a file whose block has its kind damaged in a later sync too**, as it did in the first backup.
- **`--repair` said nothing of a damaged end record** where both copies of the first backup's digest were damaged as well, and `-v` of its copy then asked for a repair again. It
  says now that it is left. Where one of those copies is whole, it mends all of it.

## 1.2.11 (2026-12-30)

What 1.2.10 missed of the first fault it mended. It can cost files, so please update if you sync a folder. The format is unchanged.

- **1.2.10 left a case out, and said that it had not.** It said that everything a sync says of the folder is on the folder's disk before the archive says so. That held for
  every sync but the first one way, the one that makes the archive: it still did not wait for the folder's disk. Nor did `-c`, which 1.2.10 did not speak of. If the
  power went within half a minute or so of either, files made just before could be left empty in the folder, and the next `--sync` into that archive took that for your own
  doing. The archive kept the good versions, until a compaction. Both wait now. It takes longer only where files were made just before: two to three seconds more
  for 20,000 small ones, on a machine where `-c` of them takes 15; on another, a first sync of
  5,000 took 2.4 where it took 1.3; where they had been there a while, a quarter of a second. **If a machine lost its power soon after a
  first sync or a `-c`, look for empty files there**: `--get <archive> <path> <out> --at 0` gives a file back as it was when the archive was made.
- **With the archive on another machine, what a failing disk refused never got there.** Where the folder's disk refuses to take what was made there, the archive takes
  it all the same, 1.2.10 said; but a sync over ssh stopped at that, and sent nothing. It sends what it took now, then says what the disk refused, and does not end
  well. A first sync, one way, and `-c` say it too: they had not asked the disk.

## 1.2.10 (2026-12-30)

Five faults, in every 1.2 release; the first can cost files, so please update if you sync a folder. The format is unchanged.

- **A power cut soon after a sync could empty files on every machine.** A sync wrote what it had to into the folder, or read what was new there, and recorded
  that the folder holds it; but the folder's disk could still be up to half a minute from holding it. If the power went in between, the files were there and
  empty, or old, or not there; and the next sync took that for your own doing and passed it on. The archive's history kept the good versions, until a
  compaction. Now a file is whole on the disk before it has its name, and everything a sync says of the folder is on the folder's disk before the archive
  says so: what it wrote there, what was made there, copies, moves and deletions (all but one case, mended in 1.2.11). An everyday sync takes no longer; a first one, both ways,
  does, once. Into an empty folder, 5,000 files took 8.4 seconds where they took 0.5, on one machine, and 20,000 took 16 where they took 1.4, on another; out of a
  folder, 2.5 where they took 1.4. `--fsync` is how it always is now, and changes nothing. Where the folder's disk
  refuses to take what was made there, the archive takes it all the same, and the sync says so and does not end well. **If a machine lost its power soon after a sync,
  look for empty files there**: `--log` numbers the archive's commits, and
  `--get <archive> <path> <out> --at <commit>` gives back what one of them held.
- **A new archive could be gone after a power cut**, or on a USB stick pulled out within some seconds of the command's end: its bytes were on the disk and its name was not.
  The same for a repaired or salvaged one, a new key, and the last of the files extracted. A command that ends well means on the disk now, by name.
- **A database that syncs made its archive slower to open with every sync.** A large file changed in thousands of places each time, as a database or a disk
  image is, took time in proportion to the changes times the pieces it was already in, at every open: for a 32 MB file with 3,000 pages changed at each of
  four syncs, `--list` took 20 seconds. It takes 0.02 now. No archive has to be made again.
- **`--salvage` could give back fewer files than were there**, and said that something was lost: where a commit's first record and the first of its two commit
  records were both damaged; and where a damaged record looked like one of another kind, which could cost every file stored with it.

## 1.2.9 (2026-12-29)

Seven faults: one that could leave text in clear after a seal and five of `--salvage`, in every 1.2 release, and one that brought a deleted file back, since 1.2.6. The format
is unchanged.

- **An earlier draft of a sealed text could stay in the archive in clear.** It took folders synced both ways, a file moved into a folder and changed on the way, that
  folder then sealed and the archive compacted, while another folder had not synced since: the text it had last agreed on, under the old name, was kept for its next
  merge, readable without the key. An archive with a lock keeps no such text in clear now; if that folder changed the file too, both versions are kept instead of
  merged. **If you have sealed something in an archive that more than one folder syncs with, run `--compact` on it once with this version** (the key is not
  needed), and remember older copies of the archive.
- **A deleted file came back after `--rotate` and `--compact`.** A file sealed, then deleted by one folder, the lock given a new key and the archive compacted, all before
  another folder synced: that folder's copy went in again as a new file. The deletion holds now.
- **"Nothing lost" was said of an archive whose end is gone.** Where an archive had been cut short, or its newest commit overwritten, `--salvage` gave back
  what the last commit that reads holds, and did not say that anything stood after it. It says so now, with how many bytes and from where; and where the
  file ends inside a commit's own last record, that it was cut there.
- **A damaged list of files cost the whole commit it was in.** It costs the files it listed, and where it stood is said; what other lists in the same commit
  hold is kept. (A commit that sealed something is still left out whole where a list in it is damaged, and said: a file it sealed would come back in clear
  from the commit before.)
- **A record whose kind was damaged could be passed over in such a commit too.** The same rule holds for it.
- **Files of an archive kept in the archive could be given back as its own.** It took two damages at once: some of the kept archive's own first bytes, or of the
  records around them, and the outer one's end. The kept one's commits were then taken for the outer one's. Whose each record is, is told now by more than one thing: by where
  the blocks that hold it begin and end, by the length the file's last commit gives for itself, by where the base ends; and what all that leaves in doubt is left out, and said.
- **What was lost was not always said where a record's length was damaged and nothing else.** What the base's end record and the last commit say of how much there was is held
  against what was read, and where the end record does not read either, a record passed over is named.

Of 189 small archives that hold others, each damaged in 40 ways (7,560 in all), most of them at two places at once, 1.2.8 lost files without saying so 184 times, and once gave
a kept archive's files as the outer one's; this version did neither, kept more files 105 times, and fewer never. It is not proved: while it was being made, runs of as many still found a case or two.
**If 1.2.8 or an earlier version salvaged an archive that held other archives, look at what it gave you, or try again with this one.**

## 1.2.8 (2026-12-29)

Fifteen faults, all in every 1.2 release: what `--repair` and `--salvage` do when it matters, and damage that was there and not said. The format is
unchanged.

- **`--salvage` could lose a whole archive to one damaged bit, or to a cut.** The bit, in an archive made without `-r`: a record's header says how
  long it is; where the last block's length was wrong by a bit, every record before it was judged lost too: of 60 files, none came back. All 60 do
  now. The cut, in any: an archive whose copy did not finish, say, gave back nothing; now it gives what came before the cut. A damaged header is
  weighed by itself and by where it leads, and made again from what stands around it; a block whose kind, size or CRC is damaged is read by the
  others; a sync's files that were stored as they are, for they do not shrink, are no longer lost with the first of its records; and a file is
  kept, as before, only where its own SHA-256 is right. Of 300 small archives damaged in 4,500 ways (a header's byte, a cut, a sector
  gone, bytes missing or put in), 1.2.7 lost about twice as many files as this version. **If an earlier version salvaged less than you hoped from an archive you still
  have, try again with this one.**
- **`--salvage` gave back next to nothing where a few bytes were missing from the middle, or had been put in.** Everything after them then stands a
  little off from where the archive says it does. An archive says how far, though: `--salvage` puts its own copy back in line first, and goes on from
  there. Of an archive of 360 MB and 60 syncs with 99 bytes gone, 1.2.7 gave back 30 of 12,060 files, in nine minutes, and this version all of them, in
  13 seconds. Of 40 small ones, 48 of 360 files before and 252 now; with recovery records, which say to the byte where some were put in, 167 and 359.
- **`--salvage` left out a commit and said "nothing lost".** Where both records of a commit in the middle were damaged, its files were missing from what
  `--salvage` wrote, and nothing said so: 89 of 198 small archives lost files that way. The commit after it says where it stood; it is read now by
  what its own records say, and all 198 came back whole. One that cannot be read is named.
- **`--repair` of an archive that holds other archives wrote a broken copy.** An archive kept inside another keeps its own small recovery records,
  and `--repair` took those for the outer one's: it laid their bytes over good ones, said how many shards it had rebuilt, and the copy could not be
  read. Of 40 such archives, with nothing wrong with them, 18 came out broken. `-v --quick` called some of them damaged. The archive itself is never
  touched by `--repair`. **If a repaired copy did not read, repair the original again with this version.**
- **A damaged newest commit passed as whole.** A commit is written with two records that say it is one. Where both of the newest commit's were
  damaged, `-v` said OK, `--repair` said that it found no damage, and the next sync cut the commit off without a word. In an archive with
  recovery records (`-r`), `-v` and `-v --quick` say NEEDS REPAIR now, no command writes over it, and `--repair` gives the commit back, byte
  for byte. Without them such an end can't be told from a write cut short by a crash; `-v` and `--repair` say that it is there, and that it may
  be either. A signed archive always failed `-v` here. **`-v` with this version says whether an
  archive, or a copy of one, has such an end.**
- **`--repair` ended 0 where a file was lost.** Where no recovery record reaches the damage (an archive made without `-r`, say), it said "no
  damage found", though `-v` failed the archive. It reads every file now where damage is left: it ends 1 if one does not read, and says so if all do.
- **`--repair` said "no damage found" where `-v` asked for one**, for ever: a file list's recovery record whose first head was damaged, or
  both of its heads. It is made again now, over bytes that are proved first.
- **`--repair` of more damage than the parity mends spoiled the parity that was left.** In the copy it writes, it made the recovery record again over
  the bytes that were damaged still. That copy's parity said that they were right, and what the old parity could have told was gone from it. The
  record is left as it is there now. **If a repaired copy still fails `-v`, keep the original: it can hold more than the copy.**
- **A damaged recording could end StrataZip instead of being reported.** Where a block of a WAV's sound was damaged (it is coded as sound at levels 4
  and up), one number read from it as another could stop the program with an "unhandled exception", from `-d`, `-v` or `--salvage`: 15 times of 60
  where the whole block was overwritten. It is refused now like any other damaged block, and `--salvage` goes on to the rest.
- **`-v --quick` ended without a word** ("Bus error") when the archive was cut shorter while it was read, by a sync service writing it in
  place, for one. It says so now, status 1.
- **A deleted file's name stayed readable.** A file deleted from a folder, the folder then sealed and the archive compacted: a machine that had
  not synced `--two-way` since kept the file's name in clear in the archive, and so the sealed folder's. It goes under the lock now; compact
  the archive again with this version to take out one that is there.
- **A damaged archive that holds others gave their files for its own.** `--salvage` could read an inner archive's commits or file list as the
  outer one's, and give back none of its files, or the inner one's under names of its own. Where the damage took the end of a file list and the
  start of the block after it, `--repair` could lay the inner archive over the outer in its copy: with recovery records, in every one of 56
  tries. Past damage, a file list, a commit and a recovery record are taken now only where they are shown to be this archive's, by the place
  they name; what nothing shows to be is said, and left out.
- **`--repair` could write over good bytes in an archive with nothing wrong with it**, where its sizes fell one way: one in 549 small archives
  tried, one that held a single file of 16 bytes, for one. Its copy failed `-v`, and `--repair` had ended 0. The archive itself is never touched.
- **`--repair` of an archive whose first bytes are gone** could end 0 with a copy that no command takes for an archive. It says so, and ends 1.
- **An archive that a later version has added to was called damaged.** Where a commit held what 1.2 cannot read, the listings, `-v` and `--quick`
  spoke of data that does not add up or of a damaged journal; they say now that a later version wrote it, and can open it. `--salvage` gives back
  the files of the commits it can read; it lost every commit such a version had made.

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
