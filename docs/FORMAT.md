# The StrataZip format

StrataZip archives use the extension **`.stz`**. This page describes the container in full:
the header, every record, the properties, the feature bits, how a directory archive is laid
out, the journal that lets it grow, the seal (locks and signatures), and what a reader does
with each thing it does not know.
It is meant to be enough to write a reader that walks an archive, checks it and lists it
without the reference implementation. The coders' payloads (how a block's bytes are packed)
are defined by the reference implementation in [`src/stratazip.cpp`](../src/stratazip.cpp),
whose comments describe each one where it is written and read; a reader that does not decode
a coder can still walk, check and list every archive.

## The rules

- **All integers are little-endian.** Lengths and offsets are unsigned.
- **Times are nanoseconds since 1970-01-01 00:00 UTC**, signed 64-bit.
- **A path** is bytes: names joined by `/`, never absolute, no empty name, no `.` or `..`.
  UTF-8 is expected, and the properties say so; a reader must not assume it.
- **The limits:** 65,536 members in one segment; a path of at most 65,535 bytes; a block's
  length in 32 bits, a file's in 64; a block of at most the header's block size, or in format 11
  of at most 64 MiB if that is larger (a run of alike files, below).
- **Varints**, where used, are LEB128: 7 bits a byte, low bits first, the top bit set on every
  byte but the last.
- **Format 11 is final from StrataZip 1.2 on.** Nothing in it is changed or taken away. What a
  later version adds comes as cells, each with its rule, or as a new mode or bit (How format 11
  grows, below), never a format 12 for things a 1.2 can step over.

| Format | Magic | Written by | Adds |
|---|---|---|---|
| 6 | `HDZ6` | pre-release | LZ, context mixing (mode 2), recovery records |
| 7 | `HDZ7` | pre-release | directories, segments, cm7 (mode 4), DNA (mode 5) |
| 8 | `HDZ8` | StrataZip 1.0 | cm8 (mode 7), audio (mode 8) |
| 9 | `HDZ9` | StrataZip 1.1; 1.2 with `--format 9` | cm9 (mode 9), pictures (mode 10), groups (modes 11, 12), deflate streams (mode 13) |
| 10 | `HDZA` | pre-release (read only) | the first BWT coder (mode 14) |
| 11 | `HDZB` | StrataZip 1.2 | modes 15 to 27, the journal, locks, properties, feature bits, the attic |

StrataZip 1.2 writes format 11 at every level. `--format 9` writes format 9 at levels 1 to 3
for an archive that must be opened by StrataZip 1.1: it has no properties, takes no journal,
lock, sync or index, and is never changed to format 11 in place (`--compact` makes a new
archive of format 11).

## Header (10 bytes)

| Field | Size | |
|---|---|---|
| magic | 4 | `HDZB` (format 11); `HDZ6` to `HDZ9`, `HDZA` for the older |
| format | 1 | 11 (6 to 10 for the older; the magic's last character and this byte must agree) |
| block size | 4 | KiB, 64 to 1,048,576; the most raw data one block holds |
| flags | 1 | bit 0: recovery records follow their groups; bit 1: a directory archive; bits 4 to 7 (format 9 on): the largest context-mixing table the archive uses, as its size in bits less 16, so a reader knows the memory it needs before decoding. Bits 2 and 3 are 0 |

## Records

The header is followed by records, each:

| Field | Size | |
|---|---|---|
| raw length | 4 | bytes of data the record decodes to; 0 for a record that is not data |
| encoded length | 4 | bytes of payload that follow |
| mode | 1 | what the record is and how its payload is coded, below |
| CRC-32 | 4 | IEEE 802.3, zlib's polynomial. Of the decoded data when the raw length is not 0; of the payload as stored when it is 0. A sealed record (modes 21, 23) has raw length 0 and its CRC is of the sealed bytes; its true raw length is inside it (the seal, below) |
| payload | encoded length | |

So **every record frames itself**: a reader that knows nothing about a mode can still find
the next record, and can check the CRC of every record whose raw length is 0 without decoding
anything.

### Modes

| Mode | Raw length | Payload |
|---|---|---|
| 0 | data | stored: the data as it is |
| 1 | data | LZ77 with repeat offsets, four rANS streams, an optional derivative or x86 filter |
| 2 | data | context mixing, format 6 (read only) |
| 3 | 0 | a recovery record (below); not part of the data |
| 4 | data | context mixing, format 7 (cm7) |
| 5 | data | DNA: bases at two bits, both strands modelled; anything else escaped |
| 6 | header | a segment header, a file list (below): its first payload byte names the mode its remaining bytes are coded in (0 stored, or a data mode), the raw length is the list's |
| 7 | data | context mixing, format 8 (cm8) |
| 8 | data | 16-bit PCM audio |
| 9 | data | context mixing, format 9 (cm9) |
| 10 | data | a 16-bit greyscale picture |
| 11 | 0 | a cm9 model group's record (not part of the data) |
| 12 | data | a block of a cm9 model group |
| 13 | 0 | deflate streams unwrapped in the data that follows (not part of the data) |
| 14 | data | the BWT coder of format 10 (read only) |
| 15 | data | the BWT coder, second version (levels 5 and 6) |
| 16 | data | context mixing, format 11 (cm10, levels 7 to 10) |
| 17 | data | the table coder (delimited text, by columns) |
| 18 | data | the LZMA-class coder (level 4) |
| 19 | 0 | a cm10 model group's record, with its lane length |
| 20 | data | a block of a cm10 model group |
| 21 | 0 | a sealed segment's header (the seal, below) |
| 22 | 0 | a key record: one lock's ways in |
| 23 | 0 | a sealed record of any other kind |
| 24 | 0 | a signature record, after a commit or the base |
| 25 | 0 | a search segment (one record) |
| 26 | 0 | **the properties** (below) |
| 27 | header | **an attic segment's header** (below): a segment header whose members are the archive's |
| 28 | data | **a block coded after a reference's files**: version (1) · the files read first (count, 1, at least 1; each its SHA-256, 32) · how many of their last bytes, end to end, at most 4 MiB (varint) · the level (1) · the block. **Version 1** (levels 7 to 10): cm10's block, whose model read those bytes first without coding them. **Version 2** (levels 1 to 6): mode 1's LZ block, unfiltered, decoded with those bytes before it as its history, so that its matches may reach into them; its repeat offsets start as mode 1's do. The files come from the archives the properties name (tag 10), or from the archive's own attic (`.stz-ref/`, below); a reader without them refuses the block, naming the reference. **Version 3** (must-read bit 5; journal entries' plain files only): **a block coded after the archive's own earlier content.** version (1) · the coder (1: **1** mode 1's LZ block, as version 2's, at any level; **16** cm10's block, as version 1's, levels 7 to 10; any other is refused, naming it) · the files read first (count, 1, 1 to 16; each a varint *k*: *k* ≥ 1 is this block's file *k* versions back, *k* = 0 is followed by a SHA-256, 32, naming the earliest plain member before this one that holds that content) · how many of their last bytes, end to end, at most 4 MiB (varint) · the level (1) · the block. *This block's file* is the plain member whose bytes the block's first byte is (the earliest, where members share stored content); *its versions* are the plain files of its path with data before it in archive order, the base's and the journal's (never a sealed or an attic member). Each file read first gives its bytes up to the block's own end in its file. A reader decodes at most **64 versions** to read one file (the block's own included) and refuses a deeper chain, naming the limit. Any other version is refused |
| 0x40 | 0 | **a cell record** (1.3): cells, each with its rule (How format 11 grows, below); the first of the step-over range, so 1.2 steps over it |
| 0x41 to 0x5F | 0 | **the step-over range**: a later version's records (below) |
| 0x7E | 0 | a journal entry's commit (80 bytes, written twice) |
| 0x7F | 0 | the end record (16 bytes) |

Modes 14 and 15 to 27 are refused in an archive whose header says less than they need (14
needs format 10, the rest format 11). **A mode outside this table and outside the step-over
range is refused**: the reader says it does not know it.

Each data block is independent of the others, so blocks are compressed and decompressed in
parallel, and a damaged block does not affect the rest, with one exception: a block of a
model group (modes 12, 20) depends on its group's record (11, 19), which comes first. A cm10
group's blocks run in lanes: a block depends on the lane's blocks before it. A group never
crosses a segment.

### The end record (mode 0x7F)

Raw length 0, payload 16 bytes: the total length of the data (8), the CRC-32 of all of it (4),
the number of data blocks (4). Segment headers, recovery records, properties, group and
deflate records and step-over records are not counted. Every archive's base ends with one.
Its CRC is over the payload.

## The properties (mode 26): the archive's own page

In format 11 the **first record after the header is a properties record, and a second copy is
written just before the base's end record**, far from the first. Raw length 0, the payload
stored (never coded), its CRC over the payload, at most 65,536 bytes.

The payload is tagged fields: a tag (varint), a length (varint), then that many bytes. **A
reader steps over a tag it does not know**, and from 128 up obeys its rule (How format 11 grows,
below). The tags of 1.2:

| Tag | Length | |
|---|---|---|
| 1 | 1 | the level it was made at, 1 to 10 |
| 2 | 16 | the archive's id: random, kept through every compaction |
| 3 | 8 | its generation: the compactions since it was made |
| 4 | any | what wrote it, UTF-8 (`StrataZip 1.2.0`) |
| 5 | 24 | the three feature words (below): must-read, must-write, may-ignore, 8 bytes each |
| 6 | 1 | the recovery percentage, 0 to 100 |
| 7 | 8 | when it was made (kept through compaction) |
| 8 | 1 | how paths are encoded: 1, UTF-8 expected |
| 10 | any | the references: a count (up to 255), then for each its content fingerprint (32: SHA-256 of `hhhssscordatzipv11 tree\n` and, in path order, each file's `F`, path, 0, size (8) and SHA-256, each link's `L`, path, 0, target, 0, the same at any level and through compaction) and its name (varint length, UTF-8) |
| 11 | 1 | (1.3) **owners kept out**: 1, a writer records no owner (list tag 1, below) for what it writes, and gives none to what has none; 0, or no such field, it may. Written in the base by `--no-owners` when an archive is made or compacted, carried by 1.3's compactions, and set to 0 by an entry's amendment or a compaction with `--owners`. It says what was meant; members recorded with an owner before it keep theirs until a compaction. 1.2 does not know it: its drive records owners as before, and its compaction drops the field |
| 12 | any | (1.3) **what a sync leaves out** (`--exclude`): one byte, 1 where a list of it is in a lock's attic (`.stz-exc/`, below), else 0; then the list: a version (varint, 1), a count (varint), and each pattern's length (varint) and bytes (a glob as `--exclude` takes it: UTF-8, or a name's own bytes where it is not), in the order they were given. A writer keeps it to 32 KiB. Written in the base by `-c --exclude`; an entry's amendment holds the whole list afresh, so the last one read is the archive's. A sync, `--watch` and `--merge` keep to it; one that finds the byte 1 and can read no list, or a list of a version it does not know, writes nothing. The drive writes what matches it all the same, and says so. 1.2 does not know it: it leaves out only what it is told to each time, and its compaction drops the field |
| 9 | any | the record of use, in a journal entry's amendment only: a count, then for each data record read its segment and record numbers (in the order a reader meets them) and a temperature 0 to 65,535 (varints). No names, no times, no sealed segment. Optional: a reader may ignore it. |

The two copies are the same bytes. A reader takes the first copy whose CRC passes and whose fields
frame; with neither it warns, goes on, and works out what it can from the blocks (the level, for
instance). **What describes the archive never stands in the way of reading it.** A copy found
damaged means the archive needs a repair (nothing is lost): `--repair` writes the whole copy over the
damaged one (1.2), finding the second as the last properties record before the end record, or, when
a damaged length stops the walk, as the first one after the first copy. A journal entry's amendment
has one copy; with recovery records its group mends it.

**A journal entry may carry a properties record** (its first record) that amends the base's: a
field present replaces the one before. 1.2 writes one when an entry is the first to write
something a feature bit names, with the three feature words only, and when a drive mounted `--rw` commits after reading, with its record of use (tag 9; `--no-use-record` keeps none). 1.3 writes one with tag 11 as 0 for `--owners`. A compaction folds the journal in and starts the record again.

## The feature bits

Three 64-bit words in the properties, as the ext file systems have them:

- **must-read**: a reader that does not know a set bit refuses the archive, and names the bit;
- **must-write**: a reader that does not know a set bit may read, list and extract the
  archive, and must not append to it, compact it or repair it in place;
- **may-ignore**: a reader that does not know a set bit carries on. (1.2's compaction drops a
  may-ignore bit it does not know, as it drops what the bit names.)

A writer sets a bit when it first writes what the bit names. The bits of 1.2 and 1.3:

| Word | Bit | Name | What it names |
|---|---|---|---|
| must-read | 0 | journal | entries after the base's end record; a reader that stops at the end record shows an old tree |
| must-read | 1 | references | blocks may be coded after other archives' files (mode 28): a reader needs those archives |
| must-read | 2 | shard catalog | the tree is in other archives, its shards: the archive's own tree is empty and its attic member `.stz-shard/route` routes each path to a shard; a reader that does not route shows nothing |
| must-read | 3 | pending hashes | journal members of kind 4, patches whose result's SHA-256 is pending (the journal, below); a reader that does not know them would match a later patch against a hash that is not the file's |
| must-read | 4 | rules in cells | a must-read cell somewhere (How format 11 grows, below); 1.3 and later read on and refuse at the cell's scope, an older reader refuses the archive |
| must-read | 5 | history coded after itself | journal blocks may be coded after the archive's own earlier content (mode 28, version 3): a reader decodes earlier versions to read a later one. Written only in an archive whose commits are named (must-write bit 3: from the start in an archive 1.3 makes; in an older one after `--upgrade`), and only by an entry that holds such a block (a writer codes a file's blocks before the entry's properties: a file none of whose blocks is smaller so is coded alone, and gives no bit; development builds 1.2.90 set it when a file was planned, which costs only an older reader's refusal of that entry) |
| must-read | 6 | names as bytes | a member's path is not valid UTF-8 (RFC 3629: no overlong form, no surrogate), or one of its names begins with a byte order mark. The path is stored as its bytes, as every path is; the bit is there because StrataZip 1.2 would write such a name out as another. Set by the entry (or the base) that first holds one, gone after a compaction that holds none |
| must-write | 0 | locks | key records and sealed segments (modes 21 to 23); a writer that does not carry them loses them |
| must-write | 1 | attic | attic segments (mode 27) |
| must-write | 2 | search index | search segments (mode 25), kept current by every commit |
| must-write | 3 | commit records | commits named (writer, count) by their cell records and the writer table (Names and time, below); a writer that does not know them would add an unnamed commit, or fold names a later commit relies on. Set from the start in an archive 1.3 makes; in an older one only by `--upgrade` |
| may-ignore | 0 | owners | owners in the file lists' extension area |
| may-ignore | 1 | hard links | hard links in the file lists' extension area |
| may-ignore | 2 | special files | FIFOs, sockets and devices in the file lists' extension area |

**The route** (`.stz-shard/route`, an attic member, replaced whole when a shard is added): the line
`STZSHARD 1`, the count of shards on a line, then per shard a line of its archive id (32 hex digits,
or `-` for an archive with none), its content fingerprint when added (64 hex), the paths and bytes
routed to it when written (decimal), and its name (to the line's end; relative to the catalog's
folder, or absolute). Then per routed path, in path order: the shard's index (decimal, 0 up), a space,
its kind (`f` a file, `l` a link, `d` a folder with nothing under it), a space, the path, a 0 byte. A
shard is known by its id (kept through compaction), so its own writer may append to it; a path is
routed to one shard, the one added last when two hold it.

**The parity of a set** (attic room `.stz-prt/`; no bit of its own: a reader that does not know it reads everything it read
before). The catalog holds `list`; each parity file is an archive with an empty tree whose attic holds `list`, `sums`, `catalog`
and `data-<j>` (j from 1).

- `list`: the line `STZPARITY 1`; a line of the set's id (32 hex digits, new each time parity is made), the count n of shards, the
  count m of parity files and the block size (4,096 to 16 MiB; 1 MiB is written, 256 KiB when n + m is over 64), a space between;
  then per shard a line of its archive id (as in the route), the bytes of it that are covered (to the end of its last commit), the
  SHA-256 of its blocks' SHA-256 one after another (64 hex), how many compactions and how many commits it had, and its name; then
  per parity file a line of its name. n + m is at most 255.
- Row r is block r of every shard, a block that ends early filled with zeros. `data-<j>` is its rows one after another, each the
  sum over i of the shards' blocks times 1 / ((n + j - 1) XOR i), i from 0, in the field of the recovery records.
- `sums`: the first 8 bytes of each block's SHA-256, over the bytes it has (not the zeros): the first shard's in order, then the next
  shard's, then the parity files' rows.
- `catalog`: the catalog's bytes, with every bit turned, so that a search for records does not take the copy's for the file's own.

What is covered of a shard never changes while commits are added to it; a shard whose count of compactions differs is another
file and is left out until the parity is made again. A block counts as lost where its hash does not match, and a row gives back
as many blocks as there are parity files whose block of that row does match.

Every other bit is a later version's. Every reader of format 11 frames modes 21 to 27; the
bits say what an archive holds, and let a later version name what an older one lacks.

## How format 11 grows: cells

Everything a later version adds to format 11 is a **cell**: a tag, a length and a value (varints for
the tag and the length) in one of the tagged places below. The tag says what the cell is and, from
128 up, what a program that does not know it must do with it: its **rule**. So a reader or a writer
meets every unknown thing the same way, in every place, and the archive-wide feature bits are the
summary of the cells beneath them. Only what cannot be stepped over at all (a new coder, a new kind of
member or of patch) needs a mode or a bit of its own: the end of this chapter.

### The rule, in the tag

| Tag | Rule | A reader that does not know the tag | A writer that does not know it |
|---|---|---|---|
| below 128 | carry | steps over it | in a place it writes again whole (the properties, a sync record), copies it; in a file list, which it may cut differently, leaves it out |
| 128 + 4k | carry | steps over it | copies it unchanged into what it writes again, with its member |
| 128 + 4k + 1 | drop | steps over it | leaves it out of what it writes again (it describes that, and may then be stale) |
| 128 + 4k + 2 | keep-out | steps over it | refuses to write: to append, compact or salvage (a repair, which only gives bytes back, still mends it) |
| 128 + 4k + 3 | must-read | refuses at the cell's scope (below), naming the cell | refuses to write |

`k` is the **feature**: tags 128 + 4k to 128 + 4k + 3 are one feature under its four rules, and a
feature's rule is fixed when its number is given, as a version is. The rules are a ladder of how far a
cell's meaning reaches (itself; what it describes; the archive's writes; every read), so a container's
rule is the highest of its cells'. A tag from 128 takes two bytes as a varint.

A writer **leaves** what it does not write again: an append adds an entry after the last and changes
nothing before it, so every cell already written stands. A writer that **copies** records byte for byte
(a repair from parity or a twin, a compaction copying a segment still compressed) keeps every cell in
them, whatever its rule. Only what a writer **writes again** is sorted by the rules. And when a writer
removes what a cell describes (a file deleted, a commit folded into a new base), the cell goes with it.

### The places

| Place | Its cells | A must-read cell's scope |
|---|---|---|
| the properties (mode 26) | tagged fields, as before; below 128, 1.2's tags or carry | the archive |
| a file list's or a journal header's extension area | from tag 128, **member cells**: per member, its index (the gap from the last, from 0 for the first), the value's length and the value, all varints, so a writer that cuts the members into other segments carries each value with its member | the members it names |
| a sync record (`snc/rep/` in the attic) | tagged fields, as before | the sync of the folders it describes |
| a cell record (mode 0x40) | its whole payload is cells | the archive |
| an attic room | declared in the room register (below), with its rule and feature | the room: its feature stops, the tree reads |

**The cell record** (mode 0x40; raw length 0; its CRC over its payload) is a step-over record whose
payload is cells. In the base, after the first properties, it describes the archive, and a compaction
writes it again in the new base with its carry cells. As a journal entry's record it describes that
entry's commit, and a compaction, folding the commit into the new base, folds the record with it. A
cell record whose cells do not frame is damage. 1.2 steps over it as it steps over every record of the
range.

**The room register** (extension tag 4, in an attic segment's file list only): a count, then per room
its name (a varint length and the bytes, `.stz-xyz/`), its rule (0 to 3) and its feature (varints). A
room not in the register is carry, as 1.2 keeps every room. A compaction carries a carry room with its
entry in the register and leaves out a drop room; a keep-out or must-read room stops every writer, and
a must-read room stops its own feature in a reader while the tree reads.

### Refusal by scope, and must-read bit 4

A reader refuses a must-read cell it does not know at the smallest unit that holds it, and names it:
the members a list's cell names (the rest extract; those are omitted, each named, and the exit status is
4), a room or a sync record (that feature stops), or else the archive. A check of the bytes (`-v`)
still checks every byte of a refused member. **Must-read bit 4, "rules in cells"**, is set whenever the
archive holds a must-read cell anywhere, so a reader older than cells (1.2) refuses the archive and
names the bit, while 1.3 and later know the bit and refuse by scope. A keep-out feature also takes a
must-write bit of its own, so an older writer knows before it starts, and names it.

### What each writer does with a cell it does not know

| Writer | carry | drop | keep-out, must-read |
|---|---|---|---|
| an append (a sync, a mount writing, `--seal`, `--index`) | leaves every cell; a sync record it writes again keeps its carry cells | leaves every cell; a sync record it writes again loses its drop cells | refuses; a sync record's refuses only the sync of that folder and a compaction |
| a compaction | carried: the properties, the base's cell record, member cells, sync records, rooms | left out | refuses, the file unchanged |
| a repair (`--repair`) | every byte given back, every cell with it | the same | the same: a repair restores bytes and writes nothing new |
| `--from` | carries no cell of the base, whatever its rule: it makes a new archive from the folder, reusing the base's coded bytes only where they are what it would write | the same | the same |
| `--salvage` | carried: the archive's own cells and member cells (it writes the tree, so no sync record or room) | left out | the archive's own refuse the salvage; a member's leave that member out, named |

### Names and time: the cells 1.3 knows

1.3 writes cells of eight features of its own (tag 128 + 4 × feature + rule):

| Feature | Tag | Rule | Where | Value |
|---|---|---|---|---|
| 0 | 129 | drop | an entry's cell record | the **commit index**: the tree as it stood before the entry, and where its data lies (below) |
| 1 | 132 | carry | an entry's cell record; the base's | a commit's **name** when it is not the expected one: the writer's index and its count, two varints. In the base's cell record, the base's name |
| 2 | 136 | carry | an entry's cell record | the writer's **own clock** (8 bytes, ns since the epoch, little-endian) when the commit's recorded time had to be later (time rule 1, below) |
| 3 | 140 | carry | an entry's cell record | a **time from outside**: a varint kind (1 an author's time, 2 a committer's, as git keeps them) and 8 bytes of ns; shown, never what `--at` resolves by |
| 4 | 144 | carry | an entry's cell record | a writer's **arrival**: its index (a varint), its id (16 bytes) and its label (UTF-8, to the end) |
| 5 | 148 | carry | the base's cell record | the **compaction summary**: what the compactions folded, as counts (below) |
| 6 | 153 | drop | an entry's cell record | the **commit index, version 2**: feature 0's, with each live file's chains (below). An entry holds one of features 0 and 6, not both |
| 7 | 157 | drop | an entry's cell record, or a member cell in a sealed file list; the base's cell record | **what a commit says of itself**: a note, an author, an agent (below) |

**A commit's name** is a path: the archive (its id, tag 2 of the properties), the writer, and the
writer's own count, which never starts again. It is read as `writer:count`, the writer by its label
(`laptop:42`). Writer 0 is what wrote before the archive named its commits: the base of a new archive
is `0:0`, and every commit of an archive made by StrataZip 1.2 is `0:<its number>`. Each commit is
**expected** to be the writer before it, its count plus one (the first after the base: the base's
name, plus one); its name is written (feature 1) only when it is not. A writer's next count is one more
than the highest it has reached in the archive: in the writer table, in the base's name, in the
journal.

**The writer table.** A writer is 16 bytes of id (StrataZip takes them from SHA-256 over
`stratazip writer`, the machine's id, defined under the sync's members below, and the user's name) and a label (the host's name). One new to
the archive **arrives** as a cell of its first commit (feature 4), with the next free index (1 up). A
compaction consolidates the arrivals into the room **`.stz-wtr/`** of the new base's own attic
segment: a member `.stz-wtr/<index>` per writer (decimal), mode 0600, holding its id (16 bytes), the
highest count it had reached (a varint) and its label; the room registered (carry, feature 1). The new
base's cell record holds its name: the name of the last commit it folded. So no count is ever used
twice, and a compaction leaves no journal of its own for the names.

**The base's attic segment.** A base may hold attic segments (mode 27) after the tree's segments,
framed as the tree's are; every reader of format 11 frames them, and their data counts in the end
record's totals. 1.3 writes one there for `.stz-wtr/`; a journal entry's attic segment is as before.

**What a commit says of itself** (feature 7): one or more parts, each a varint kind, a varint length and that many
bytes of UTF-8. Kind 1 is a **note** (64 KiB at most), 2 the **author**, who answers for the commit, 3 the **agent**, the
software that made its changes for them (1 KiB each at most); a kind not known is stepped over. It is what the writer
was told, not something the archive proves. Where every member the entry writes is under a lock (none in clear), the
cell is not in the entry's cell record but on one member of each lock's sealed list, so it is read with the key alone; the
member only carries it, and it is the entry's. In the base's cell record it is said of the archive, by the command that
made it. The rule is drop: a compaction folds the commit, and what it said goes with it. An entry that holds the search
index alone says nothing.

**Time.** A commit's recorded time (the commit record's) obeys three rules:
1. it is the writer's clock, **never before the commit before it** (nor the base's time): a writer
   whose clock is behind records that time plus one nanosecond and keeps its own reading (feature 2).
   One behind by more than an hour says so once ("one of the clocks is wrong");
2. `--at <time>` reads the journal as a **prefix**: the commits before the first one recorded later
   than the time asked. A commit written by its writer's clock before that time but recorded after it
   (rule 1 dragged it) is named in a note;
3. times from outside (git's author and committer times) are kept in cells (feature 3), shown, and
   never resolved by `--at`.

### The commit index (features 0 and 6)

An archive that names its commits (must-write bit 3) holds, in the cell record of every 256th entry after
the first (the 257th, the 513th, ...), a cell of feature 6 (1.3; version 2, below) or of feature 0 (the
development builds 1.2.90; version 1): the index as it stood **before that entry**. A reader takes either;
1.2.90 knows feature 0 only, steps over feature 6 as a drop cell it does not know, and replays the whole
journal.
An opening may start from the newest one and replay only the entries from it on; it still **hashes every
entry**, as a walk always has, so what an opening proves is unchanged. It is a drop cell: derived from the
journal, rebuilt by whoever knows it, left out by any writer that rewrites what it describes (a compaction
leaves none), stepped over by 1.2 with its cell record. An archive with a lock (a key record anywhere in
its journal) has none written after the lock, and an opening never starts from one in it: a sealed tree is
never described in clear.

Its value, all varints unless said:
1. its version (1 in feature 0, 2 in feature 6); the entries it stands after (the entry it is in, counted from 0); the base's segment
   count (the base lays them out first);
2. the journal's segments it needs (every one a live member's or, in version 2, a history member's data lies
   in, and every search segment), in
   the archive's order, each: its header's place (from the base's end for the first, then from the one
   before), the header record's whole length, its data's length, one byte of flags (1 it holds deflate
   streams unwrapped, 2 a search segment, 4 the attic's), its records' count, and each record: its
   payload's place (from the end of the record before, or of the header), its raw and payload lengths,
   its CRC-32 (4 bytes, little-endian), its mode (1 byte), and its group record's number in the segment
   plus 1 (0 for none). A segment's number is the base's own for the base's, then the base's count plus
   its place in this list;
3. the live members, the tree's and the attic's (and in version 2 the history members, below), in the order
   the journal wrote them, each: its path front-coded on the one before (the bytes shared, the bytes that
   follow, those bytes); one byte, the kind (0 to 2) plus 8 (the same content as an earlier file), 16 (the
   attic's), 32 (owners known), and in version 2: 64 (a history member) and 128 (its place follows); with
   128, its **place** (a varint: the plain files of its path before it in archive order, the base's and the
   journal's, never a sealed or an attic member; for a plain file, its own place among its path's versions;
   written when it is not 0, never for the attic's). A history member then gives its size and where its data
   lies (as a file's, below), and nothing else. Any other member:
   its permission bits; its time (zigzag: 2n, or −2n−1 for negative n); a file's size and its SHA-256
   (32 bytes); a link's target (its length, its bytes); with owners, the user and group numbers, the
   user's and the group's names (each its length, its bytes); its hard-link group; its special kind
   (1 byte) and device number. Then, for a file that is not empty, where its data lies: 0, its segment's
   number and its offset in that segment's data; or its pieces' count and each piece: its place in the
   file, its length, its segment's number plus 1 (0 for zeros) and its offset;
4. the room register (rooms' count, then each: the name's length, the name, its rule, its feature);
5. three counts: attic segments, search segments, and records of the step-over range;
6. the properties records (amendments) and the step-over records of the entries before it, other than
   cell records with no cell but this one: their count, then each: its entry and its place. An opening
   reads them again, in order, as the replay would have.

**Version 2's history members** are what a read of the tree's files through history coded after itself
(mode 28, version 3) needs, and what the next version of each live path would be coded after: every
member a version-3 block of a live file names (the block's own file, where a later file only shares its
stored content, and each file the block reads first), and theirs in turn; and each live path's skip-delta
ancestry: its newest plain file (place *j* − 1, *j* being the path's plain files so far) and each place got
from it by clearing its lowest set bit in turn, which holds every version a later one can be coded after
(place *k* & (*k* − 1)) until the next index. They are in no tree. Version 2
is written from the whole replay (it reads the blocks' first bytes to find them), so its bytes are those the
whole replay gives. A reader that opened from it finds a version-3 block's files there by their places: a
path's places are known where the index's tree holds its file, the versions after the index's going on from
them; a path whose history members it carries while its file is not in the index's tree has places it
cannot know. A block it cannot resolve so (a version 1 index, such a path, a version not carried) sends the
reader to the whole replay, for that block's file; the bytes are the same.

Where a file's data lies is part of the index, so 1.3 fixes which copy a reference takes: a journal member
that refers to earlier content (by its SHA-256) takes the data of the **earliest member still live** with
that content, and only when none is live, the first file ever stored with it. An index lists live members
only, so an opening from it finds the same copy the whole replay does. A writer that opened from an index
knows live content only, and stores again content no live file holds; a reference to content it does not
know sends the reader back to the whole replay. 1.2 takes the first copy ever; the bytes are the same.

A member with a later version's cells, a file whose content is still pending (its result not yet
hashed), a tree of more than 65,536 members, or a lock: no commit index. A reader checks every number in
it against the file and against itself (places inside the file, records inside their segments, data
inside their segments, a file's pieces covering it once, paths safe and each once, the entries named
before it); one that does not hold, or an entry after it that does not apply to the tree it gives, and
the reader replays the whole journal instead. `-v` replays the whole journal and checks that every commit
index is, byte for byte, the index the entries before it give, in its own version (the encoding is
canonical: the same journal gives the same bytes).

### The compaction summary (feature 5)

A compaction folds its commits; their names, clocks and outside times go with them. An archive that names
its commits (must-write bit 3) gets, in the new base's cell record, one cell of feature 5 that says what
was folded, built from what the compaction's replay measured: counts, never prose. The next compaction
merges its own span into it, so the base always holds one summary of everything folded before it. A
compaction that folds no commit carries the summary as it was. It is a carry cell: a writer that does not
know it copies it.

Its value, all varints unless said, in this order:
1. its version, 1; the commits folded (every compaction's) and those the latest compaction folded; the
   compactions merged; the first commit folded and the last, each by name (writer, count); their times
   (8 bytes each, ns since the epoch, little-endian);
2. the plain tree's paths added, changed and deleted; the plain attic's members written (never a
   lock's; builds of `main` before 23 December 2026 counted an open lock's too); the folded entries'
   bytes as stored; the bytes written into files (raw); the folded commits that carried cells of their
   own (a name, a clock, outside times); the folded commits that held sealed data (a lock's segments or
   key records) and those bytes;
3. the writers: their count (at most 16), each its index and its commits; the other writers' commits;
4. the paths: their count (at most 24), each a path or a folder (its length, its UTF-8 bytes; a folder
   ends with `/`), its changes, its bytes (each folded entry's bytes, less its sealed data's, shared among
   the entry's written files by raw size), and its changes in the latest compaction; then the other
   paths' three counts;
5. folders changed in the same commit (a folder is a path's first two levels, `/` for a file at the
   root; a commit changing more than 32 folders adds none): their count (at most 8), each two folders
   (length and bytes each) and the commits.

Nothing else follows; a value that does not frame exactly, or whose numbers disagree (the latest span
larger than the whole, the first time after the last), is refused whole: shown as not framing, and not
merged by the next compaction, which writes a new one from its own span and says so.

**Merging.** The totals add. The writers and the paths are put together key by key (a path under a folder
the summary already lists counts toward the folder), and every path's latest-compaction count starts
again at the new span's. Over 96 keys, the deepest level is folded into its parent folders until no more
than 96 remain; then the 24 with the most changes are kept, ties by bytes, and the rest are counted in
the other. So every total is exact, and a listed count is exact when its key was listed in every summary
merged (otherwise a lower bound); what a list leaves out is in the other, so the lists and the other add
up to the totals. Pairs add the same way, the 8 with the most commits kept.

**Sealed data is one figure.** No path, name or count from inside a lock enters a summary: an open lock's
tree and its attic are counted only as being there, and its bytes by its segments and key records, whether
the lock is open to the compaction or not, so the same archive gives the same summary either way. A path a commit with
sealed data deleted from the plain tree (where `--seal` took a plain copy) is counted in the totals and
the other but never listed, and no listed key or pair names it or a folder holding it. And in an archive with
a lock, nothing is listed that its plain tree no longer holds: a file moved into a folder that was then sealed had
another name before, and no tombstone ties that name to the seal. Its changes count in the other.

**Renderings.** The line `--log` shows first and `--info` shows (at most 384 characters) and `--log
--json`'s `summary` object are made afresh from the counts: the span and its writers; the most changed
paths; *rising* (changed in the latest compaction at least half again its share of the whole, twice at
least) and *cooling* (changed four times or more before, not in the latest compaction), both only once
two compactions are merged; folders changed together; the sealed figure.

### Numbers kept

- **For tests, never assigned:** bit 40 of each feature word; tag 99 in the extension areas (below 128:
  carry); tag 200 in the properties (feature 18, carry); modes 0x41 and 0x60; **feature 63** (tags 380
  to 383), which StrataZip's self-test writes in every place under every rule, and the room `.stz-tst/`,
  which it registers. The self-test writes archives "from the future" with all of them, to prove that
  readers and writers handle what they do not know as this page says.
- **Features 0 to 7** are 1.3's: the commit index (versions 1 and 2), Names and time, the compaction
  summary, and what a commit says of itself (above).

### A step-over record that is not a cell record

Modes 0x41 to 0x5F are a later version's records with no cells: raw length 0, the CRC over the
payload. A reader skips one, still checking its CRC; it is inside a commit's SHA-256 and under the
recovery records, so a repair mends it as any record. It is not part of the data and not counted in
the end record. A compaction does not carry one it does not know. 1.2 and 1.3 use none.

### Beyond cells

A new coder, a new kind of member or of patch, or anything else a reader cannot step over, is a new
mode or kind with a must-read bit; anything every writer must keep, a must-write bit. A writer sets a
bit when it first writes what the bit names, and **turns on a new must-read or must-write bit in an
archive it did not create only when the user says so** (or uses an option that needs it, which says
once what it costs older versions).

## Recovery records (mode 3)

With `-r <percent>`, the archive is cut into groups of up to 16 MiB. Each group is cut into K
equal shards of at least 4,096 bytes (K = length / 4,096 rounded down, at least 1 and at most 200;
the shard size ceil(length / K); the last shard padded with zeros), and M parity shards
(M = ceil(K × percent / 100), **at least 2**, K + M at most 255) are computed over GF(256)
(polynomial 0x11D) with a Cauchy matrix (the coefficient of data shard i in parity shard j is
1 / ((K + j) XOR i)), so that any M lost shards of a group can be rebuilt from the others. The
shape is chosen against the loss of a sector: a lost 4,096-byte sector meets two shards at most,
and two parity shards rebuild them, whatever the percentage (1.2; 1.1 wrote shards of up to 4,096
bytes and M from the percentage alone, at least 1, which a reader takes from the head as any). A
group ends where its recovery record begins, and the record lies inside the next group, so it is
protected in turn. The base's first group begins at the archive's start; an entry's first group
begins at the last recovery record before it (the base's last, or the entry before's last), so that
record, the commit's second copy and the signature area before the entry are covered too. Only the
journal's last recovery record, the last commit's second copy and what follows them lie in no group. Its payload carries
its **head twice**, at its start and again at its end (which outweighs a record length that would leave the second out):

| Field | Size | |
|---|---|---|
| magic | 4 | `HDRR` |
| start | 8 | the group's offset in the archive |
| length | 8 | the group's length; start + length is this record's own offset (but for a heavy record's, below) |
| K, M | 1 + 1 | |
| shard size | 4 | |
| CRCs | 4 × (K + M) | of every shard, data then parity |
| CRC | 4 | of every field above, so the head is known by its own contents |
| parity | M × shard size | |
| the head again | 30 + 4 × (K + M) | the first six fields, byte for byte |

**A record's group is what its head declares** (start and length), never where the record sits;
a head whose own CRC passes is believed. A head at the record's end has its record begin
M × shard size + 30 + 4 × (K + M) + 13 bytes before it, so a burst over a record's header and
first head leaves it readable by its last. A shard is known lost because its CRC no longer
matches. Ordinary decoding skips recovery records. `--repair` rebuilds lost shards, then makes
every recovery record again from the group its head names and the shape it records, so a repair
of an undamaged archive returns it byte for byte.

A journal entry's records are covered by recovery records of their own; with recovery records,
**an entry's commit record's first copy closes its last group** and its second copy follows that
group's recovery record (the journal, below).

**A closing entry** (1.2, format 11). With recovery records, a small entry may leave its group open
for the next entries to extend (spread on budget: 1.2 closes it once it holds two sectors of parity
at the archive's percentage, 81,920 bytes at `-r 10`). 1.2 spreads only on the drive, whose writes
are many and small; every other command closes its entry's group, so an archive it leaves has no
group open. So that nothing written rests uncovered, a writer
going quiet (the drive after 5 seconds with no write, and at unmount) writes an entry with **nothing
before its commit**: the commit's entry length is 0, its SHA-256 that of no bytes, its counts those of
the commit before, and its first copy closes the open group as any entry's does. A reader takes a
commit at the very start of an entry as such an entry only when its length is 0; any other commit
there is not one. `--log` names it "the closing recovery record".

**The heavy records are under parity in every archive** (1.2, format 11). Without `-r`, each record
that many files hang from gets a recovery record of its own whose group is that one record (its
header and payload): a segment's or journal entry's file list (mode 6), an attic header (27), a
sealed segment's header (21), a key record (22) and a group's record (11, 19). Its shards are of
at least 4,096 bytes (K = length / 4,096 rounded down, at least 1, at most 200), so a lost sector meets two
at most, and M is 1 for a record of one shard; otherwise at least 2 (a lost
sector of 4,096 that does not meet the shards' edges can take two), and for a file list or a key
ceil(K / 8) if that is more. It is written at the far end of what the record serves, never beside
it: the base's records at the end of their segment (before the next segment's header; the last
segment's after the properties' second copy, just before the end record), an entry's before its commit. So such a record's
group does not end where it begins: a reader places it by its two heads, which are the same bytes
one parity and one head apart, and takes its group from its head as always. A reader that meets a
damaged file list or group record reads it from its recovery record and says so, as it does a
commit read from its second copy; `--repair` rebuilds it in place and `--salvage` reads through it.
With `-r` none is written: the groups already cover these records. `--info` says "file lists
under parity". An entry smaller than a sector cannot outlast the loss of that sector, with or
without `-r`: its list and its parity lie within it.

**The code, stated for another implementation** (1.2). The parity is a generalised Reed–Solomon code:
give shard x (data 0 to K − 1, parity K to K + M − 1) the point a_x = x XOR 255 (never zero, as K + M is at
most 255) and the multiplier v_x = 1 / prod_j (x XOR (K + j)) for a data shard, v_{K+j} = 1 / prod_{j' ≠ j}
((K + j) XOR (K + j')) for a parity shard (products over j, j' from 0 to M − 1, in GF(256) with 0x11D). Then for
every byte column c of a group (byte i of every shard) the M sums S_k = Σ_x v_x c_x a_x^k, k from 0 to M − 1, are
zero. So a reader may, beyond rebuilding any M lost shards, decode a column for errors at shards it does not know,
up to M/2 of them, among the shards whose CRCs failed, taking a shard back only when its CRC then passes. 1.2's
`--repair` does so when more shards fail than there is parity, and mends a head whose two copies are both damaged
from the bytes where they differ. `tools/rsc.py` holds the points, the multipliers and a decoder to check against;
`tools/wlk.py --sums` checks a group's sums.

**The size of a group and of its shards is the writer's choice.** A reader takes both from the
record's head. 1.2 writes groups of up to 16 MiB and K + M at most 255; a later writer may write
other sizes (longer groups for a medium that loses long stretches) with no change of format, and
`--repair` says so when a group is larger than it can work.

**The base's digest** follows the base (its end record and the recovery record after it): a
signature record with no signatures (the seal, below), twice, side by side, whose SHA-256 is that of
every byte of the file before it. It makes a changed byte that no decoder reads (a recovery record's,
a property's second copy) visible; `-v` checks it. It is written by every command that makes a base,
in format 11 (not with `--format 9`), stream archives included; 118 bytes.

## Directory archives

When flag bit 1 is set, the base holds a tree as a sequence of **segments**, after the first
properties record:

1. a **segment header** (mode 6), the file list of the members whose data follows;
2. the data blocks of the segment's files, end to end.

No block crosses a segment boundary. A block may be shorter than the block size anywhere in a
segment, not only at its end: StrataZip 1.2 ends a block where the kind of file changes (text,
a picture, a table, data already compressed...) and at both ends of a file with a coder of its
own, so each such file is analysed and coded from its first byte. Files that resemble each other
share blocks, and at levels 7 to 10 a run of them may be one block of up to 64 MiB, larger than
the header's block size (format 11 allows a block that long at any level). A reader takes each
block's length from its record and checks only that a segment's blocks add up to its files' data.
Segments are cut where the same cut will fall again the
next time the tree is archived, so `--from` and compaction copy a segment whose files have not
changed still compressed. `--list` reads only the segment headers, and a read decodes only the
blocks that hold what it wants.

### The file list

Coded as its record's first byte says (in 1.2, by level 4's coder at levels 4 to 10, by the
level's own at 1 to 3, and stored when coding makes it no smaller); decoded:

| Field | Size | |
|---|---|---|
| magic | 4 | `HDSG` |
| count | 4 | n, 1 to 65,536 |
| kinds | n | 0 a file, 1 a directory, 2 a symbolic link |
| refs | n | 1: a file with the same content as an earlier one (found by its SHA-256), whose data is not repeated; else 0 |
| paths | 4n | per member: the bytes it shares with the path before it (2), and the length of the rest (2) |
| rests | | the rests, end to end |
| modes | 4n | permission bits |
| times | 8n | modification times |
| files | 40 per file | per file, in order: its size (8) and SHA-256 (32) |
| links | | per link, in order: its target's length (2) and target |
| **extension area** | | a varint length, then tagged fields (below) |

**A segment's members may be in any order**, and a reader must not rely on one: the order of
the list is the order of the data. StrataZip 1.2 writes a segment in path order, except that
files it will store as they are (already compressed) go after the others, so the files between
them are coded together; its index, `--list` and extraction take members as the list gives them.
A file stored once for two paths (refs) comes after the first path's data. A later member for the
same path (in the journal) wins.

**The extension area** (format 11) is a varint length L, then L bytes of tagged fields: a tag
(varint), a length (varint), a value. A list with nothing extra has L = 0, one byte. **An
unknown tag is stepped over**, and so is anything after the area. A list written before the
area existed ends at its last column; a reader takes that as an empty area. Tags from 128 are
member cells, with their rules (How format 11 grows, above). The tags below 128:

- **1, owners.** A table of names: a count (varint), then each name as a length (varint) and
  its bytes. Then per member, in order: a varint 0 when its owner is not known; else its user
  name's place in the table plus 2 (1: no name), its group name's place plus 1 (0: no name),
  its uid and its gid, all varints.
- **2, hard links.** A count (varint), then per linked member: the gap from the previous
  linked member's index (varint; from 0 for the first) and its group's id (8 bytes, never 0).
  Members with one id are one file; each is a file and carries the content's size and SHA-256.
- **3, special files.** A count (varint), then per special member: the gap from the previous
  one's index (varint; from 0 for the first, never 0 after it), what it is (varint: 1 a FIFO,
  2 a socket, 3 a character device, 4 a block device) and, for a device, its number (varint,
  st_rdev). Each is an empty file in the columns (size 0, the SHA-256 of nothing), so a reader
  that does not know the tag has an empty file in its place. A member with this tag and a size
  is an error.
- **4, rooms** (1.3; in an attic segment's list only). The room register (How format 11 grows,
  above): a count (varint), then per room its name (a varint length and the bytes), its rule and
  its feature (varints).

Hard links are given back to whoever extracts (1.3; before it only with `--same-owner` or as
root): members with one group's id that are the same still, in bytes, mode and time, become one
file. Owners are given back only when asked (`--same-owner`), or as root: a user
name is looked up first, its number used when the machine has no such name. Two owners are the
same by that rule: by name where both have one, whatever their numbers, else by number. A one-way
sync (1.3) writes a member again, its content named by its SHA-256 and no data with it, when its
owner alone is another, or was not known, or its hard links are others than the archive has. A
special file is made where its empty file was extracted; a device only as root (otherwise it is
left out, named and counted; before 1.3 the empty file stayed).

### The attic (mode 27)

A segment whose header is mode 27 is an **attic segment**: its file list and data are as a
segment's, and its members are the archive's own, not the tree's. They are kept through every
compaction and repair, and they are in no listing, extraction, mount or search, nor in a
commit's counts. `--info` shows them. In a journal entry an attic segment is a journal header
(below) with mode 27, its members applied to the attic's own tree; inside a lock it is sealed
as the lock's other segments are, its inner mode 27. StrataZip 1.2 keeps each synced folder's
record there (a replica: what it last agreed to, by commit).

**Its rooms.** The attic's members are named by the feature that keeps them, each under a folder
of its own, a room:

| Room | Kept by | Holds |
|---|---|---|
| `snc/` | `--sync` | each replica's record, and the texts a merge needs (below) |
| `.stz-ref/` | `--embed-refs` | the files of a reference that the archive's blocks read (mode 28), each as `.stz-ref/<its SHA-256 in lower-case hex>`, mode 0600. A reader decoding a mode 28 block finds such a file here, by its content, when no reference archive is given |
| `.stz-shard/` | a shard catalog | `.stz-shard/route` (the feature bits, above) |
| `.stz-wtr/` | the writer table (1.3) | `.stz-wtr/<index>`: a writer's id, the highest count it had reached and its label, written by a compaction into the base (Names and time, above) |
| `.stz-clm/` | a lock (1.3) | `.stz-clm/<lock id in hex>`, in that lock's own attic, sealed under it: what the lock is for (What a lock is for, below) |
| `.stz-exc/` | a lock (1.3) | `.stz-exc/<lock id in hex>`, in that lock's own attic, sealed under it: what a sync leaves out, the list as in the properties' field 12, where everything in the archive is under a lock. Field 12 then says only that there is one, its own list empty. `--seal .` moves it there and `--rotate` takes it to the new lock |
| `.stz-tst/` | StrataZip's self-test only | a room "from the future", registered under each rule in turn; never in an archive a user makes |

A later version adds rooms of its own, each named `.stz-` and three letters, lists it here, and
declares it in the room register with its rule and feature. A room holds what the archive keeps for
itself and cannot rebuild from the rest of it, and outlives one commit; derived data (an index, a
checkpoint) is a cell, never a room.

#### The sync's members of the attic

A folder synced two ways is a **replica**, named by 16 bytes: the first 16 bytes of the SHA-256
of `stratazip replica` and a zero byte, the archive's id (properties tag 2), then either
`name:` and the name the user chose, or the machine's id, a zero byte and the folder's canonical
path. **The machine's id** is its text, as the system keeps it: on Linux `/etc/machine-id` (else
`/var/lib/dbus/machine-id`); on macOS the platform UUID, upper case with hyphens, as
`gethostuuid` gives it and `ioreg` shows it (`IOPlatformUUID`); where there is none, the host's
name. A folder that moves between machines is another replica unless `--replica` names it.
Nothing is written in the folder itself. Its members, all files of mode 0600:

| Name | Where | What |
|---|---|---|
| `snc/rep/<name in hex>` | the plain attic | the replica's record |
| `snc/rep/<name in hex>.<lock id in hex>` | that lock's attic, sealed | its record for the lock's paths |
| `snc/bas/<SHA-256 in hex>` | the plain attic | a text kept for a replica that is behind |
| `snc/bas/<lock id in hex>/<SHA-256 in hex>` | that lock's attic, sealed | the same, for the lock's paths |

A record is tagged fields, as the properties are (varint tag, varint length, value; an unknown
tag stepped over, and kept by its rule when the record is written again; signed numbers
zigzag-coded):

| Tag | Field | Value |
|---|---|---|
| 1 | version | varint, 1 |
| 2 | name | the 16 bytes |
| 3 | label | UTF-8: the folder's path, or the name chosen |
| 4 | machine | UTF-8: its host name |
| 5 | generation | varint: the archive's generation when written |
| 6 | commit | varint: the commit the folder agreed with; 0 the base |
| 7 | its SHA-256 | 32 bytes; absent: the commit that holds this record |
| 8 | when | zigzag varint, nanoseconds since 1970 UTC |
| 9 | the folder | varints: its inode, its device, its birth time (zigzag; 0 not known) |
| 10 | an overlay path (repeated) | varint length and the path; a flag byte (bit 0: agreed absent); unless absent, the kind byte, varints mode, size, the folder's time (zigzag), the SHA-256 (files only, 32 bytes), varint length and the link's target |
| 11 | a lock (repeated) | 16 bytes: the id of a lock this folder had paths under |
| 12 | flags | varint; bit 0, an old `.stratazip` folder was reported |

What the replica agreed to is the tree at that commit (its plain tree in the plain record, the
lock's tree in a lock's record) with the overlay applied: a path listed takes the state given,
or is absent. A record whose generation is not the archive's, whose commit is not there, or
whose SHA-256 does not match, says nothing, and the folder is met as new. A compaction rebases
every record onto the new base: its commit becomes 1 (the entry after the base that carries the
attic), and its overlay the paths where its agreement differs from the new tree, with the texts
of up to 1 MiB that a three-way merge would need, if the new tree does not hold them, as bases. A path a lock has taken from the plain tree since (it is in that
lock's tree, or its deletion from the plain tree is in a commit with sealed data) is left out of the plain records, with
its base: else its name and text would stay in clear.

## The journal

After the base's end record (and the recovery record after it, if any) a directory archive
of format 11 may have **journal entries**, each ending in a commit. The state of the archive
is the state at its last good commit. Each entry:

1. optionally, a properties record that amends the base's (mode 26), then a cell record (mode 0x40):
   its commit's cells (1.3: its name when unexpected, its writer's own clock, outside times, a
   writer's arrival);
2. optionally, key records (mode 22);
3. optionally, records copied byte for byte from another archive (compaction's sealed segments);
4. the plain segment: a **journal header** (mode 6), then the data of its written files end to
   end, then the patched files' runs;
5. optionally, an attic segment (mode 27), as 4;
6. for each lock, its sealed segment: a sealed header (mode 21), then its other records each
   sealed (mode 23); a lock's search segment and attic segment the same way;
7. optionally, plain search segments (mode 25);
8. recovery records over the entry, at the archive's percentage;
9. **the commit record, twice**: two identical copies. Without recovery records, one after the
   other. With them, an entry that closes its group writes the first copy, then that group's
   recovery record, then the second copy: one burst cannot take both, and the first can be rebuilt.
   **Spread groups** (1.2): a group begins at the last recovery record before it and may run on over
   several entries; an entry that does not close it writes its two copies side by side. 1.2 spreads
   only on the drive; every other command closes its entry's group. The drive closes a group once it
   holds what the percentage asks for (two sectors of parity: 81,920 bytes at `-r 10`), after 5
   seconds with no write and at unmount (a closing entry, above), and when a file is written afresh
   (a compaction); the
   record's shards are then of 4,096 bytes or more and there are at least two parity shards, so one
   lost sector is rebuilt. The newest entries, in a group not yet closed, are under no recovery record
   until it closes. A reader finds the second copy right after the first or after the record that
   follows it, as before.

After the second copy comes the commit's **signature area**: signature records (each written twice),
or nothing. The base has one too, after its digest's place: the digest is its first record.

**The journal header**, decoded: `HDSJ` (4), the count n (4), each member's kind in the entry
(n bytes: 0 written, 1 same data as content already held, 2 patched, 3 deleted, 4 patched with its
result's hash pending), the n members' columns as a file list has them (kinds, refs, paths, rests,
modes, times, files, links), then for each patched member (kinds 2 and 4) the SHA-256 of the
content it patches (32), its run count (4) and its runs (offset 8, length 8; in order, apart, inside
the new size), then the extension area.

**A deletion of a path not in the tree.** A writer never writes one: each deletion (kind 3) names a
path of the tree it applies to. A writer that opened from a commit index (feature 0 or 6) checks
each deletion and patch it writes against the segment header that the index places the file's data
in (the path, or for content held once for several paths, its SHA-256), and where they disagree
opens the archive again by replaying the whole journal, leaves out a deletion of a path not in that
tree, and writes a commit index in that commit. 1.2 refuses an entry that holds one; development
builds after 1.2.0 could write one after a wrong commit index. A 1.3 reader takes it as nothing,
and `-v` and a compaction name it.

**A pending patch** (kind 4; 1.2 writes them on the drive). When an application calls `fsync`, the
drive commits a file's changes without computing the new content's SHA-256: the member is laid out
as a kind 2 patch, but its SHA-256 column holds a **pending id**, 32 bytes that are never any
content's hash (1.2 makes it as the SHA-256 of `stz-pending`, a newline, the path, a newline and 16
random bytes). A later patch of the same path may name that pending id as the content it patches.
The next whole commit closes it: a patch of that path with no runs, naming the pending id as the
content it patches and carrying the real SHA-256. A reader applies a pending patch as a patch, never
takes a pending id for content (no member of kind 1 may name one), and, when the last commit still
leaves a file pending (the drive stopped between an `fsync` and its next whole commit), hashes that
file's content itself when it opens the archive; the next writer closes it. An entry that holds one
sets must-read bit 3. A compaction writes every file's real content and hash, so a compacted archive
has neither.

**The commit record** (mode 0x7E): raw length 0, payload 80 bytes, CRC over the payload:

| Field | Size | |
|---|---|---|
| number | 8 | 1 for the first commit, then one more each |
| previous | 8 | the offset of the previous commit's first copy, or of the base's end record |
| length | 8 | the entry's bytes before this record |
| members | 8 | in the plain tree after it |
| data | 8 | bytes of their data |
| time | 8 | when |
| SHA-256 | 32 | of the entry's records before it, recovery records left out |

A reader takes either copy; the second names the same place as the first (its length is from the
first copy's place). **Walking the journal**: after the base's signature area, frame each entry's
records to the first commit record; the commit holds if its CRC passes, its number is the next,
its previous names the last commit (or the base's end record), its length is the entry's and the
SHA-256 matches. **An entry is found by its commit, never by the signatures before it**: if the
records do not frame (a signature damaged, say), the commit is found by its nine bytes
`00 00 00 00 50 00 00 00 7E` (either copy; a second copy found after a recovery record is placed by
that record's last head), the entry begins at the first copy's place less its length, and what lies
between the last commit's second copy and that place is the signature area, which must read as one:
pairs, voids, records of version 1, and stretches no longer than a pair that begin neither as an
entry's first record nor as an archive (`HDZ`).

When an entry fails, the rest of the file is searched for later commit records of this journal, each
chained to the one before it; the first may also follow a commit whose **two copies are both lost**
(its previous inside the stretch not read, its entry beginning where that pair, and a signature area,
end, and the records from the walk's stop framing to near that place). None means a torn tail (a
crash), which the next writer cuts; one or more means the journal is damaged, every commit after it
out of reach until a repair, and no writer may change the file. Only a burst over the journal's very
last commit pair is a torn tail by necessity. A commit whose second copy is missing at the very end (a
crash between the copies) is read from its first; the next writer writes the second (and, with
recovery records, the record before it).

**A commit that landed before its data** (1.2). A writer syncs an entry and its commit together,
and a disk may write the commit first: the data that never landed reads back as zeros. So when the
only commit found past the stop is the next one, and its entry holds a whole 512-byte sector
(aligned in the file) of zeros, the entry is an unfinished write, a torn tail, unless one of these
proves that its sync had completed, which makes it damage:

- a whole signature record (CRC good) anywhere in the 1 MiB after the commit's second copy: a
  writer signs only after the commit's sync;
- a recovery record between the commit's two copies (the second lies more than a record header
  after the end of the first): written in the same sync from the data in memory, it rebuilds what
  never landed, and `--repair` makes the entry whole.

And when no commit of this journal is found past the stop at all, a whole signature record there
(in the first 16 MiB) of version 2 whose place lies past the stop means that what it covers was
committed: the journal is damaged (at least one commit out of reach), never a torn tail. A
signature at the stop, lost or cut short, names the stop as its place and covers only what was
reached.

**Locks** put key records and sealed records in entries, and **signatures** follow commits;
the next chapter writes them out. A reader without a lock's key frames them (their outer headers
are in clear), checks their CRCs, and sees the plain tree.

## The seal: locks and signatures

A **lock** keeps some of a directory archive's files, or all of them, sealed: their names, their
metadata and their data are in **sealed records** that only a holder of the lock's key can open.
A lock lives in the journal only, never in the base; sealing or unsealing is one journal entry.
A **signature** says who vouches for the archive as it stood at a byte offset. Nothing here needs
a key to frame, walk, check by CRC, copy, compact or repair: the outer headers are in clear.

### The primitives

| | Standard | Used for |
|---|---|---|
| XChaCha20-Poly1305 | RFC 8439, and the IETF draft's XChaCha20 (draft-irtf-cfrg-xchacha) | every sealed record, every wrapped key; 24-byte nonces, 16-byte tags |
| BLAKE2b | RFC 7693 | keys derived from a lock's key (keyed, 32 bytes out), the commitment, key ids |
| Argon2id | RFC 9106 (version 0x13) | a password's key |
| X25519 and ML-KEM-768 | RFC 7748; FIPS 203 | a lock's key wrapped to a public key, both at once |
| SHA3-256 | FIPS 202 | the hybrid's combiner |
| Ed25519ph and ML-DSA-65 | RFC 8032 (§5.1, prehashed, empty context); FIPS 204 | signatures, both at once |
| SHA-256, SHA-512 | FIPS 180-4 | what a signature covers; Ed25519ph's prehash |

`K(key, label)` below is BLAKE2b with a 32-byte output, keyed by `key`, of the ASCII `label`.
Every label is written in full; none ends in a NUL.

### Keys

A **lock key** is 32 random bytes. From it:

- the **record key** `K(lock key, "hhhssscordatzipv11 lock records")`, which seals a record's payload;
- the **header key** `K(lock key, "hhhssscordatzipv11 lock record headers")`, which seals its small header.

A **public key** is written `hcy4pub:` followed by the base64url (no padding) of 3,200 bytes: an
X25519 public key (32), an Ed25519 public key (32), an ML-KEM-768 encapsulation key (1,184) and an
ML-DSA-65 public key (1,952). An older form, `hcy2pub:`, carries the first 1,248 only; it can be
locked to, but it cannot check a signature (below). A key's **key id** is the first 8 bytes of the
unkeyed BLAKE2b-256 of its first 1,248 bytes.

### The key record (mode 22, raw length 0)

One lock's ways in. More ways for the same lock come as another key record with the same ids,
flags, name and commitment.

| Field | Size | |
|---|---|---|
| magic | 4 | `HSKR` |
| version | 1 | 2 (1: written before the suite byte, read as suite 1 and KEM 1, and kept by its lock) |
| archive id | 16 | the properties' id (the archive's own, kept through every compaction) |
| lock id | 16 | random, one per lock |
| flags | 1 | bit 0: the name is hidden (reserved: no 1.2 writer sets it; a 1.2 reader reads the lock and shows its name as hidden); bit 1: the lock is **padded**. Any other bit: the record, and so the archive, is refused |
| suite | 1 | version 2 only: the AEAD of the lock's sealed records and its ways' wraps. 1: XChaCha20-Poly1305 |
| KEM | 1 | version 2 only: a public-key way's key encapsulation. 1: X25519 with ML-KEM-768 |
| name length | 1 | 0 to 64 |
| name | name length | UTF-8 |
| commitment | 32 | `K(lock key, "hhhssscordatzipv11 lock commitment" ‖ every byte above)` |
| way count | 2 | 1 to 1,024 |
| ways | | each beginning with its kind (1 byte) |

The bytes from the magic to the end of the commitment are the record's **prefix**; every wrap
below takes the prefix as additional data, so a way cannot be moved to another record, lock or
archive, and the flags cannot be changed by anyone without the lock key. A reader that opens a
way checks the commitment (in constant time) before it uses the key, and refuses a way that opens
to any other key as forged.

| Kind | Size | Fields |
|---|---|---|
| 1, a password | 99 | KDF (1: Argon2id) · passes (4) · memory, KiB (4) · lanes (1) · salt (16) · nonce (24) · wrap (48): the lock key under XChaCha20-Poly1305, key Argon2id(password, salt, passes, memory, lanes, 32 bytes), additional data the prefix and this way's bytes before the wrap. A reader refuses passes outside 1 to 16, lanes outside 1 to 16, memory under 8 × lanes or over 4 GiB, before it runs the KDF |
| 2, a public key | 1,177 | key id (8) · an ephemeral X25519 public key (32) · an ML-KEM-768 ciphertext (1,088) · wrap (48): the lock key under XChaCha20-Poly1305 with a zero nonce (the key is used once), key SHA3-256(ML-KEM shared secret ‖ X25519 shared secret ‖ ephemeral X25519 key ‖ recipient's X25519 key ‖ `hhhssscordatcry v2 hybrid`), additional data the prefix and the key id |
| 3, a way removed | 49 | the removed way's id (16: a password's salt; a public key's key id and 8 zeros) · MAC (32): `K(lock key, "hhhssscordatzipv11 way removed" ‖ prefix ‖ 03 ‖ id)`. A removal whose MAC is not the lock key's is ignored |
| 4, a way by another lock | 89 | that lock's id (16) · nonce (24) · wrap (48): this lock's key under XChaCha20-Poly1305, key `K(that lock's key, "hhhssscordatzipv11 way by a lock")`, additional data the prefix, 04 and that lock's id (written by a rotation, so the new lock's holders can open, and compaction drop, the old one) |

Removing a way does not change the key: whoever had it may have kept the key. A rotation makes a
new lock (new id, new key) and moves the paths into it.

### The sealed record, version 2 (modes 21 and 23, raw length 0)

A lock's segment is a **sealed header** (mode 21, index 0 in the segment) and then its other
records (mode 23, indexes 1, 2, …), each the record it would have been in clear, sealed on its own.
The inner record of a sealed header is a journal header (inner mode 6), a search segment (25) or
an attic segment's header (27); of any other, a record of any data mode. The outer header: raw
length **0**, encoded length the sealed bytes', the outer mode, CRC-32 of the sealed bytes.

| Field | Size | |
|---|---|---|
| lock id | 16 | in clear |
| segment id | 16 | in clear; random, one per sealed segment |
| index | 4 | in clear; the record's place in its segment, the header 0 |
| nonce | 24 | in clear; random, one per record |
| small header | 16 + 16 | sealed under the header key, the nonce above, its tag after it |
| payload | true length + padding + 16 | sealed under the record key, the same nonce, its tag after it |

The **small header**, opened: version (1, 2) · flags (1: bit 0, padded) · inner mode (1) · inner CRC-32
(4, of the inner record's decoded data, as a clear record's) · the payload's first byte (1: a model
group's number; 0 if the payload is empty) · the inner raw length (4) · the payload's true length (4).

**Additional data**, both: `HSE2` ‖ archive id ‖ lock id ‖ segment id ‖ index (4) ‖ outer mode (1). The
payload's also takes the small header's 32 bytes as written. So a record cannot be moved to another
place, segment, lock or archive, a header cannot pass for a block, and a small header cannot be put
on another record's payload. The two keys differ, so one nonce under both is safe.

**What a reader checks, in order.** Nothing of the small header (inner mode, CRC, group, lengths) is
believed before its tag has passed: the index opens only the small header (its first 92 bytes are
enough) and refuses the archive if it does not open. Its lengths must then agree with the record: the
true length within the sealed bytes; unpadded, the sealed bytes exactly 108 more than the true length;
padded, exactly `Padme(108 + true length)`; the padded flag the lock's. A read opens the whole record,
running both tags to their ends whatever the first says (so a wrong key and a damaged record are
refused in the same time), checks the padding is zeros, the first byte is the one the small header
named, the outer CRC, and the inner record's CRC after decoding, as for any record. Any failure:
the record is refused and nothing of it is used.

**Padme** (Nikitin, Barman, Lueks, Underwood, Hubaux and Ford, "Reducing Metadata Leakage from
Encrypted Files and Communication with PURBs", PoPETs 2019(4), Algorithm 1): for a length L ≥ 2, E =
⌊log₂ L⌋, S = ⌊log₂ E⌋ + 1, and the low E − S bits of L are rounded up to zero (L itself when E − S ≤ 0;
lengths under 2 are kept). At most 12% more (11.6% at its worst, at 129), less as L grows. A padded
lock's sealed records have only these lengths.

A sealed record whose raw length is not 0 is the first version's, written before StrataZip 1.2 was
released; a 1.2 reader refuses it.

### The signature record (mode 24, raw length 0)

In a signature area: after a commit's second copy, or after the base. **Written twice, side by side,
the two copies alike**; a signature **covers every byte of the file before its place but the signature
areas**, so a signature lost, or one added later by a second signer, leaves the others good.

| Field | Size | |
|---|---|---|
| magic | 4 | `HSIG` |
| version | 1 | 2 (0: a void; 1: written once before 1.2, covering every byte before it, not checked) |
| place | 8 | the offset of the first copy (the second copy names it too) |
| SHA-256 | 32 | of every byte before the place but the signature areas |
| count | 1 | signatures that follow (0: a digest, the base's) |
| each | | algorithm (1: 1 Ed25519ph, 2 ML-DSA-65) · key id (8) · length (2: 64; 3,309) · signature |

A copy whose bytes are damaged is read from its twin and mended by `--repair`. Where both copies of
one are lost, `--repair` writes a **void** in the same bytes: a record of mode 24 whose payload is
`HSIG`, version 0, then zeros, so the area frames again. After the last commit, a first copy whose twin
runs past the end of the file is a signing cut short; the next writer cuts it.

The message is `hhhssscordatzipv11 signature` ‖ place (8) ‖ the SHA-256. Ed25519ph signs SHA-512 of
it (RFC 8032, prehashed, empty context); ML-DSA-65 signs it in its pure form with the context
`hhhssscordatzipv11`, hedged (so two signatures of one archive differ). **A signature is good only if
the record holds exactly one of each algorithm by the key's id and both verify**, which needs the
signer's `hcy4pub` key; an `hcy2pub` key is refused rather than half believed. `place` must equal the
first copy's offset and the SHA-256 that of the bytes it covers.

**When StrataZip signs** (`--sign-with <key>`): a command once, after its last commit (a sync with
`--index` after the index's commit; `--compact` after the new archive is in place); the drive at
unmount, when a lock is shut, and once `--sign-every` seconds (300 by default; 0: every commit) have
passed with commits unsigned. `--verify-sig` names the last commit each signature reaches and how many
commits follow the last good one.

### The rule: a lock is a space of its own

An archive has three kinds of space: the plain tree; each lock; and the **frame** they share, which is the
journal's order and times and the records' places and lengths. Every structure of this format, and every one
a later version adds, keeps four rules:

1. **What both sides know is the frame**, exactly what "What a reader without the key sees" lists, below, and
   nothing more. Whatever the plain side says of a lock (the compaction summary's one figure, `--info`'s count)
   is computed from the frame alone, so it tells no one what they could not count for themselves. It follows
   that a writer that holds a lock's key and one that does not write the same plain structures: a summary made
   with the lock open is, byte for byte, the one made with it shut.
2. **What a lock holds, only its holders know**: its files' names, metadata and data, and every structure made
   about them.
3. **A lock may have inside itself whatever the plain tree has.** Such a structure lives with what it describes:
   sealed under that lock, in the lock's own segments or its own attic, as its search segment and its sync
   records do. Only a holder of the key writes it.
4. **Nothing crosses.** No reference, copy, patch, summary, index entry or hash leads from a lock into the plain
   tree, from the plain tree into a lock, or from one lock into another. (A lock's way in by another lock,
   kind 4, is a line of its key record: the frame's.) A writer without the key (a
   compaction, a repair) manages the plain tree with nothing in it depending on what it cannot see.

A question asked across a lock not open has three answers: yes, no, or not known. A reader says which lock
it could not ask, and never gives "not known" as "no".

**One case the rule does not reach**: files sealed where they stood. `--seal` moves files that were already
in the plain tree, and the journal only grows, so their plain records, and the deletions that name them, stay
in the file until a compaction leaves them out.

### What a lock is for

A lock says which paths it is for, so a name it held stays its own when the file is gone. The record is a
member of the lock's own attic, `.stz-clm/<lock id in hex>` (lower case), a file of mode 0600: a version (a
varint, 1), a count (a varint), then each path as its length (a varint) and its bytes, in byte order, each once.
**An empty path is everything.** Its room is not in the room register: it is carry, as every room not named
there is, so 1.2 keeps it, and a register is in no place a reader without the key could learn of it from.

- `-c <folder> <archive> -p` (or `--to`) writes "everything", and so does `--seal <archive> .`; `--seal` of paths adds
  them; `--unseal` takes out the paths it is given and what is under them, and leaves a lock that holds nothing for
  nothing. A rotation gives the new lock the old one's record, and deletes the old one's. A merge leaves a lock for what
  either copy says.
- **A path not in the archive goes** where the nearest of these says, from the path itself up through its folders: a
  lock that is for that very path; the tree (a lock's, or the plain one) that holds something at that folder or under
  it. Past the folders: the lock that is for everything; else, if nothing in the archive is in clear and one lock alone
  holds anything, that lock; else the plain tree. When nothing is in clear and that lock is not open, or several hold
  something, a writer does not guess: it refuses, unless the user names the lock or allows the plain tree.
- A lock without the record was made by 1.2: it is known by the paths it holds. A record a reader cannot
  read (another version, a length past its end, an unsafe path) counts as "everything": never less than was meant.

### What a reader without the key sees

That the archive has a lock, its id and name (unless the name is hidden), how many ways in it has
and of which kinds, and the key ids of its public keys; how many sealed records it has, each one's
length (unpadded, its payload's coded length plus 108; padded, a Padme length) and which segment and
place it is in; when each entry was committed; whether the lock is padded. Not the paths, the
metadata, the raw lengths, the inner modes or the data. Commits count only the plain tree.

## What a reader does with what it does not know

| It meets | It does |
|---|---|
| a magic or a format it does not know | refuses: not an archive it reads |
| an unknown must-read bit | refuses, naming the bit |
| an unknown must-write bit | reads; refuses to append, compact or repair in place, naming the bit |
| an unknown may-ignore bit | reads and writes as if it were not set |
| an unknown tag in the properties | steps over it (1.3: a must-read cell refuses the archive, naming it) |
| an unknown tag in a file list's extension area | steps over it (1.3: a must-read cell leaves out the members it names, naming it) |
| an unknown cell anywhere, when it writes | carries, drops or refuses by the cell's rule (How format 11 grows) |
| a mode in 0x40 to 0x5F | steps over it, checking its CRC (1.3 reads 0x40's cells by their rules) |
| any other unknown mode | refuses, naming the mode |
| both copies of the properties damaged | warns, and reads on |
| a key record with an unknown flag, or of an unknown version | refuses the archive, naming why (a later version that adds a flag also sets a feature bit) |
| a key record naming a suite or a KEM it does not know | keeps the lock shut and names it ("a later version's": a newer StrataZip opens it), never as damage: a reader omits what the lock holds and reads the rest (exit 4, `lcknewomt`); a writer refuses to write into it (`lcknewrfs`), and a compaction copies its records as they are. A stronger cipher is a new number here, not a new format |
| a key record with the hidden-name bit | reads it, and shows the lock's name as hidden |
| a sealed record whose raw length is not 0 (the first version) | refuses |

## Checking

On extraction every file's SHA-256 is checked, and a path that is not safe (absolute, or with
an empty, `.` or `..` part) is refused. `stratazip -v` decodes everything and checks every CRC
and SHA-256. The self-test, in every build (`stratazip --test` in seconds, `--test=medium`,
`--test=full`), keeps **golden archives**, archives of format 11 whose bytes are fixed, and proves
that every build reads them; `tools/wlk.py` in the source tree
is a walker written from this page alone, which reads every record, length, CRC, commit and
property of an archive without decoding a block, and `tools/fmtchk.py` checks this page against
the source: every record mode, journal kind, feature bit, tag and attic room the code defines must
be named here.

**Its verdicts are the reader's** (1.2): OK (exit 0); NEEDS REPAIR (exit 3) when everything can be
read but something with a twin or its own parity is damaged (a properties or commit copy, a
signature copy, a heavy record its own recovery record mends, a recovery record, the end record, a
signature stretch lost); FAIL (exit 1) when something cannot be read, or the journal is damaged
(commits out of reach). It applies this page's rules for a walk that stops: the twin of a lost first
copy (a closing entry's too), the search for later commits, D2's zeroed sector and its two
exceptions, and a signature that covers past the stop. It checks every recovery record's data
shards against their CRCs, so it sees a changed byte in a coded block without decoding it. **What
it cannot decide** without a decoder: whether a changed byte in a coded block is one the decoder
reads (the binary: FAIL) or one it never reads (the binary: NEEDS REPAIR, the base's digest
showing it), and the same for the archive header's block size and flags. It says FAIL there. On
four archives with a byte changed at every 3rd to 29th position and bursts of 512 and 4,096 bytes,
its verdict and the binary's agree everywhere but at such bytes.
