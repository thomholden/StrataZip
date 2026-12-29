// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// The command line as one table (R1a-3): every command, every option, and which
// commands each option goes with. The parser asks it what a word is and whether it takes a value; the
// check refuses an option its command cannot keep; --help, --help <command> and --help all are printed
// from it. So the four cannot disagree. A new command or option is a row here, and a branch in main's
// parser; the self-test gives every option to the parser and fails on one it does not know.
//
// The rule: an option is taken where its promise holds and refused where it cannot (optcmbusg). A cap or
// a silence that is true anyway (-q, -j, --memory, --strict) is taken by every command.

#ifndef STRATAZIP_OPTIONS_H
#define STRATAZIP_OPTIONS_H

#include <cstring>

namespace stratazip::opt {

// A command: its key (what main dispatches on), its words, its form, the help's section, what it does.
struct cmd {
    const char* key_;
    const char* nam_;                                     // the words that name it, the one shown first
    const char* frm_;                                     // what follows the word
    const char* sec_;
    const char* txt_;
};

// An option: its words, its value (nullptr: none), the commands it goes with, what it does; and the
// options one of which it needs (ndw_: only with these commands; empty: always). who_ is a list of
// commands' keys, a kind of a command after a colon (kinds, below); "*" is every command.
struct opt {
    const char* nam_;
    const char* val_;
    const char* who_;
    const char* txt_;
    const char* nds_ = "";
    const char* ndw_ = "";
    const char* sec_ = "";                                // --help all: a heading of its own (else: under what it goes with)
};

// The kinds an option may name, and how a refusal says them.
struct knd { const char* k_; const char* say_; };
inline constexpr knd kinds[] = {
    {"c:d", "-c of a folder"}, {"c:f", "-c of one file"}, {"c:s", "-c of a folder given -p or --to"}, {"c:h", "-c with --shards"},
    {"M:w", "--mount --rw"}, {"SY:r", "--sync with ssh://"},
};

inline constexpr const char* secs[] = {
    "make and open", "list and look back", "check and mend", "the drive", "sync", "locks and signatures", "search",
    "archives built on others, and shards", "StrataZip itself",
};

inline constexpr cmd cmds[] = {
    {"c", "-c --compress", "<in> <out>", "make and open",
        "archive a file or a folder; \"-\" for stdin or stdout. A folder given -p or --to is sealed whole."},
    {"d", "-d --decompress", "<archive> <out> [path...]", "make and open",
        "extract it: a folder's archive into the directory <out>; with paths, only those files and folders."},
    {"g", "--get", "<archive> <path> <out>", "make and open",
        "one member of a folder's archive; a folder is written as the directory <out>."},
    {"C", "--compact", "<archive>", "make and open",
        "fold the commits appended to an archive into a new one at the archive's own level (or -l), unchanged segments copied "
        "still compressed; it replaces the old by one rename, so a crash leaves the old or the new. A signature it was not asked "
        "to renew (--sign-with) is named, and the status is 4."},
    {"UP", "--upgrade", "<archive>", "make and open",
        "give an archive an older version made lasting names for its commits; after it, StrataZip 1.2 can read the archive but no "
        "longer write it. With --compact, as it compacts."},
    {"L", "--list", "<archive>", "list and look back", "the members of a folder's archive."},
    {"S", "--sums", "<archive>", "list and look back",
        "every file's SHA-256 as sha256sum writes it, from the archive's index, decoding nothing: for sha256sum -c."},
    {"D", "--diff", "<a> <b>", "list and look back",
        "what changed from a to b, each an archive or a folder, without unpacking: A added, D removed, M changed, T another kind, "
        "P permissions only, O the owner only, ? perhaps under a lock not open; by size and time as the quick check, or with --hash by SHA-256; "
        "exit 0 the same, 1 not."},
    {"LG", "--log", "<archive> [path]", "list and look back",
        "every commit the archive holds: its number, time, what it added (+), changed (~) and deleted (-), its bytes, whether a "
        "signature reaches it, the replica that made it, whether it is the search index's own; with a path, the commits that "
        "touched it or anything under it. After a compaction the history starts again (it says so)."},
    {"VR", "--versions", "<archive> [path]", "list and look back",
        "every version of every path (or of one, or a folder's) that the archive still holds: what it was, and from which commit "
        "until which."},
    {"i", "--info", "<archive>...", "list and look back",
        "what an archive is made of, without decoding it: its coders, properties and feature bits, its state (whole, a torn tail, "
        "needs --repair, damaged), the journal, the locks, how far the signatures reach, the attic, the replicas and the search "
        "index; with --json, all of it as JSON, and a directory's members with their sizes, times and SHA-256s."},
    {"A", "--analyze", "<path>", "list and look back",
        "what the analysis sees in a file (or each file of a folder) and the coder each level takes; \"cut as\" is the kind a file is "
        "given in a folder (text, table, picture, audio, DNA, code, binary, compressed or stored by signature); \"shares blocks "
        "with\" names the files it would share a block with at the level given (-l)."},
    {"k", "-k --check", "<file>...", "list and look back", "round trip in memory, and report ratio and speed."},
    {"v", "-v --verify", "<archive>...", "check and mend",
        "decode and check, writing nothing; exit 0 OK, 3 NEEDS REPAIR (nothing lost: damage the recovery records mend is mended "
        "in memory and read through, as -d, --get and the listings do; --repair writes it back), 1 FAIL."},
    {"x", "-x --repair", "<archive> <out>", "check and mend",
        "a copy repaired from the recovery records (and commit records from their copies); damage no record reaches is named, exit 1."},
    {"SAL", "--salvage", "<archive> <new archive>", "check and mend",
        "a new archive of every file that can still be read from a damaged one, and a list of what was lost."},
    {"M", "--mount", "<archive> <dir>", "the drive",
        "serve a folder's archive as a drive (Linux), until --umount <dir> or Ctrl-C; read-only unless --rw (a one-stream archive "
        "does not mount: archive a folder)."},
    {"U", "--umount", "<dir>", "the drive", "end a mount."},
    {"SY", "--sync", "<folder> <archive>", "sync",
        "the folder into the archive: one commit of what changed (the quick check, then the hash); a missing archive is made. "
        "Each path's owner goes in with it, the user's and the group's name included (--no-owners: none). "
        "<archive> may be ssh://[user@]host[:port]/path: only the archive's tail crosses."},
    {"WA", "--watch", "<folder> <archive>", "sync", "--sync on every change, at most every --commit-interval seconds (30)."},
    {"ST", "--status", "", "sync",
        "the folders this machine syncs, as it remembers them (~/.local/state/stratazip): the archive of each, how far it had come and when, "
        "whether it stands so now (not there, another, gone back, further on), why the last run did nothing, if it did, "
        "and since when all of a long history was read and checked."},
    {"MG", "--merge", "<a> <b>", "sync", "b's changes since their common commit fused into a."},
    {"SV", "--serve", "<archive>", "sync", "the far side of a remote sync (stdin and stdout)."},
    {"K", "--keygen", "<name>", "locks and signatures", "a key set: <name>.key (secret, locked by a password) and <name>.pub (to share)."},
    {"PK", "--pubkey", "<key>", "locks and signatures", "the public key (hcy4pub) of a secret key file."},
    {"s", "--seal", "<archive> <path>... --lock <name>", "locks and signatures",
        "seal files or folders under a lock (-p, --to for a new one), and what is at those paths from then on; . is everything. On a mount: --seal <path>... --lock <name>."},
    {"u", "--unseal", "<archive> <path>...", "locks and signatures", "open them back (-p or --key); . is everything, and what comes later (a lock for everything stays one until then). On a mount: --unseal <path>..."},
    {"R", "--relock", "<archive> --lock <name>", "locks and signatures",
        "add a way in (--add-password, --to), or remove one (--remove-password, --remove-pwfile, --remove-key); removing a way in "
        "is not revocation (who had it may have kept the key): --rotate is."},
    {"O", "--rotate", "<archive> --lock <name>", "locks and signatures", "a new key for a lock; its ways in are --add-password, --to."},
    {"Y", "--locks", "<archive>", "locks and signatures", "the locks, their ways in and sizes, and (with a key) what each is for."},
    {"W", "--unlock", "<mountpoint> <lock>", "locks and signatures", "open a lock on a mounted archive (-p or --key)."},
    {"Z", "--lock", "<mountpoint> <lock>", "locks and signatures", "shut a lock on a mounted archive. (Given first; anywhere else --lock is the option.)"},
    {"E", "--seal-dir", "<path in a mount> --lock <name>", "locks and signatures", "a folder of a mounted archive sealed, and what is put in it from then on."},
    {"G", "--sign", "<key> <archive>", "locks and signatures", "sign an archive as it stands: Ed25519ph and ML-DSA-65; verifying needs both."},
    {"V", "--verify-sig", "<pub> <archive>", "locks and signatures", "check the signatures by a public key, and say how far they reach."},
    {"IX", "--index", "<archive>", "search", "index an archive's text files, or bring its index up to date. With -c or --sync, as they write."},
    {"SR", "--search", "\"words\" <archive>", "search", "the files that match, ranked by BM25, nothing decoded; -p or --key reaches the sealed files of open locks too."},
    {"SM", "--similar", "<path> <archive>", "search", "the files most like that one (by a hashed embedding of words)."},
    {"FP", "--fingerprint", "<archive>", "archives built on others, and shards", "the content fingerprint a --ref names an archive by."},
    {"ER", "--embed-refs", "<archive>", "archives built on others, and shards", "carry the reference files its blocks read inside it (every saving kept)."},
    {"AS", "--add-shard", "<catalog> <archive>...", "archives built on others, and shards",
        "archives added to a catalog (made if missing), or refreshed when listed; each has its own writer, newest wins."},
    {"RP", "--reparity", "<catalog>", "archives built on others, and shards",
        "its parity files made again from the shards as they are now (the first time with --parity <m>). Parity covers each shard to its last commit "
        "then, and goes on doing so while more are written; a compaction of a shard takes it out until this."},
    {"t", "--test --test=quick --test=medium --test=full -t", "", "StrataZip itself",
        "the self-test: quick (seconds: the golden archives, round trips, the ciphers' known answers, damage found and mended); "
        "=medium more (minutes: damage at every byte of small archives, crash loops, locks and signatures); =full, or -t, all of it "
        "(about an hour; what each build is checked with). What needs a mount or more is said and skipped if unavailable."},
    {"KN", "--kernels", "", "StrataZip itself", "the processor paths this machine takes, each checked against the plain one."},
    {"VN", "--version", "", "StrataZip itself", "the version, and the formats it writes and reads."},
    {"H", "--help -h", "[<command> | all]", "StrataZip itself", "the first commands to know; one command's form and options; or everything."},
};

// Every command that opens an archive already there, and so may meet a lock or a reference.
#define STRATAZIP_OPT_ARC "d g C UP L S D LG VR i v x SAL M SY WA MG s u R O Y IX SR SM FP ER"

inline constexpr opt opts[] = {
    // making
    {"-l", "<1-10>", "c SY WA MG C SAL s u O E ER AS A k",
        "the level (default 4): 1 to 3 fast both ways; 4 about xz -6's size, slower to make, as fast to open; 5 and 6 smaller on text "
        "and tables, slower to open; 7 for strength, 9 for the smallest file at a practical pace; 10 is -e.", "", "", "making an archive"},
    {"-e --extreme", nullptr, "c SY WA C SAL A k",
        "level 10: every resource for the last bits; tables sized to the free memory (at most 75% of it); decoding needs the same "
        "memory per thread, and fewer threads if memory is short; a reader refuses only when the machine's whole memory is too "
        "small, and says so when what is free now is short."},
    {"-F --compress-all", nullptr, "c SY WA C SAL A k",
        "code everything, even data as dense as noise (archives, encrypted data), which levels 1 to 9 store as it is."},
    {"-b", "<KiB>", "c SY WA A k",
        "the block size, 64 to 1048576 (default 4096; 16384 at level 4; 65536 at levels 5 and 6; 8192 at level 9; 262144 at level 10). "
        "An archive keeps the one it was made with."},
    {"-r", "<percent>", "c SY WA SAL AS RP k",
        "recovery records, 0 to 100 (default 0): with one, --repair mends a damaged byte to the original; without, damage is found "
        "and said, no writer touches the archive, --salvage keeps the rest. An archive keeps the percentage it was made with."},
    {"--from", "<archive>", "c:d", "the archive this one replaces, for speed: what has not changed is copied from it."},
    {"--exclude", "<glob>", "c:d c:s c:h SY WA", "leave out what matches a name or a path (a folder and all under it); repeatable. The archive "
        "remembers it: every later sync keeps to it, from any folder (--info lists what it remembers). What is in it already stays."},
    {"--exclude-from", "<file>", "c:d c:s c:h SY WA", "the same, one glob a line."},
    {"--no-exclude", "<glob>", "SY", "take back one the archive remembers, given as it lists it; repeatable."},
    {"--no-owners", nullptr, "c:d c:s c:h SY WA MG C SAL s u O D",
        "no owners in what it writes. (-c and a one-way sync record each path's owner, the user's and the group's name with it, and a "
        "sync adds them to files archived without; what a sync both ways writes later has none.) An archive made or compacted with it "
        "keeps owners out from then on, whoever writes it. With --diff, owners are not compared."},
    {"--owners", nullptr, "SY WA C", "record owners again, in an archive that keeps them out."},
    {"--one-file-system", nullptr, "c:d c:s c:h SY WA", "enter no file system mounted inside the folder."},
    {"--cross-mounts", nullptr, "c:d c:s c:h SY WA", "enter network and FUSE mounts inside it too (else omitted, named)."},
    {"--group-alike", nullptr, "c:d c:h SY WA C SAL A",
        "near-copies of dense files (images, archives, noise) kept together across the whole tree, so they are coded as one."},
    {"--no-group-alike", nullptr, "c:d c:s c:h SY WA C SAL A", "never (as today, unless --group-alike is given)."},
    {"--replace", nullptr, "c d g x SAL",
        "the new file takes the place of the one there. Without it a command that writes a new file refuses a name already taken "
        "(but for an empty file). An archive replaced takes its history with it: --sync adds to one."},
    {"--with", "<archive>", "x SAL",
        "and what the archive cannot mend by itself taken from another that holds the same: a copy of it, a replica, the backup before it, "
        "one made from it (--from). Only bytes that archive's own hashes prove, and the result read back whole; given again for each."},
    {"--in-place", nullptr, "x",
        "the archive mended where it stands (--repair --in-place <archive>): a copy beside it is mended and read back whole, and takes its name "
        "by one rename; the damaged one is kept as <archive>.damaged-<day>. Where it cannot be mended whole, nothing changes. Of a catalog with parity: "
        "every file of the set, those that are lost made again."},
    {"--auto-repair", nullptr, "SY WA",
        "an archive found damaged that can be mended whole is, as --repair --in-place does it, and the sync goes on; the damaged one is kept. What "
        "cannot be mended whole is left as it is, and said. Without it a --sync at a terminal asks, once it has mended a copy and read it back; "
        "\"always\" is remembered on this machine, and a timer or a script is never asked."},
    {"--no-auto-repair", nullptr, "SY WA", "not that, and an \"always\" said before is taken back."},
    {"--verify-every", "<time>", "SY WA",
        "the archive checked when its last check is this old (7d): every byte of it against its own hashes, nothing decoded. When that was is remembered by this machine (--status says it)."},
    {"--keep-damaged", "<time>", "x SY WA", "how long --in-place and --auto-repair keep the damaged one: 30d; 0 for not at all."},
    {"--read-back", nullptr, "c:f c:d c:s C x SAL",
        "the new archive read back and checked before it takes its name: on a failure the old one stands and the command says why."},
    {"--format", "<9|11>", "c:f c:d c:s c:h k",
        "9: StrataZip 1.1's format (levels 1 to 3), for an archive that must go to a 1.1: no properties, journal, locks or sync."},
    {"--resolve-refs", nullptr, "C", "compact an archive built on references into one that needs none."},
    {"--replica-age", "<days>", "C SY WA M:w", "a compaction forgets a folder not synced for that long (180; 0 keeps every one).",
        "--compact --compact-every --compact-on-unmount", "SY WA M"},
    {"--forget-replicas", nullptr, "C SY WA M:w", "a compaction forgets every folder: an archive to give away.",
        "--compact --compact-every --compact-on-unmount", "SY WA M"},
    // reading
    {"--at", "<commit|time>", "d g L S D i M",
        "the archive as it stood after that commit (0 the base; now; a time, 2026-11-18T23:15 local or with Z, or @<seconds>: the last "
        "commit at or before it). A time before the archive began is refused, with when it began. --diff takes it twice: the old "
        "side's, then the new side's (one: what changed since). A mount at a commit is read-only.", "", "", "reading one"},
    {"--where", "<question>", "L S VR d",
        "only what answers: 'path:**/*.csv & size>1M & changed:2026-12'. Where: path, under, depth. When: at, during, changed, new, gone, "
        "modified, version, writer. What: kind, size, hash, same-as, grew, shrank, renamed, copied, reverted, lock. Joined by & (both), "
        "| (either), ^ (one and not the other), ! (not) and parentheses; docs/GUIDE.md has each. --list, --sums and -d ask it of the paths there "
        "now (or --at), --versions of every version held. Status 1 where nothing answers."},
    {"--sort", "<column,...>", "L S VR d", "by path, kind, size, mtime, from, to (the commits it began and ended at); - before one that goes down: -size,path. With --by: its columns."},
    {"--by", "<key,...>", "L VR",
        "a row a group: how many versions, paths and contents, and their bytes. dir (every folder with all beneath it), dir:2 (the first two names), "
        "kind, type (a name's ending), lock, writer, year, month, day (of the commit it began at), content."},
    {"--show", "<column,...>", "L S VR", "only those columns of the table (docs/GUIDE.md names them), in that order; with neither --jsonl nor --csv, bare values with a tab between."},
    {"--distinct", "content", "L S VR d", "one file for each content: the first, by path."},
    {"--skip", "<n>", "L S VR d", "without the first n (after --sort, before --top)."},
    {"--overwrite", nullptr, "d g",
        "files in the folder that are not as the archive has them are replaced. Without it, or --skip-existing, they are named and "
        "nothing is written; a file with the same bytes is none of them. The archive being read is never written over."},
    {"--skip-existing", nullptr, "d g", "those files are left as they are, named (status 4), and the rest is written."},
    {"--same-owner", nullptr, "d g", "owners (by name, else number) given back, as root always."},
    {"--no-hard-links", nullptr, "d g", "a file with several names written once for each, not linked."},
    {"--jsonl --csv", nullptr, "L S D LG VR ST",
        "the listing as a table, a row a line, the same columns always (docs/GUIDE.md names them); what is omitted is said on "
        "standard error with its code (status 4), never as a row."},
    {"--json", nullptr, "D LG i A SR SM", "one JSON document."},
    {"--hash", nullptr, "D", "compare contents by SHA-256."},
    {"--estimate", nullptr, "A", "add sizes at levels 4, 5 and 9 from samples."},
    {"--quick", nullptr, "v",
        "without decoding: every record framed, every CRC no decoder is needed for, the base's digest, each commit's SHA-256, each "
        "recovery record's shards; says what it did not check. DAMAGED where only a decoder can say whether a file is lost (exit 1)."},
    {"--pubkey", "<key>", "v", "after -v --quick: the signatures too.", "--quick"},
    {"--expect-commit", "<n[:sha256]>", "d g L S LG VR i v x SAL C UP SY WA M s u R O Y IX SR SM FP ER G V",
        "refuse an archive whose last commit is older than the one named, or another: it may have been rolled back."},
    // the drive
    {"--rw", nullptr, "M", "writable: changes go into a journal appended to the archive, committed on fsync, every --commit-interval seconds and "
        "at unmount; a crash costs only what was written since.", "", "", "the drive"},
    {"--commit-interval", "<seconds>", "M:w WA", "the drive's: default 5; 0 commits only on fsync, 256 MiB staged, unmount. --watch's: default 30."},
    {"--fast-fsync", nullptr, "M:w",
        "an fsync commits its file alone; a patch's SHA-256 is left pending until the next whole commit (the archive gets the "
        "must-read bit \"pending hashes\" until --compact)."},
    {"--allow-other --no-allow-other", nullptr, "M",
        "other users may enter, their permissions checked against the owners kept (on as root; otherwise needs user_allow_other)."},
    {"--journal-level", "<1-9>", "M:w", "the level changes are coded at (default 4)."},
    {"--compact-on-unmount", nullptr, "M:w", "compact the archive when the mount ends (as --compact)."},
    {"--cache", "<MiB>", "M", "decoded blocks kept, 16 or more (default a quarter of free memory, at most 1 GiB)."},
    {"--no-use-record", nullptr, "M:w", "keep no record of which files are read."},
    {"-v --verify", nullptr, "M", "check a file's SHA-256 before serving any of it."},
    // the sync
    {"-n --dry-run", nullptr, "SY WA MG C L LG VR S D A i k v Y V PK FP SR SM", "the plan only: nothing written.", "", "", "the sync"},
    {"--two-way", nullptr, "SY WA",
        "both ways through the archive, which remembers what each folder last agreed to (nothing is written in the folder but its "
        "files); one change propagates, the same change converges, texts merge (diff3), other conflicts keep both."},
    {"--replica", "<name>", "SY WA", "names the folder (else machine and path).", "--two-way"},
    {"--confirm-deletions", nullptr, "SY WA", "allow a sync that deletes more than half of the tree's files."},
    {"--rehash", nullptr, "SY WA c:d", "read every file: without it, one whose size and time are as the archive has them is taken as unchanged.", "--from", "c"},
    {"-m --note", "<text>", "c:d c:s SY MG s u R O", "a note kept with the commit this makes (or with the archive -c makes), and shown by --log; under the lock where all that changes is under one, in clear otherwise.", "", "", "what a commit says of itself"},
    {"--author", "<text>", "c:d c:s SY WA MG M:w s u R O", "who answers for the commit, as --log shows it. Without it, STRATAZIP_AUTHOR of the environment; without either, none is written.", "", "", "what a commit says of itself"},
    {"--agent", "<text>", "c:d c:s SY WA MG M:w s u R O", "the software that made its changes for them: claude-opus-5-6 via Code, say (else STRATAZIP_AGENT; else none).", "", "", "what a commit says of itself"},
    {"--new", nullptr, "SY WA", "the archive given is this folder's from now on, though this machine remembers another one for it, or that one is missing (a new one is made then)."},
    {"--accept-older", nullptr, "SY WA MG M:w s u R O G IX ER", "go on from an archive that has come less far than this machine remembers (an older copy put back)."},
    {"--confirm-changes", nullptr, "SY WA", "allow a sync that takes in more than half of the tree's files changed at once, most of them turned to noise (as a program that encrypts them leaves them)."},
    {"--compact", nullptr, "SY WA", "compact after it."},
    {"--prefer", "<newer|local|archive>", "SY WA MG", "which side keeps the name in a conflict.", "--two-way", "SY WA"},
    {"--no-merge", nullptr, "SY WA MG", "no text merge: a file changed on both sides is a conflict.", "--two-way", "SY WA"},
    {"--fsync", nullptr, "SY WA", "sync each file it writes into the folder.", "--two-way"},
    {"--patch-min", "<MiB>", "SY WA", "files this large are patched, not written whole (default 1)."},
    {"--plain-ok", nullptr, "SY WA MG M:w", "a new path may go in clear: a lock not open may hold it, or everything else is under a lock (it is sealed under that one, or refused)."},
    {"--ssh", "<command>", "SY:r", "the ssh to run."},
    {"--remote-cmd", "<program>", "SY:r", "stratazip's name on the far side."},
    {"--compact-every", "<time>", "WA", "compact as it goes: 90s, 30m, 12h, 7d."},
    {"--unit", nullptr, "WA", "print a systemd user unit for this watch, with the options given."},
    {"--poll", nullptr, "WA", "a pass every interval (always so on macOS), for a network or FUSE mount whose changes the kernel misses."},
    // locks and signatures
    {"-p --password", nullptr, "c:s " STRATAZIP_OPT_ARC " W E", "a password, asked for.", "", "", "locks and signatures"},
    {"--pwfile", "<file>", "c:s c:d " STRATAZIP_OPT_ARC " W E K G PK", "a password read from a file: the lock's, --key's or --sign-with's."},
    {"--key", "<file>", STRATAZIP_OPT_ARC " W E", "a secret key that opens a lock; repeatable."},
    {"--to", "<pub>", "c:s s R O E", "a public key that will open the lock; repeatable."},
    {"--lock", "<name>", "c:s " STRATAZIP_OPT_ARC " E", "the lock meant; for a reader, the one lock to open (else every lock the key opens); for a writer, the lock a new path goes under when none is for it."},
    {"--kdf", "<interactive|moderate|sensitive>", "c:s s R O E K", "what a guess at a password costs (moderate)."},
    {"--pad", nullptr, "c:s s O E", "a new lock padded: sealed lengths say little (at most 12% more)."},
    {"--add-password", nullptr, "R O", "a new password as a way in, asked for."},
    {"--remove-password", nullptr, "R", "a password's way in removed, asked for."},
    {"--remove-pwfile", "<file>", "R", "the same, read from a file."},
    {"--remove-key", "<id|pub>", "R", "a key's way in removed; repeatable."},
    {"--paper", nullptr, "K", "print a paper key too, which makes the whole key set again."},
    {"--restore", "<file>", "K", "make the key set from a paper key."},
    {"--sign-with", "<key>", "c:d c:s c:f SY WA MG C UP M:w s u R O IX ER",
        "the command signs once, after its last commit; the drive at unmount, when a lock is shut, and every --sign-every seconds. "
        "Ed25519ph and ML-DSA-65; verifying needs both, and so an hcy4pub key: --pubkey <key>."},
    {"--sign-pwfile", "<file>", "c:d c:s c:f SY WA MG C UP M:w s u R O IX ER",
        "the signing key's password from a file of its own (--pwfile is then the lock's or --key's; with --sign-with alone it is the key's).",
        "--sign-with"},
    {"--sign-every", "<seconds>", "M:w", "how often the drive signs (300; 0: every commit).", "--sign-with"},
    // search
    {"--index", nullptr, "c:d c:s c:h SY", "index the text files as it archives (every commit after keeps the index current; compaction writes it again).", "", "", "search"},
    {"--top", "<n>", "SR SM L S VR d", "how many (--search: 20 files, 10 passages; 0: all)."},
    {"--snippets", nullptr, "SR", "each hit's best line, decoded."},
    {"--brute", nullptr, "SR SM", "from the files themselves, no index needed: slow, and what the index is checked against."},
    {"--passages", nullptr, "SR",
        "passages for a language model instead of files: the best files' text cut into paragraphs, ranked (BM25 and the embedding) and "
        "spread (MMR: a passage like one chosen gives way); with --json, each with its path, bytes, lines, scores and text."},
    {"--files", "<n>", "SR", "with --passages: how many files are read (20).", "--passages"},
    {"--budget", "<words>", "SR", "with --passages: at most this many words.", "--passages"},
    // references and shards
    {"--ref", "<archive>", "c:d c:s c:h " STRATAZIP_OPT_ARC,
        "an archive this one is built on (repeatable: a collection), named in it by its content fingerprint; for a reader, where to find it.", "", "", "references and shards"},
    {"--shards", "<n>", "c:h", "n shard archives (<out>.s1.stz ...) of about equal bytes, and <out> a catalog routing each path to its shard."},
    {"--parity", "<m>", "c:h RP", "m parity files (<out>.p1.stz ...) beside the shards, each of about one shard's size: what any m of the files held can be made again "
        "from the rest (--repair --in-place <catalog>), and the catalog."},
    {"--shard-dir", "<dir>", "d g L i v D M SR SM RP x", "where shards and parity files are looked for when not beside the catalog; repeatable, a folder for each disk they lie on."},
    {"--upgrade", nullptr, "C", "lasting names for the commits, as it compacts."},
    // every command
    {"-j", "<threads>", "*", "worker threads, at most (default 0: all).", "", "", "every command"},
    {"--memory", "<size>", "*",
        "the memory budget (MiB, or with K, M, G or T: --memory=12G); otherwise what the system says is available, or a container's limit. Making keeps to it: at levels 7 to 10 with smaller tables, for a file up to a few percent larger. Reading takes fewer threads, but at least what one block needs."},
    {"--strict", nullptr, "*", "refuse, writing nothing, where something would be omitted."},
    {"-q --quiet", nullptr, "*", "no report. What was omitted, and every line with a code, is still said."},
};
#undef STRATAZIP_OPT_ARC

// Is w one of the words of a list (words parted by spaces)?
inline bool
has(const char* lst, const char* w) {
    const size_t n = std::strlen(w);
    for (const char* p = lst; n && (p = std::strstr(p, w)); p += n)
        if ((p == lst || p[-1] == ' ') && (p[n] == ' ' || p[n] == 0)) return true;
    return false;
}
inline const opt* fndopt(const char* w) { for (const opt& o : opts) if (has(o.nam_, w)) return &o; return nullptr; }
inline const cmd* fndcmd(const char* w) { for (const cmd& c : cmds) if (has(c.nam_, w)) return &c; return nullptr; }
inline const cmd* keycmd(const char* k) { for (const cmd& c : cmds) if (!std::strcmp(c.key_, k)) return &c; return nullptr; }

// Does an option go with a command of this key and kind (knd: "" where the command has none)? A bare key
// in who_ takes every kind of it; a kind is taken by its own name.
inline bool
goes(const opt& o, const char* key, const char* kind) {
    return !std::strcmp(o.who_, "*") || has(o.who_, key) || (*kind && has(o.who_, kind));
}
// Any kind of the command (what --help <command> lists).
inline bool
any(const opt& o, const char* key) {
    if (goes(o, key, "")) return true;
    const size_t n = std::strlen(key);
    for (const char* p = o.who_; *p;) {
        if (!std::strncmp(p, key, n) && p[n] == ':') return true;
        p = std::strchr(p, ' ');
        if (!p) break;
        ++p;
    }
    return false;
}

} // namespace stratazip::opt

#endif
