// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Steven Thomas Holden
//
// This file is part of StrataZip. StrataZip is free software: you can redistribute it
// and/or modify it under the terms of the GNU Affero General Public License, version 3,
// as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
// see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
//
// codes.h: the codes every message carries (22.140, R1a).
//
// A code is three TLAs, subject << detail >> outcome: the thing the message is about, what about
// it, what happened (filbsyomt: a file, busy, left out). Its name is the same chain read the other
// way round, in capitals (OMITTED-BUSY-FILE), made from the legends below, so the two never drift. The
// outcome fixes the exit status, so the exit table is the outcome legend. The sentence a message
// prints stays plain words; the code closes its line in brackets.
//
// Forward-only: a code is never renamed or reused. A changed meaning (a warning become a refusal)
// gets a new code; the old one stays in the table, marked retired. Every code printed must be in
// the table (cod::chk, in a self-test session), and every code in it printed somewhere (the
// self-test's codes line, and lab/codes.py, which also writes the guide's table from this file).
#ifndef STRATAZIP_CODES_H
#define STRATAZIP_CODES_H

#include <cstring>
#include <QString>

namespace stratazip::cod {

struct tla { const char* t_; const char* w_; };

// What a message is about.
inline constexpr tla sbj[] = {
    {"arc", "ARCHIVE"},  {"cmt", "COMMIT"},   {"dir", "DIR"},     {"drv", "DRIVE"},
    {"fil", "FILE"},     {"key", "KEY"},      {"lck", "LOCK"},    {"mnt", "MOUNT"},
    {"nam", "NAME"},     {"opt", "OPTION"},   {"out", "OUT"},     {"pth", "PATH"},
    {"run", "RUN"},      {"sel", "SEAL"},     {"src", "SOURCE"},  {"mbr", "MEMBER"},
    {"jrn", "JOURNAL"},  {"mem", "MEMORY"},                                         // R1a-1's sweep, batch 2
    {"sgn", "SIGNATURE"}, {"rnd", "RANDOM"},                                        // batch 3
    {"del", "DELETION"}, {"cfl", "CONFLICT"}, {"frk", "FORK"},    {"rmt", "REMOTE"},     // batch 4
    {"cch", "CACHE"},    {"wch", "WATCH"},
    {"shd", "SHARD"},    {"prt", "PARITY"},    {"cat", "CATALOG"},  {"rte", "ROUTE"},   {"srh", "SEARCH"},     // batch 5
    {"ref", "REFERENCE"}, {"ctl", "CONTROL"}, {"cmp", "COMPACTION"}, {"wtr", "WRITER"},
    {"cmd", "COMMAND"},                                                             // batch 6
    {"own", "OWNER"},                                                               // R1e-2
    {"exc", "EXCLUSION"},                                                           // R1f
    {"stt", "STATE"},                                                               //
    {"whr", "WHERE"},                                                               //
};
// What about it.
inline constexpr tla dtl[] = {
    {"bsy", "BUSY"},     {"cls", "CLOSED"},   {"ent", "ENTERED"}, {"fld", "FOLDED"},
    {"kat", "KAT"},      {"lng", "LONG"},     {"mis", "MISSING"}, {"net", "NETWORK"},
    {"not", "NOT"},      {"prt", "PARTIAL"},  {"spc", "SPECIAL"}, {"stp", "STOPPED"},
    {"str", "STRICT"},   {"unr", "UNREADABLE"}, {"unw", "UNWRITABLE"}, {"utf", "NOT-UTF8"},
    {"knd", "KIND"},     {"uns", "UNSAFE"},   {"prv", "PRIVACY"}, {"flg", "FLAGS"},       // R1a-1's sweep, batch 1
    {"dmg", "DAMAGED"},  {"trn", "TRUNCATED"}, {"new", "NEWER"},  {"old", "OLDER"},       // batch 2
    {"irr", "IRREPARABLE"}, {"low", "LOW"},   {"alc", "ALLOCATION"},
    {"wrg", "WRONG"},    {"mlf", "MALFORMED"}, {"xst", "EXISTS"}, {"lst", "LAST-WAY"},    // batch 3
    {"lim", "LIMIT"},    {"frn", "FOREIGN"},  {"dfr", "DIFFERENT"}, {"bad", "BAD"},
    {"cpy", "COPIES"},   {"sam", "SAME"},
    {"mny", "MANY"},     {"kpt", "KEPT"},     {"add", "ADDED"},   {"skp", "SKIPPED"},     // batch 4
    {"cnx", "CONNECTION"}, {"unk", "UNKNOWN"}, {"pas", "PASS"},   {"rpl", "REPLACED"},
    {"pol", "POLLING"},  {"chg", "CHANGED"},
    {"lck", "LOCK"},     {"plt", "PLATFORM"}, {"clk", "CLOCK"},                         // batch 5
    {"arg", "ARGUMENTS"}, {"val", "VALUE"},   {"cmb", "COMBINATION"}, {"blk", "BLOCK"},     // batch 6
    {"pln", "PLAIN"},                                                                 // R1e-1
};
// What happened, and the exit status it gives.
struct otc { const char* t_; const char* w_; int sts_; const char* mng_; };
inline constexpr otc out[] = {
    {"nte", "NOTE",    0, "said for the record; nothing changes"},
    {"wrn", "WARNING", 0, "done, and worth knowing"},
    {"omt", "OMITTED", 4, "done, but not whole: something omitted, named"},
    {"fal", "FAILED",  1, "failed, or nothing found"},
    {"rpr", "REPAIR",  3, "done, but the archive needs --repair: nothing lost, or the tree before the damage read"},
    {"rfs", "REFUSED", 2, "not done: nothing written"},
    {"usg", "USAGE",   2, "the command line is wrong: nothing done"},
};

// The table: code, cause, what to do. Kept in the order of the guide: by subject, then code.
struct ent { const char* c_; const char* why_; const char* do_; bool ret_ = false; };
inline constexpr ent all[] = {
    {"arcbsyrfs", "another writer holds the archive (a writable mount, a watch, a sync or a compaction): nothing written", "run it again when the other writer is done; --umount a writable mount"},
    {"arcdfrrfs", "the two archives are not copies of one archive (their bases differ: a compaction makes a new one), so they cannot be merged", "sync the folder into the one you keep instead"},
    {"arcdmgfal", "a block, record or header of the archive was found damaged once reading had begun (its CRC, a length, a field out of range)", "-v says how much; --repair mends it if the archive has recovery records (-r), --salvage keeps every file that still reads"},
    {"arcdmgrfs", "a writer met an archive that needs --repair (a commit, the properties or a header read from its copy): nothing was written over it", "--repair <archive> <copy>, then write to the copy"},
    {"arcdmgrpr", "the archive is damaged, but nothing is lost: a commit, the properties or a header read from its copy, damage the recovery records mend, a byte no decoder reads, or the recovery records' own parity", "--repair <archive> <copy> writes it back whole"},
    {"arcirrfal", "--repair cannot mend the damage: no recovery record, or more damage in a group than its recovery records cover", "--salvage <archive> <new> keeps every file that still reads; an older copy of the archive"},
    {"arckndrfs", "the archive is the wrong kind for the command: one stream where a directory archive is needed, or the other way round, or a pipe where a file is needed", "use the command for its kind (-d for both; --list, --log and the journal's commands for a directory archive in a file)"},
    {"arckptwrn", "an option that shapes only a new archive was given with one that exists, which keeps what it was made with (its recovery records, its block size): done, without it", "-c makes a new archive with it; --info says what this one keeps"},
    {"arcmisfal", "a drive's archive was deleted, or another file put in its place, while it was mounted: the drive held the last copy, and commits no more into it", "--umount the drive: it writes all it holds to a new file beside the path (the line names it); move that where it belongs"},
    {"arcmisrfs", "the archive named is not there; a --sync or --watch says it of the archive this machine remembers for the folder, and makes no new one in its place", "check the path, or mount its disk; --new makes a new one"},
    {"arcmiswrn", "a drive's archive was moved while it was mounted: the drive goes on writing into it where it is now", "nothing to do; --compact and later mounts take the new path"},
    {"arcnewrfs", "the archive holds what a later version wrote, which this version cannot read, or cannot write back without losing it", "update StrataZip; this version still reads what it can, and writes nothing over what it cannot keep"},
    {"arcnotrfs", "the file named is not a StrataZip archive", "check the path; a damaged header is --repair's or --salvage's"},
    {"arcoldrfs", "the archive is format 9 (StrataZip 1.1's), which has no journal, lock, sync, writable mount, index or merge", "--compact <archive> makes it format 11 (StrataZip 1.1 then no longer opens it)"},
    {"arcrplrfs", "another archive stands at the path than the one this folder syncs with, as this machine remembers it, or a running watch saw it: nothing was written into it (a watch ends)", "put the right archive back (or mount its disk) and run it again; --new goes on with the one that is there"},
    {"arcrplwrn", "a --sync or a watch found another version of its archive at the path, written elsewhere, without the last commits made here (a sync service does this when two machines wrote at once): it went on with that one", "if the service kept the other version beside it as a conflicted copy, --sync or --merge takes in what it holds"},
    {"arctrnfal", "the archive ends before its records do: a copy cut short, or a write that stopped", "copy it whole again; -v says where it ends, --salvage keeps what is there"},
    {"arcunrfal", "the archive could not be read once reading had begun (an I/O error, or a seek it refused)", "check the disk or the device it is on; -v reads it all"},
    {"arcunrrfs", "the archive cannot be opened for reading", "check its permissions"},
    {"arcunwfal", "the archive could not be written once writing had begun (the disk full, an I/O error); a commit not whole is not kept", "free space or fix the device, then run it again: the archive holds its last whole commit"},
    {"arcunwrfs", "the archive cannot be opened to write (its permissions, or a read-only file system)", "check its permissions and the file system's"},
    {"catkndrfs", "a shard catalog was given to a command that does not take one (yet): nothing done", "give the command a shard, or use a command the catalog takes (--list, -d, --get, --search, --similar, --diff, -v, --info, --mount, --add-shard)"},
    {"catnotrfs", "a shard catalog was wanted, and this is an archive that is not one: nothing done", "name a catalog, or another path for a new one"},
    {"cchaddnte", "a remote sync keeps a whole copy of the far archive on this machine, and has just made it (said once)", "nothing to do; it may be removed when no sync runs: the next one then fetches the archive whole"},
    {"cchunrfal", "the remote sync's local copy (its cache) could not be read", "check the cache folder ($STRATAZIP_CACHE, else the user's cache folder); removing the copy makes it fetch again"},
    {"cchunwfal", "the remote sync's local copy (its cache) could not be written, synced, set aside or copied", "free space, or check the cache folder's permissions ($STRATAZIP_CACHE, else the user's cache folder)"},
    {"cflkptfal", "a change made on both sides that could not be merged: both kept, the other beside it under a .stz-conflict- name", "keep the one you want and remove the other; the next sync records it"},
    {"cmdargusg", "a command was given the wrong number of paths (or none where it needs some): nothing done", "the line gives the command's own form; --help <command> gives its form, --help all every command"},
    {"cmdmisusg", "words were given, but no command among them: nothing done", "--help gives the first commands to know, --help all every one"},
    {"cmdmnyusg", "two commands were given in one line: nothing done", "one command at a time; --help <command> gives its form"},
    {"cmpunwfal", "the compaction failed, and the archive is as it was (what the command wrote before it stands)", "--compact <archive> again; the reason says why"},
    {"cmtclknte", "the archive's last commit is dated ahead of this machine's clock: one of the clocks is wrong", "check this machine's clock"},
    {"cmtdfrrfs", "--expect-commit: the archive's commit of that number is not the one expected (another history, or a copy rolled back and written again)", "check where the archive came from; the number and commit you expected are the last ones you trusted"},
    {"cmtmisfal", "--log <archive> <path>: no commit the archive holds touched that path", "--list shows what it holds; a compaction starts the history again"},
    {"cmtmisrfs", "there is no such commit in the archive: nothing done", "--log lists the commits it holds"},
    {"cmtoldrfs", "the archive has come less far than it had (as --expect-commit says, as this machine remembers it, or as a watch wrote it): an older copy was put in its place, or its end is damaged (the message says which)", "check where the archive came from: nothing was written. A damaged end: --repair --with a copy. --accept-older goes on from this one"},
    {"cmtoldwrn", "the archive read has come less far than this machine left it at that path: an older copy was put in its place, or its end is damaged (said once)", "put the newer one back if it was not meant, or --repair --with a copy; a command that writes into it refuses until --accept-older"},
    {"cmtunwfal", "a commit could not be written; the archive holds the one before it", "check the disk; what was written since is in the mount's log"},
    {"cmtwrgnte", "the archive's newest commit index does not match its tree (a writer's wrong word): opened by the whole replay instead", "nothing to do; --compact writes it again"},
    {"ctlcnxfal", "the drive's control socket did not answer the command", "check the mount is still running; run it again"},
    {"ctlunwwrn", "the drive is mounted, but its control socket could not be made: locks cannot be opened or shut on this mount", "set XDG_RUNTIME_DIR to a short folder of yours, or open locks with -p at --mount"},
    {"delmnyrfs", "the sync would delete more than half of the archive's files (and at least five): a folder emptied by mistake, or a drive not mounted, must not empty the archive", "if that is meant, run it again with --confirm-deletions"},
    {"diroldnte", "a .stratazip folder an older build left inside the tree: nothing reads it now, and it is left alone", "delete it when you like"},
    {"dirprvomt", "a folder in the tree that macOS's privacy settings keep from this program", "allow the terminal (or the program running it) in System Settings, Privacy & Security, Files and Folders or Full Disk Access"},
    {"dirrplnte", "the folder is not the one this archive last synced at its path (deleted and made again, or another one): met as a new folder, nothing deleted", "nothing to do, if that is meant"},
    {"arcprvnte", "the archive holds, in clear, a file or folder that not everyone may read, so the archive was made readable by its owner alone", "chmod it if others may read what it holds: it is not changed again until something private is added; --seal keeps it from whoever holds a copy"},
    {"dirunromt", "a folder in the tree cannot be opened (its permissions)", "give read and search permission, or --exclude it"},
    {"drvblknte", "the drive's archive has large blocks: a random read decodes a whole block", "for an everyday drive, make the archive with -b 4096"},
    {"drvbsyrfs", "the drive cannot be unmounted: something is using it (or it is not a mount): still mounted", "close what is open in it, then --umount again"},
    {"drvcnxfal", "the drive's connection to the kernel (FUSE) failed while serving: the mount ended", "--mount it again; a writable mount's journal holds every commit made"},
    {"drvdfrrfs", "the paths given are on different drives: nothing done", "one command per drive"},
    {"drvmisrfs", "the path is not in a StrataZip drive of this user's (no control socket there): nothing done", "--mount the archive first, or name a path inside the mount"},
    {"drvpltrfs", "the drive cannot be made on this system (FUSE is not there: on Linux, fuse3; elsewhere the drive is planned): nothing done", "install fuse3 on Linux; every other command works everywhere"},
    {"drvunwrfs", "the drive cannot be written: the folder refused the mount, or the mount is read-only: nothing done", "mount on an empty folder of yours; --rw to write on it"},
    {"excaddwrn", "a file the archive was told to leave out was put in it on the drive (said as it is committed, and at the unmount if it is still there)", "if it should not be there, delete it on the drive, then --compact (its earlier versions go too)"},
    {"excchgnte", "what the archive remembers to leave out has changed: --exclude added to it, or --no-exclude took from it (said once, when it changes)", "nothing to do; --info lists it, --no-exclude <glob> takes one back"},
    {"excclsrfs", "the archive remembers what is to be left out of it in a list under a lock not open here (or one a later version wrote), or would have to: a file it was told to keep out could go in, so nothing was written", "give the key (-p, --key)"},
    {"exclimwrn", "the exclusions given are too long a list for the archive to remember (32 KiB): this command kept to them", "give them again each time, or say the same with fewer globs"},
    {"excmisrfs", "--no-exclude named an exclusion the archive does not remember: nothing written", "give it as --info lists it"},
    {"filbsyomt", "a file changed while it was read, so no consistent copy was taken", "it is taken at the next pass once it is still; stop the program writing it, or snapshot it first"},
    {"filchgrfs", "more than half of the archive's files changed in one pass (and at least five), most of them turned to noise, as a program that encrypts files leaves them: nothing written, the archive holds them as they were", "look at the files named; if it is meant, run it again with --confirm-changes"},
    {"filprvomt", "a file in the tree that macOS's privacy settings keep from this program", "allow the terminal (or the program running it) in System Settings, Privacy & Security, Files and Folders or Full Disk Access"},
    {"filspcomt", "a device node, FIFO or socket that this user cannot make here", "extract as root, or with --same-owner where allowed"},
    {"filunromt", "a file in the tree cannot be read (its permissions, or an I/O error)", "give read permission, or --exclude it; --strict refuses instead"},
    {"filxstomt", "a file in the folder is not the archive's, and was left as it is (--skip-existing), or it is the archive being read, which is never written over", "--overwrite to have the archive's; extract the archive's own older copy into another folder"},
    {"filxstrfs", "files in the folder extracted into are not as the archive has them: they are named, and nothing is written", "--overwrite replaces them, --skip-existing leaves them, or extract into another folder"},
    {"frkskpnte", "a file beside the archive looks like a conflicted copy of it, but was not merged (the reason follows): left as it is", "if it is not a copy of this archive, move or rename it"},
    {"jrndmgfal", "the journal is damaged and -v found no way to mend it: the commits after the damage are out of reach", "--salvage <archive> <new> keeps every file that still reads; readers show the tree before the damage"},
    {"jrndmgrfs", "a writer met a damaged journal: writing would cut off the commits after the damage, so nothing was written", "--repair <archive> <copy> with recovery records; without, --salvage <archive> <new>"},
    {"jrndmgrpr", "the journal is damaged: the commits after the damage are out of reach, and what was read is the tree before it", "--repair <archive> <copy> mends it from recovery records; --salvage keeps every file that still reads"},
    {"jrnprtnte", "an archive not opened for some days, on a slow disk or a cloud mount: its older commits are due to be read again, and a command's second was not enough for all of them", "nothing to do: the commands after it go on; -v reads all of it now"},
    {"jrntrnnte", "bytes past the last commit that no commit accounts for: a write cut short before its commit (a crash, a full disk), or a newest commit whose own records are damaged past reading, which leaves the same", "after a crash nothing: nothing committed is lost, and the next writer cuts it. If --log ends sooner than it did, --repair --with a copy of the archive"},
    {"jrnlimrfs", "a journal entry would hold more than it can (members, or its header's size): nothing written", "write fewer paths at once"},
    {"keykndrfs", "the key given is the wrong kind for the work: verifying both signatures needs the signer's hcy4pub key, which carries the ML-DSA-65 half", "give the signer's .pub file of the hcy4pub kind"},
    {"keymisrfs", "a password or key the command needs was not given: a new lock's ways in, a way to add, a password file's line, or a terminal to ask on", "give -p (or --pwfile), --key or --to as the message says"},
    {"keymlfrfs", "a key given is not well formed: a public key, a paper key, a secret key file or a key id that does not read as one", "check the key's text or file; a paper key has 56 letters and a checksum"},
    {"keynewrfs", "a key file written by a later version, which this version cannot read", "update StrataZip"},
    {"keysamwrn", "ways in were removed, but the lock's key is the same: whoever had them may have kept it", "--rotate the lock if they must lose the data"},
    {"keywrgrfs", "the password or key given opens none of the locks it was meant for, or the key file's password is wrong (or the file altered): nothing done", "check the password or key; --locks lists each lock's ways in"},
    {"keyxstrfs", "--keygen never writes over a key: every archive sealed only to it would be lost with it", "choose another name, or remove the old key by hand if it is truly no longer needed"},
    {"lckaddrfs", "the second copy made a lock the first does not have: merging a new lock comes in a later version", "seal again in the first copy, or sync the second's folder into it"},
    {"lckclsnte", "a lock in the archive is not open, and holds nothing sealed", "nothing to do; -p or --key opens it"},
    {"lckclsomt", "a lock in the archive is not open, so what it holds is not read or written", "give its password with -p or its key with --key; --locks lists them"},
    {"lckclsrfs", "a lock not open here would be written past or into: nothing written (on a drive: a new file at the top, everything else being under a lock not open)", "give its password (-p) or key (--key), on a mount with --unlock; for --sync and --mount --rw, --plain-ok to write anyway"},
    {"lckdmgfal", "a lock's key record is damaged or does not agree with the archive: what the lock holds is out of reach", "-v says how much; --repair if the archive has recovery records"},
    {"lckfrnrfs", "a key record of another archive met by a writer: nothing written", "a lock belongs to its archive; seal again in this one"},
    {"lcklimusg", "a lock's limits: a name of 1 to 64 bytes, 1 to 1024 ways in", "shorten the name, or give fewer ways"},
    {"lcklstrfs", "removing these ways would leave the lock with none: nobody could open it again", "add a way first (--relock --add-password or --to), or --rotate"},
    {"lckmisrfs", "no lock by that name in the archive; or a sync was given a password or key, and there is no lock to hold what it writes (an archive not there yet): nothing written", "--locks lists them; -c <folder> <out> -p makes an archive sealed whole"},
    {"lckmiswrn", "a password or key was given to a writer, and the archive has no locks: it opened nothing, and what was written is in clear", "--seal <archive> <path>... --lock <name> locks what should be, or -c <folder> <out> -p makes the archive sealed"},
    {"lckmnyrfs", "everything in the archive is under a lock, several hold something, and none is for the new path: which is meant is not known, so nothing was written", "--lock <name> says it, once; --seal <archive> . --lock <name> says it in the archive, for good; --plain-ok has it in clear"},
    {"lcknewomt", "a lock sealed with a cipher or key exchange from a later version: not opened, what it holds omitted, the rest read", "update StrataZip to open it; --strict refuses instead"},
    {"lcknewrfs", "a writer met a lock from a later version, which it cannot write past without losing it: nothing written", "update StrataZip"},
    {"lckxstrfs", "the archive has a lock of that name already: nothing done", "unlock it and seal under it, or give the new lock another name"},
    {"mbrclsfal", "no member by that path where this version could look: a lock not open may hold it", "give the lock's password (-p) or key (--key); --locks lists them"},
    {"mbrdmgfal", "a file read from the archive is not what was archived: its bytes do not give its SHA-256 (nothing wrong is written; the drive refuses the read)", "-v says what else is damaged; --repair if the archive has recovery records"},
    {"mbrkndrfs", "the member named is a folder or a link where a file is needed", "--get a folder into a directory; a link is listed by --list"},
    {"mbrkptwrn", "a mode or an owner given to one path on both sides of a merge, and not the same: a path has one, so the first copy's (or, in a sync both ways, the folder's) was kept, and the other is named", "set it again if the other was meant; the next sync records it"},
    {"mbrmisfal", "no member by that path in the archive (at the commit read), or nothing that answers --where", "--list shows what it holds"},
    {"mbrmisrfs", "the member the command starts from is not in the archive: nothing done", "name a path --list shows"},
    {"mbrnewomt", "a member holds a field a later version wrote that this version must read to extract it faithfully: omitted, the rest extracted", "update StrataZip to extract it; --strict refuses instead"},
    {"memalcfal", "memory could not be had for a buffer the work needs", "close something, or run it again with fewer threads (-j)"},
    {"memlowrfs", "not enough memory to start: the archive's level needs more than the machine has (or --memory allows), or the system says memory is under critical pressure", "close something, use a lower level, or set --memory=N; nothing was written"},
    {"mntentnte", "a file system mounted inside the tree, entered", "--one-file-system stops at every mount"},
    {"mntnetomt", "a network or FUSE file system mounted inside the tree, not entered", "--cross-mounts enters it"},
    {"mntstpnte", "a file system mounted inside the tree, not entered: --one-file-system", "leave out --one-file-system to enter it"},
    {"namfldfal", "two names in the archive that this folder's file system takes for one, met once writing had begun: stopped before the second replaced the first", "write onto a file system that keeps both names (ext4, a case-sensitive APFS volume), or rename one where the archive was made"},
    {"namfldnte", "pairs of names in the tree that a file system ignoring case, Unicode form or trailing dots would take for one: the archive keeps both", "rename one to keep both everywhere"},
    {"namfldrfs", "two names in the archive that this folder's file system takes for one", "extract into a folder on a file system that keeps both (ext4, a case-sensitive APFS volume)"},
    {"namunsrfs", "a name this command would write holds what it cannot keep (a line break): nothing done", "rename it"},
    {"namutfnte", "the archive now holds a name that is not valid UTF-8 (or begins with a byte order mark), kept as its bytes: StrataZip 1.2 and earlier refuse such an archive, for they would write the name out as another (said once)", "nothing, unless an older StrataZip must read it: then --strict, which refuses, and rename what it names"},
    {"namutfomt", "a name that is not valid UTF-8 (or begins with a byte order mark), left out with --format 9, which an older StrataZip reads; with --strict nothing is written", "rename it, or leave --strict or --format 9 out"},
    {"optcmbusg", "an option that does not go with this command, or with another option given: nothing done", "the line says what it goes with"},
    {"optmisusg", "the command needs an option that was not given: nothing done", "give it (the line names it)"},
    {"optmnyusg", "an option given more times than the command takes it: nothing done", "give it once (--diff takes --at twice: the old side's, then the new side's)"},
    {"optunkusg", "a word that starts with - is no option StrataZip knows: nothing done", "--help all lists the options, --help <command> one command's; a path that starts with - is written ./-name"},
    {"optvalusg", "an option's value is not one it takes, or the option was given none: nothing done", "the line says what it takes"},
    {"outflgfal", "a file in the output is locked by its flags (chflags: uchg, schg or append-only)", "chflags nouchg (or noschg, as root) on it, or write elsewhere"},
    {"outkndrfs", "the output named is the wrong kind for what is written: a folder for one stream, or standard output for a folder", "name a file for one stream and a directory for a folder"},
    {"outprvrfs", "the output folder is one that macOS's privacy settings keep from this program", "allow the terminal in System Settings, Privacy & Security, or write elsewhere"},
    {"outsamrfs", "the output named is the input itself, and the command writes a new file: nothing done", "give the new file another name"},
    {"outunwfal", "the output could not be written once writing had begun (the disk full, an I/O error, something in the way); what was written whole stays", "free space, fix the device or move what is in the way, then run it again"},
    {"outunwrfs", "the output cannot be written there (its permissions, or a folder in the way)", "check the folder's permissions"},
    {"outxstrfs", "the output named is there already, and a new file would take its place: nothing done", "--replace to replace it, or give another name; to add to an archive that keeps history, --sync"},
    {"ownaddnte", "a one-way sync into an archive that held no owners records them now, user and group names included (for a sealed path, under the seal)", "nothing to do; if the names should not be in it, --compact <archive> --no-owners takes them out, and the archive then keeps them out"},
    {"prtdmgrpr", "a parity file, or the catalog's list of the set, cannot be read as one, or is of another set: nothing is lost, and fewer files' loss can be survived", "--repair --in-place <catalog> makes it again"},
    {"prtirrfal", "more of a catalog's files are lost or damaged than its parity can give back; what could be was", "the line names them; a copy of the file, given to --repair --with, may do"},
    {"prtmisrfs", "--repair --in-place of a catalog that is not there or not whole, and no parity file of it is here", "name the folder they are in (--shard-dir), or put a copy of the catalog back"},
    {"prtmisrpr", "a parity file the catalog lists was not found: nothing is lost, and fewer files' loss can be survived", "put it back beside the catalog, or --repair --in-place <catalog> makes it again"},
    {"prtoldnte", "shards have had commits since the parity was made: a lost one comes back as it was then", "--reparity <catalog> covers them, as often as you like"},
    {"prtoldwrn", "a shard was written anew since the parity was made (a compaction): it is not covered, and cannot help the others", "--reparity <catalog>, now"},
    {"pthkndrfs", "the path is not the kind this command takes (the drive's top folder itself cannot be sealed): nothing done", "name what is in it"},
    {"pthlngomt", "a path longer than the system lets a program open", "shorten the folders above it"},
    {"pthunsfal", "a path in the archive that would climb out of the output folder (.., an absolute path); nothing is written outside it", "the archive was made to mislead, or is damaged: -v and --list show it"},
    {"pthplnwrn", "new paths were written in clear in an archive with locks, and no lock says whether that was meant (or part of the archive on a drive is in clear)", "--list with no key shows all that is in clear; --seal <archive> <path>... --lock <name> puts it under a lock, then --compact drops the plain copies"},
    {"refdmgfal", "a reference's file does not read as its blocks need (the reference is damaged, or another archive)", "give the reference the archive was built on; -v it"},
    {"reflckrfs", "a reference holds locks, and a reference must be readable without a key: nothing done", "build on an archive with no locks"},
    {"reflimusg", "more references than an archive can name (255): nothing done", "build on fewer, or on a collection made of them"},
    {"refmisfal", "a block needs a file of a reference that is not given, so what it holds was not read", "give the reference with --ref, or put it beside the archive"},
    {"refmisrfs", "the archive is built on a reference that is not here, and this command must read all of it: nothing written", "give the reference with --ref, or put it beside the archive"},
    {"refmiswrn", "the archive is built on references that were not found: blocks that need them will not read", "give them with --ref, or put them beside the archive"},
    {"refunrrfs", "a reference named cannot be opened or read: nothing done", "check the path and its permissions"},
    {"rmtchgfal", "the far archive changed while this sync ran (another machine's commit or compaction): nothing was written there", "run it again"},
    {"rmtcnxfal", "the connection to the far side broke once the sync had begun: nothing past it was written there", "check the network and run it again"},
    {"rmtcnxrfs", "the far side could not be reached, or did not answer as stratazip --serve: nothing written", "check ssh to the host, and that stratazip is installed there (--remote-cmd names it)"},
    {"rmtdmgfal", "what crossed the connection did not read whole as an archive or as commits after the far side's: nothing was written there", "run it again; if it recurs, -v both archives"},
    {"rmtmlfusg", "a remote archive is written ssh://[user@]host[:port]/path", "check the address"},
    {"rmtoldrfs", "the far side, an older StrataZip, refused, and said why without a code", "read its reason; updating StrataZip there gives it a code"},
    {"rmtunkrfs", "the far side did not understand a request: the two sides are different versions", "use the same version of StrataZip on both"},
    {"rndunrfal", "the system gave no random numbers, which every key and seal needs", "check the system's random source (getrandom, /dev/urandom)"},
    {"rtedmgfal", "the catalog's route is damaged (cut short, or a line that does not read)", "make the catalog again with --add-shard from its shards"},
    {"rtenewrfs", "the catalog's route is of a later version than this one reads", "update StrataZip"},
    {"rteoldomt", "paths the catalog routes to a shard are no longer in it (the shard changed after it was added): they were not written", "--add-shard <catalog> <shard> refreshes the route"},
    {"runprtomt", "the run finished what it could; the things named above were omitted", "see each line's own code"},
    {"runstrrfs", "--strict, and something would have been omitted", "fix what is named, or drop --strict"},
    {"selcpywrn", "the plain (or old key's sealed) copies stay in the file until --compact, and in any older copy of it, such as a backup", "--compact with the lock open; replace or destroy older copies"},
    {"selkatrfs", "a seal primitive failed its known-answer self-check, so nothing is sealed or signed", "report it: the build or the machine computes it wrongly"},
    {"sellimusg", "more paths than one seal, unseal or rotation takes at once: nothing done", "do it in parts"},
    {"selmisrfs", "the path named is not sealed: nothing to unseal, nothing done", "--list shows the sealed paths of open locks"},
    {"selxstrfs", "the path named is sealed already (under this lock or another): nothing done", "--unseal it first to seal it under another lock"},
    {"sgnbadfal", "a signature does not check: the archive is not what was signed", "treat the archive as altered; an older copy, or ask its signer"},
    {"sgndmgfal", "a signature record is damaged (its length, its count, a signature of the wrong size, two by one key)", "-v says what else is damaged; the archive's signer can sign it again"},
    {"sgnmisfal", "no good signature by the key given: the archive is not signed, or not by this key, or one of the two signatures is missing", "check the key is the signer's; --info says how far signatures reach"},
    {"sgnmisomt", "the archive was signed, and what was written now is not (or a compaction folded what the signature covered): it is not signed as it stands", "--sign <key> <archive>, or give --sign-with to the command that compacts"},
    {"sgnmisrfs", "--sign-with was given, but the archive does not end signed by that key, and nothing was written to sign", "--sign <key> <archive> signs it as it stands"},
    {"sgnnewrfs", "a signature record or algorithm of a later version, which this version cannot check", "update StrataZip"},
    {"sgnoldrfs", "a signature record of the first version (development builds before 1.2), which this version does not check", "--sign the archive again"},
    {"sgnunwfal", "the work was done but its signature could not be made or written: the archive stands unsigned", "--sign <key> <archive> signs it as it stands"},
    {"shddfromt", "another archive stands where the catalog's shard should be (its id is not the one listed): its paths were not reached, the other shards' were", "put the right shard there; --add-shard refreshes the catalog if the shard was replaced on purpose"},
    {"shddfrrfs", "another archive stands where the shard that holds what was asked for should be: nothing done", "put the right shard there; --add-shard refreshes the catalog if the shard was replaced on purpose"},
    {"shdmisomt", "a shard the catalog lists was not found (beside the catalog or in --shard-dir): its paths were not reached, the other shards' were", "put the shard beside the catalog, or name its folder with --shard-dir"},
    {"shdmisrfs", "the shard that holds what was asked for was not found: nothing done", "put the shard beside the catalog, or name its folder with --shard-dir"},
    {"shdmnyrfs", "what was asked for lies in more than one shard, and this command takes it from one", "-d <catalog> <out> <path> writes it from each"},
    {"shdoldrpr", "a shard ends sooner than it did when the parity was made: an older copy, or one cut short", "--repair --in-place <catalog> gives back the rest"},
    {"shdunromt", "a shard the catalog lists cannot be read: its paths were not reached, the other shards' were", "check the shard's permissions; -v it"},
    {"srckndrfs", "the input named is the wrong kind: a file where a folder is needed, or a stream where a file is needed", "name a folder to --sync, and an archive file where the command reads one"},
    {"srcmisrfs", "the input named is not there", "check the path"},
    {"srcprvrfs", "the input named is one that macOS's privacy settings keep from this program", "allow the terminal in System Settings, Privacy & Security, Files and Folders or Full Disk Access"},
    {"srcunrrfs", "the input named cannot be read (its permissions, or an I/O error)", "give read permission, or check the path"},
    {"srhdmgfal", "a search segment does not read (cut short, a piece of a bad size, out of order, its CRC)", "--index <archive> indexes its files again"},
    {"srhdmgomt", "search segments that would not read: their files were not searched, the rest were", "--index <archive> indexes their files again"},
    {"srhmisomt", "a shard has no search index: its files were not searched, the other shards' were", "--index the shard"},
    {"srhmisrfs", "the archive has no search index: nothing searched", "--index <archive> makes one"},
    {"srhnewrfs", "a search segment is of a later version than this one reads", "update StrataZip; --index writes segments this version reads"},
    {"srholdnte", "files changed or added since the search index was brought up to date: their new words are not in it", "--index <archive> brings it up to date"},
    {"srholdwrn", "the write is done, but the search index was not brought up to date with it", "--index <archive> does it"},
    {"srhprtnte", "a text file longer than 16 MiB: the search index has the words of its first 16 MiB alone", "nothing to do; --search does not find what comes after"},
    {"srhunwfal", "the search index could not be written (what was committed before it stands)", "--index <archive> again; the reason says why"},
    {"sttunwnte", "the machine's memory of what its folders sync with (~/.local/state/stratazip) could not be written; the sync itself was done", "check that folder's permissions and space, or keep it elsewhere with STRATAZIP_STATE=<folder> (off keeps none)"},
    {"wchlimwrn", "a watch could not watch every folder (the system lets a user watch only so many): a change in the others is found by the regular pass, or with the next change elsewhere", "raise fs.inotify.max_user_watches (sysctl), or --poll"},
    {"wchnetnte", "the folder watched is on a network or FUSE file system: what other machines change there is not reported, and is found by the regular pass", "nothing to do, or --poll for a pass every interval"},
    {"wchpasfal", "a pass of --watch failed (named above with its own code); the watch kept going", "see each pass's code; the next pass retries"},
    {"wchpolnte", "inotify could not be started, so --watch polls: a pass every interval", "raise fs.inotify.max_user_instances, or leave it polling"},
    {"whrunknte", "--where: some versions answer neither yes nor no, and are not shown: they stood in the archive's base, which does not say who made it, nor, after a compaction, since when and after what", "nothing to do; leave out the question they cannot answer (changed, new, grew, writer ...) to see them"},
    {"wtrdmgfal", "the writer table (.stz-wtr/) does not read, or does not hold a writer whose commits are in the archive", "-v the archive; --salvage keeps every file"},
    {"wtrdmgnte", "the writer table could not be read: writers shown by number", "-v the archive"},
};

inline const tla* tfind(const tla* b, const tla* e, const char* t) {
    for (const tla* p = b; p != e; ++p) if (!std::strncmp(p->t_, t, 3)) return p;
    return nullptr;
}
inline const otc* ofind(const char* c) {
    if (!c || std::strlen(c) != 9) return nullptr;
    for (const otc& o : out) if (!std::strncmp(o.t_, c + 6, 3)) return &o;
    return nullptr;
}
inline const ent* find(const char* c) {
    if (!c) return nullptr;
    for (const ent& x : all) if (!std::strcmp(x.c_, c)) return &x;
    return nullptr;
}
// The name: the chain read from its outcome back to its subject.
inline QString name(const char* c) {
    const otc* o = ofind(c);
    const tla* d = c ? tfind(std::begin(dtl), std::end(dtl), c + 3) : nullptr;
    const tla* s = c ? tfind(std::begin(sbj), std::end(sbj), c) : nullptr;
    if (!o || !d || !s) return QString();
    return QString("%1-%2-%3").arg(o->w_, d->w_, s->w_);
}
// The exit status a code gives; -1 for one not in the table.
inline int status(const char* c) { const otc* o = ofind(c); return find(c) && o ? o->sts_ : -1; }
// The word a line starts with, by outcome.
inline const char* word(const char* c) {
    const otc* o = ofind(c);
    if (!o) return "error";
    switch (o->sts_) { case 3: return "needs repair"; case 4: return "omitted"; case 1: return "failed"; case 0: return o->t_[0] == 'n' ? "note" : "warning"; default: return o->t_[0] == 'u' ? "usage" : "refused"; }
}
// A code carried inside a QString error (the sync's functions return their errors as text): a
// group separator, the code, then the sentence. put() moves it into a result's cod_.
inline QString cer(const char* c, const QString& t) { return QChar(0x1d) + QString::fromLatin1(c) + t; }
// cut(): the first code carried anywhere in the text (a prefix may have been put before it), taken
// out with every other marker; nullptr when it carries none.
inline const char* cut(QString& m) {
    const ent* got = nullptr;
    for (qsizetype k; (k = m.indexOf(QChar(0x1d))) >= 0;) {
        const ent* e = find(m.mid(k + 1, 9).toLatin1().constData());
        if (!got) got = e;
        m.remove(k, e ? 10 : 1);
    }
    return got ? got->c_ : nullptr;
}
// txt(): a result's message as text that keeps its code (batch 2), for a function that returns its
// error as a QString: put() takes it back out where the text becomes a result again.
template <class R> QString txt(const R& r) { return r.cod_ ? cer(r.cod_, r.msg_) : r.msg_; }
// dft(): a text that keeps the code it already carries (a reason from below), else given this one
// (batch 4: a prefix whose own kind is the fallback).
inline QString dft(const char* c, const QString& t) { QString u = t; return cut(u) ? t : cer(c, t); }
template <class R> void put(R& r, const QString& m) {
    QString t = m;
    if (const char* c = cut(t)) r.cod_ = c;
    r.msg_ = t;
}
// mac(): a code for a refusal whose reason is a Mac's (plt::eprmwhy's words): macOS's privacy
// settings, or a file's flags. The reason decides the detail; the subject stays, the outcome is the
// one its table entry gives. Elsewhere, and for any other reason, the code as given.
inline const char* mac(const char* c, const QString& why) {
    if (!c) return c;
    const bool prv = why.contains(QLatin1String("macOS's privacy settings")), flg = why.contains(QLatin1String("(chflags:"));
    if (!prv && !flg) return c;
    const bool omt = !std::strncmp(c + 6, "omt", 3);
    if (prv) {
        if (!std::strncmp(c, "src", 3)) return "srcprvrfs";
        if (!std::strncmp(c, "out", 3)) return "outprvrfs";
        if (omt) return !std::strncmp(c, "dir", 3) ? "dirprvomt" : "filprvomt";
        return c;
    }
    return !std::strncmp(c, "out", 3) ? "outflgfal" : c;
}
// cln(): a text with every code marker taken out, for a line printed as it is (batch 3: a lock's
// why, a signature's, in --locks, --verify-sig and the readers' lock lines).
inline QString cln(QString t) { cut(t); return t; }
// Damage a mend could undo (a failure's code), as opposed to a full disk or a wrong key.
inline bool mndcod(const char* c) { return c && (!std::strcmp(c, "arcdmgfal") || !std::strcmp(c, "arctrnfal") || !std::strcmp(c, "mbrdmgfal") || !std::strcmp(c, "jrndmgfal")); }
// The tag that closes a line: " [code]".
inline QString tag(const char* c) { return QString(" [%1]").arg(QString::fromLatin1(c)); }

}   // namespace stratazip::cod

#endif
