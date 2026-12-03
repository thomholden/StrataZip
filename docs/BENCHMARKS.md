# Benchmarks

Every number here was measured with one thread per tool, and every compressed file was
decompressed and compared with the original byte for byte (FLAC's, which drop the WAV
files' metadata, on their audio samples). Sizes are in bytes unless
marked. Speeds are wall-clock on the machine named below, with several runs side by side,
and are best used to compare tools with each other. Every table is built by a
script from the raw results, with no figure typed by hand.

<!-- bench:meta -->
**Machine:** Intel(R) Core(TM) i5-9400F CPU @ 2.90GHz, 6 cores, 31 GB of memory, Ubuntu 26.10, 2026-11-29. **Tools:** gzip 1.14, bzip2 1.0.8, zstd 1.5.7, brotli 1.2.0, xz 5.8.3, 7z 26.02, bzip3 1.5.3, zpaq 7.15, flac 1.5.0, bsc 3.4.1, kanzi 2.6.0, paq8px v217. StrataZip 1.2.0, built with GCC 15.3.0 and Qt 6.11.2. Every tool, StrataZip included, was run on the same machine for these tables, one thread each, several runs side by side. Run alone, levels 9 and 10 were 11 to 17% faster in both directions (on three Silesia files), so their speeds here are a little low.
<!-- /bench:meta -->

<!-- bench:standing -->
**Where StrataZip stands.** On Silesia, level 10 makes the smallest archive of every practical archiver here; paq8px -8, a research compressor near the top of the Large Text Compression Benchmark, is 15.2% smaller and takes 7 times as long to compress. cmix was not run: it needs over 30 GB of memory and runs at a few kilobytes a second. Levels 9 and 10 are slow, and decode as slowly as they encode.
<!-- /bench:standing -->

## The Silesia corpus

The standard corpus of mixed real data: text, a database, executables, XML, medical
images, an astronomical catalogue. 12 files, 211,938,580 bytes. Reproduce with:

```
bench/run.sh build/stratazip silesia
python3 bench/table.py bench/results/silesia.txt
```

The other public tables are sets of the same script: `classic`, `folders`, `audio` and
`enwik9` (`bench/run.sh build/stratazip classic folders audio`). `bench/tools.sh` builds
paq8px, bsc and kanzi at pinned versions; paq8px runs only with `BENCH_STRONG=1`. `bench/meta.sh`
records the machine and the tools' versions, and `python3 bench/pages.py bench/results` writes every
table and every figure on these pages, the README and the site from the results.

### Totals

<!-- bench:silesia -->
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

### Per file (bytes; smallest in bold)

| Input | Size | gzip -9 | bzip2 -9 | zstd -19 | zstd --ultra -22 --long | brotli -q 11 -w 24 | xz -9e | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | stz -l 4 | stz -l 6 | zpaq -m5 | stz -l 9 | stz -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dickens | 10,192,446 | 3,851,823 | 2,799,520 | 2,849,945 | 2,849,067 | 2,827,777 | 2,831,212 | 2,831,111 | 2,280,125 | 2,233,934 | 2,259,134 | 2,140,182 | 2,831,434 | 2,239,793 | 2,094,748 | 2,064,020 | 2,006,797 | **1,896,704** |
| mozilla | 51,220,480 | 18,994,142 | 17,914,392 | 15,071,672 | 14,912,855 | 13,872,265 | 13,376,240 | 13,342,812 | 15,911,902 | 15,881,570 | 15,907,194 | 12,315,592 | 12,401,401 | 12,273,841 | 12,041,060 | 9,740,272 | 9,290,028 | **6,396,506** |
| mr | 9,970,564 | 3,673,940 | 2,441,280 | 3,106,737 | 3,102,188 | 2,823,136 | 2,751,892 | 2,748,257 | 2,320,767 | 2,119,990 | 2,206,012 | 2,148,534 | 1,837,645 | 1,837,645 | 2,181,310 | 1,838,586 | 1,837,645 | **1,819,260** |
| nci | 33,553,445 | 2,987,533 | 1,812,734 | 1,664,988 | 1,578,460 | 1,519,768 | 1,449,272 | 1,741,410 | 1,484,569 | 1,425,956 | 1,210,336 | 1,396,030 | 1,797,112 | 1,197,225 | 1,251,109 | 943,695 | 901,448 | **801,100** |
| ooffice | 6,152,192 | 3,090,442 | 2,862,526 | 2,595,377 | 2,595,237 | 2,478,855 | 2,427,224 | 2,425,568 | 2,496,139 | 2,526,882 | 2,559,108 | 1,726,413 | 2,119,974 | 2,119,974 | 1,766,555 | 1,505,621 | 1,497,005 | **1,259,168** |
| osdb | 10,085,684 | 3,716,342 | 2,802,792 | 3,100,177 | 3,099,939 | 2,816,278 | 2,844,556 | 2,851,796 | 2,384,175 | 2,261,854 | 2,224,780 | 2,240,942 | 2,861,963 | 2,175,850 | 2,204,743 | 2,168,912 | 2,132,656 | **2,007,874** |
| reymont | 6,627,202 | 1,820,834 | 1,246,230 | 1,348,462 | 1,348,575 | 1,332,158 | 1,315,592 | 1,318,394 | 1,054,299 | 980,459 | 982,364 | 971,633 | 1,318,967 | 977,805 | 956,504 | 841,378 | 829,410 | **743,538** |
| samba | 21,606,400 | 5,408,272 | 4,549,759 | 3,894,675 | 3,865,420 | 3,766,340 | 3,739,524 | 3,760,480 | 3,815,315 | 3,976,068 | 3,909,928 | 3,189,022 | 3,641,349 | 3,581,060 | 3,053,823 | 2,629,104 | 2,522,981 | **1,613,358** |
| sao | 7,251,944 | 5,327,041 | 4,940,524 | 5,000,576 | 5,000,576 | 4,586,092 | 4,425,664 | 4,413,926 | 4,783,825 | 4,673,307 | 4,679,764 | 4,405,890 | 4,416,655 | 4,416,655 | 3,899,259 | 3,762,730 | 3,756,729 | **3,727,085** |
| webster | 41,458,703 | 12,061,624 | 8,644,714 | 8,679,705 | 8,430,552 | 8,428,575 | 8,368,672 | 8,388,852 | 6,942,891 | 6,786,980 | 6,448,532 | 6,180,031 | 8,798,914 | 6,415,933 | 5,666,837 | 5,463,078 | 5,169,678 | **4,590,983** |
| x-ray | 8,474,240 | 6,037,713 | 4,051,112 | 5,129,827 | 5,129,828 | 4,682,753 | 4,491,264 | 4,479,871 | 3,850,893 | 3,657,083 | 3,756,584 | 3,728,578 | 3,534,468 | 3,534,468 | 3,669,704 | 3,535,250 | 3,534,468 | **3,530,564** |
| xml | 5,345,280 | 662,284 | 441,186 | 453,209 | 451,543 | 430,566 | 434,892 | 455,003 | 359,764 | 405,877 | 393,180 | 342,833 | 455,818 | 379,762 | 326,947 | 282,880 | 280,803 | **246,460** |
<!-- /bench:silesia -->

### Reading it

<!-- bench:silesia-reading -->
- **Level 10** is smaller than every practical archiver here on 12 of the 12 files (0 of 12 counting paq8px), and 13.7% under zpaq -m5 on the corpus (33.76 MB against 39.11). It codes 64 MiB blocks with the largest tables that fit in 75% of the free memory, so a large file is seen nearly whole; `mozilla` is 22.8% under zpaq -m5 at level 10.
- **Level 9** is 11.1% under zpaq -m5 and smaller on 12 of the 12 files, 28.2% under xz -9e and 25.9% under bzip3.
- **paq8px -8** is 17.7% under level 9 on the corpus and smaller on 12 of the 12 files; it compresses at 0.006 MB/s and decompresses at 0.006.
- **The price is time.** zpaq -m5 compresses at 0.41 MB/s and decompresses at 0.41 here; StrataZip's level 9 at 0.057 and 0.063, level 10 at 0.043 and 0.065, on one thread. With the default `-j` every core works on its own block, which these single-thread figures do not show.
- **`mr` and `x-ray`** are 16-bit medical images. StrataZip finds a picture's width, byte order and header from the data and codes it with a picture coder of its own, at every level: `x-ray` is 3.4% under bzip3 even at level 4, and level 4 is the smallest of every practical archiver on `mr` and `x-ray`, decoding `x-ray` at about 5 MB/s.
- **Levels 4 and 6** decode the corpus at about 34 and 3 MB/s. Level 6 is smaller than zstd -19 on the corpus; both are the part of StrataZip with the most room to grow.
<!-- /bench:silesia-reading -->

## Structured data

Market data: Bitcoin/USDT prices from July 2017 to October 2025, 91,253 rows of time
and price, as CSV and as pairs of float64. The file is private, so this row cannot be
rerun from the repository; it is available on request to anyone who wants to check the
result.

<!-- bench:structured -->
|  | Size | xz -9e | zstd -19 | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 9 | StrataZip -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CSV | 2,209,703 | 199,764 | 240,821 | 207,015 | 271,115 | 248,029 | 275,186 | 136,537 | 136,966 | 83,768 | 83,815 | **78,216** |
| float64 | 1,460,048 | 155,144 | 243,709 | 150,829 | 253,704 | 292,702 | 292,196 | 166,129 | 110,793 | 85,957 | 85,931 | **78,426** |

Level 9 is 38.8% under zpaq -m5 on the CSV and 58.1% under xz -9e; paq8px -8 is 6.6% under level 9.
<!-- /bench:structured -->

## Sensor logs

The [Bike&Safe dataset](https://data.mendeley.com/datasets/3j9yh8znj4/3) (CC BY 4.0):
GPS, accelerometer, gyroscope and magnetometer logs from bicycle rides, 36 CSV files with
the dataset's three route photographs and README, as one tar of 47,544,320 bytes.

<!-- bench:sensor -->
|  | xz -9e | zstd -19 | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 4 | StrataZip -l 6 | StrataZip -l 9 | StrataZip -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Bike&Safe | 15,109,672 | 15,644,369 | 15,113,590 | 15,037,332 | 14,688,914 | 14,676,770 | 12,416,515 | 11,575,014 | 15,171,746 | 14,637,553 | 10,350,714 | 10,100,744 | **8,184,066** |

Level 9 is 10.6% under zpaq -m5 here.
<!-- /bench:sensor -->

StrataZip 1.0, measured on a tar of the CSV files alone,
was 6% above zpaq -m5 on it: the
new line and field model knows where each byte stands in its line and field, and what
stood there in the line above.

## Already-compressed data

JPEG photos and MP4 video are compressed already, so no general-purpose compressor gains
much. Data as dense as noise (zip, xz, encrypted data) is stored as it is at levels 1 to
9 without spending time on it; JPEG keeps a little structure, so it is still coded.
Six JPEG photographs (35,850,240 bytes as a tar) and one phone video (40,261,434 bytes):

<!-- bench:compressed -->
|  | xz -9e | zstd -19 | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 9 | StrataZip -l 10 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Photos | 35,688,572 | 35,654,843 | 35,681,598 | 36,180,624 | 35,639,473 | 35,619,556 | 35,119,868 | 35,109,654 | 35,024,991 | **34,984,740** |
| Video | 40,257,264 | 40,256,045 | 40,257,706 | 41,067,848 | 40,429,100 | 40,255,767 | 40,261,481 | 40,272,309 | 40,261,862 | **40,251,169** |

On the photos level 9 takes about 10 minutes for a 2.3% gain over the original, 0.2% under zpaq -m5. The video at level 9 comes to 40,261,862 bytes against 40,261,434; the smallest of the others, bsc -e2, to 40,255,767.
<!-- /bench:compressed -->

## DNA

The *E. coli* genome from the Canterbury large corpus, 4,638,690 bases.

<!-- bench:dna -->
|  | xz -9e | zstd -19 | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 4 | StrataZip -l 6 | StrataZip -l 9 | StrataZip -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| E. coli | 1,186,180 | 1,151,087 | 1,185,051 | 1,197,298 | 1,125,294 | 1,132,094 | 1,122,585 | 1,114,234 | 1,191,665 | 1,124,395 | 1,096,679 | 1,096,679 | **1,090,851** |

Level 9 codes it at 1.891 bits a base.
<!-- /bench:dna -->

## Audio

16-bit PCM. StrataZip's audio coder is chosen by trial at every level; FLAC at its
strongest preset, -8. FLAC drops the WAV files' metadata chunk, so its round trip was
checked on the samples; StrataZip's on every byte.

<!-- bench:audio -->
|  | Size | FLAC -8 | StrataZip -l 4 | StrataZip -l 9 | StrataZip -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|
| Ten ESC-50 field recordings, 5 s each, mono, joined | 4,410,044 | 1,880,800 | 1,784,627 | 1,784,627 | 1,784,627 | **1,716,195** |
| Pop song, 30 s, stereo, 44.1 kHz (decoded from MP3) | 5,292,162 | 3,613,378 | 3,399,952 | 3,399,952 | 3,399,952 | **3,243,773** |
| Pop song, 30 s, stereo, 44.1 kHz (decoded from MP3) | 5,292,184 | 3,095,882 | 2,851,396 | 2,851,396 | 2,851,396 | **2,770,433** |

Against FLAC -8, level 4: −5.1%, −5.9%, −7.9%.
<!-- /bench:audio -->

The ESC-50 clips (CC BY-NC) are `1-100032-A-0`, `1-100038-A-14`, `1-100210-A-36`,
`1-101296-A-19`, `1-101336-A-30`, `1-101404-A-34`, `1-103298-A-9`, `1-104089-A-22`,
`1-115545-A-48` and `1-115920-A-22`, joined in that order into one WAV. The songs are
commercial recordings and cannot be shared. Music decoded from MP3 has lost its top
frequencies and is easier to compress than a studio master. The songs were decoded afresh
for this run, so FLAC's sizes and StrataZip's both differ a little from the 1.0 page's.
FLAC decodes far faster:
StrataZip is for keeping audio, not playing it.

## The classic corpora

The Calgary and Canterbury corpora (each as one tar), the Canterbury large corpus (*E.
coli*, the King James Bible, the CIA World Factbook), and enwik8, the first 100 MB of an
English Wikipedia dump, used by the Hutter Prize and the Large Text Compression Benchmark.

<!-- bench:classic -->
|  | Size | xz -9e | zstd -19 | 7z -mx=9 | 7z PPMd -mx=9 | bzip3 | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 4 | StrataZip -l 6 | StrataZip -l 9 | StrataZip -l 10 | paq8px -8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Calgary | 3,266,560 | 851,448 | 892,271 | 853,507 | 786,255 | 807,795 | 815,866 | 712,653 | 683,863 | 856,077 | 811,852 | 646,628 | 644,661 | **571,458** |
| Canterbury | 2,826,240 | 487,252 | 511,819 | 483,746 | 571,872 | 468,196 | 469,872 | 410,709 | 363,148 | 486,341 | 425,343 | 340,341 | 339,538 | **294,163** |
| Canterbury large | 11,171,840 | 2,553,964 | 2,545,615 | 2,555,741 | 2,325,126 | 2,284,119 | 2,286,166 | 2,160,294 | 2,147,574 | 2,586,258 | 2,281,927 | 2,064,124 | 2,050,687 | **1,952,287** |
| enwik8 | 100,000,000 | 24,831,648 | 26,944,227 | 24,799,182 | 23,172,142 | 22,677,530 | 20,803,016 | 20,035,687 | 19,625,015 | 26,887,491 | 21,449,759 | 19,396,464 | **18,356,215** |  |

On enwik8 level 9 is 1.2% under zpaq -m5; level 10, which sees the file in two blocks rather than twenty-four, is 6.5% under it. paq8px was not run on enwik8, whose result the Large Text Compression Benchmark publishes.
<!-- /bench:classic -->

## Folders

A folder against its own files, and a folder of alike files. StrataZip, 7-Zip (solid) and zpaq
archive the folder as it is; the stream compressors take one tar of it, made the same way on
every machine. Silesia as one folder; and eight releases of zlib's sources (1.2.8 to 1.3.1)
side by side, the kind of folder that versions and snapshots make.

<!-- bench:folders -->
|  | Size | tar + xz -9e | tar + zstd --ultra -22 --long | tar + bzip3 | tar + bsc -e2 | tar + kanzi -l 9 | 7z -mx=9, solid | zpaq -m5 | StrataZip -l 4 | StrataZip -l 6 | StrataZip -l 9 | StrataZip -l 10 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Silesia as one folder | 211,938,580 | 48,409,156 | 52,287,844 | 47,253,314 | 48,743,848 | 41,857,889 | 48,686,776 | 39,865,338 | 46,019,378 | 41,147,388 | 34,537,208 | **33,757,025** |
| zlib's sources, eight releases | 28,497,846 | 1,465,504 | 1,480,996 | 2,997,531 | 1,721,870 | 1,422,922 | 1,460,391 | 1,355,944 | 1,373,268 | 1,373,268 | 1,151,563 | **1,144,650** |

Silesia: at level 4 the folder is 0.0% larger than its twelve files archived one by one; at level 9 the folder is 0.7% smaller than its twelve files archived one by one.

The eight releases of zlib (28,497,846 bytes): level 9 comes to 1,151,563, zpaq -m5 to 1,355,944, 7z -mx=9, solid to 1,460,391, tar + xz -9e to 1,465,504, tar + zstd --ultra -22 --long to 1,480,996.
<!-- /bench:folders -->

## enwik9

<!-- bench:enwik9 -->
|  | Size | xz -9e | zstd --ultra -22 --long | bsc -e2 | kanzi -l 9 | zpaq -m5 | StrataZip -l 10 |
|---|---:|---:|---:|---:|---:|---:|---:|
| enwik9 | 1,000,000,000 | 211,776,220 | 211,517,396 | 174,772,430 | 173,379,141 | 168,590,741 | **154,654,329** |
<!-- /bench:enwik9 -->

## Caveats

- StrataZip cuts its input into blocks (4 MiB by default; 64 MiB at level 10) so that it
  can use every core and so that damage stays local. At levels 7 to 9 blocks that resemble
  each other share a primer, so they do not start from nothing. Larger windows help most
  on large text, which is where level 10's 64 MiB blocks gain most.
- Levels 7 to 10 decompress about as slowly as they compress, as zpaq -m5 does.
- At levels 1 to 9 the archive a file makes does not depend on the machine or the number
  of threads (checked here with one thread against two), so those sizes hold anywhere.
  Level 10 sizes its tables to the free memory and records the size in the archive: on a
  machine with less memory it can come out slightly larger. Speeds depend on the machine.
- Single-threaded numbers understate StrataZip in daily use: with the default `-j`, every
  core works on its own block.
