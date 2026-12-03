#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Steven Thomas Holden
#
# This file is part of StrataZip. StrataZip is free software: you can redistribute it
# and/or modify it under the terms of the GNU Affero General Public License, version 3,
# as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY;
# see the LICENSE file. A commercial licence is also offered: see COMMERCIAL.md.
#
# rsc.py: bit errors mended from the parity a recovery record already holds. A lab: nothing here is
# the product's code.
#
# FORMAT.md's recovery record: K data shards, M parity shards over GF(256) (polynomial 0x11D), the
# coefficient of data shard i in parity shard j being 1 / ((K + j) XOR i). A shard whose CRC fails is
# taken as lost, and any M lost shards are rebuilt. So one flipped bit costs a whole shard, and
# scattered flips that touch more than M shards defeat the repair, though nearly every byte of every
# touched shard is right.
#
# This script shows that the same parity can do more, with no change to what is written:
#   1. that Cauchy code is a generalised Reed-Solomon code: with the points a_x = x XOR 255 for the
#      shards x = 0 .. K+M-1 (K + M is at most 255, so 255 is never a shard and no point is zero)
#      and the multipliers v below, the M sums  S_k = sum over x of v_x * c_x * a_x^k
#      (k = 0 .. M-1) are zero for every byte column c of a group (checked here on random data);
#   2. so each byte column can be decoded for errors at unknown places, up to M/2 of them, by
#      Berlekamp-Massey, looking for errors only in the shards whose CRCs failed, and taking a
#      shard back only when its CRC then passes;
#   3. what that is worth: the rate of scattered bit flips each way survives, by trial on a small
#      group and by the binomial tail for the format's own sizes.
#
#   python3 -I rsc.py [--trials N] [--seed S]
import math, random, sys
import numpy as np

EXP = np.zeros(1024, dtype=np.int64); LOG = np.zeros(256, dtype=np.int64)
_x = 1
for _i in range(255):
    EXP[_i] = _x; LOG[_x] = _i
    _x <<= 1
    if _x & 0x100: _x ^= 0x11D
for _i in range(255, 1024): EXP[_i] = EXP[_i - 255]
def mul(a, b): return 0 if a == 0 or b == 0 else int(EXP[LOG[a] + LOG[b]])
def inv(a): return int(EXP[255 - LOG[a]])
def gpow(a, k): return 1 if k == 0 else (0 if a == 0 else int(EXP[(LOG[a] * k) % 255]))
def vmul(vec, c):                                   # a row of bytes times one field element
    if c == 0: return np.zeros_like(vec)
    out = EXP[LOG[vec] + LOG[c]].astype(np.uint8); out[vec == 0] = 0
    return out

def encode(data, K, M):                             # FORMAT.md's parity, shard by shard
    par = np.zeros((M, data.shape[1]), dtype=np.uint8)
    for j in range(M):
        for i in range(K): par[j] ^= vmul(data[i], inv((K + j) ^ i))
    return par

def duals(K, M):                                    # the multipliers of the check sums
    v = []
    for i in range(K):
        p = 1
        for j in range(M): p = mul(p, i ^ (K + j))
        v.append(inv(p))
    for j in range(M):
        p = 1
        for j2 in range(M):
            if j2 != j: p = mul(p, (K + j) ^ (K + j2))
        v.append(inv(p))
    return v

def pt(x): return x ^ 255                           # shard x's point: never zero

def syndromes(r, v, M):                             # S[k][column]
    n, L = r.shape
    S = np.zeros((M, L), dtype=np.uint8)
    for x in range(n):
        for k in range(M): S[k] ^= vmul(r[x], mul(v[x], gpow(pt(x), k)))
    return S

def bm(s):                                          # Berlekamp-Massey: the shortest recurrence of s
    C, B, L, m, b = [1], [1], 0, 1, 1
    for n in range(len(s)):
        d = s[n]
        for i in range(1, L + 1):
            if i < len(C): d ^= mul(C[i], s[n - i])
        if d == 0: m += 1; continue
        T = C[:]; f = mul(d, inv(b))
        C = C + [0] * (len(B) + m - len(C))
        for i, bi in enumerate(B): C[i + m] ^= mul(f, bi)
        if 2 * L <= n: L, B, b, m = n + 1 - L, T, d, 1
        else: m += 1
    return C[:L + 1], L

def solve(X, s):                                    # sum_x y_x X_x^k = s_k, k < len(X)
    e = len(X); A = [[gpow(X[c], k) for c in range(e)] + [s[k]] for k in range(e)]
    for c in range(e):
        p = next((r for r in range(c, e) if A[r][c]), None)
        if p is None: return None
        A[c], A[p] = A[p], A[c]; q = inv(A[c][c]); A[c] = [mul(q, a) for a in A[c]]
        for r in range(e):
            if r != c and A[r][c]:
                f = A[r][c]; A[r] = [a ^ mul(f, b) for a, b in zip(A[r], A[c])]
    return [A[c][e] for c in range(e)]

def column(s, v, sus, M):                           # one column's errors as {shard: value}, or None
    s1 = [int(a) for a in s]
    C, e = bm(s1)
    if e > M // 2: return None
    at = [x for x in sus if not _eval(C, inv(pt(x)))]
    if len(at) != e: return None
    X = [pt(x) for x in at]
    y = solve(X, s1[:e]) if e else []
    if y is None: return None
    for k in range(e, M):                           # the syndromes not used must agree
        a = 0
        for xx, yy in zip(X, y): a ^= mul(yy, gpow(xx, k))
        if a != s1[k]: return None
    return {x: mul(yy, inv(v[x])) for x, yy in zip(at, y)}

def _eval(C, z):
    a = 0
    for i, c in enumerate(C): a ^= mul(c, gpow(z, i))
    return a

def trial(K, M, L, p, rng):                         # one group under bit flips at rate p
    n = K + M
    data = rng.integers(0, 256, (K, L), dtype=np.uint8)
    good = np.vstack([data, encode(data, K, M)])
    bits = rng.random((n, L, 8)) < p
    r = good ^ np.packbits(bits, axis=2).reshape(n, L)
    sus = [x for x in range(n) if not np.array_equal(r[x], good[x])]   # what the shard CRCs say
    ers = len(sus) <= M
    S = syndromes(r, duals(K, M), M); v = duals(K, M)
    fix = r.copy(); refused = 0
    for c in np.nonzero(S.any(axis=0))[0]:
        e = column(S[:, c], v, sus, M)
        if e is None: refused += 1; continue
        for x, val in e.items(): fix[x, c] ^= val
    back = [x for x in sus if np.array_equal(fix[x], good[x])]          # shards whose CRC passes again
    left = len(sus) - len(back)                                         # then the usual rebuild
    wrong = sum(1 for x in range(n) if x not in sus and not np.array_equal(fix[x], good[x]))
    return len(sus), ers, left <= M, refused, wrong

def tail(n, q, t):                                  # P(Binomial(n, q) > t)
    return 1.0 - sum(math.comb(n, i) * q ** i * (1 - q) ** (n - i) for i in range(t + 1))

def limit(f):                                       # the largest rate at which f(p) >= 0.99
    lo, hi = 1e-10, 0.2
    for _ in range(60):
        mid = math.sqrt(lo * hi)
        if f(mid) >= 0.99: lo = mid
        else: hi = mid
    return lo

def main():
    a = sys.argv[1:]
    trials = int(a[a.index('--trials') + 1]) if '--trials' in a else 3
    seed = int(a[a.index('--seed') + 1]) if '--seed' in a else 20261114
    rng = np.random.default_rng(seed)
    K, M, L = 200, 20, 1024
    data = rng.integers(0, 256, (K, L), dtype=np.uint8)
    cw = np.vstack([data, encode(data, K, M)])
    print('1. the check sums of a whole group (K=%d, M=%d, %d columns): %s' % (K, M, L,
          'all zero' if not syndromes(cw, duals(K, M), M).any() else 'NOT ZERO'))
    for (k2, m2) in ((1, 1), (8, 1), (64, 8), (3, 2)):
        d2 = rng.integers(0, 256, (k2, 64), dtype=np.uint8); c2 = np.vstack([d2, encode(d2, k2, m2)])
        print('   K=%d, M=%d: %s' % (k2, m2, 'all zero' if not syndromes(c2, duals(k2, m2), m2).any() else 'NOT ZERO'))
    print('2. one column, errors at unknown shards among 60 suspects (K=200, M=20), 300 columns each:')
    v = duals(K, M); n = K + M; pyr = random.Random(seed)
    for e in (1, 5, 10, 11, 13):
        ok = bad = ref = 0
        for _ in range(300):
            c = np.array([pyr.randrange(256) for _ in range(K)], dtype=np.uint8).reshape(K, 1)
            w = np.vstack([c, encode(c, K, M)]); sus = pyr.sample(range(n), 60); r = w.copy()
            err = {x: pyr.randrange(1, 256) for x in pyr.sample(sus, e)}
            for x, val in err.items(): r[x, 0] ^= val
            got = column(syndromes(r, v, M)[:, 0], v, sus, M)
            if got is None: ref += 1
            elif got == err: ok += 1
            else: bad += 1
        print('   %2d errors: %3d right, %3d refused, %3d wrong' % (e, ok, ref, bad))
    print('3. a group of K=200, M=20 (-r 10), shards of %d bytes, bit flips at rate p, %d trials each:' % (L, trials))
    print('   p        shards touched   by lost shards (today)   by columns, then lost shards   columns refused   good shards harmed')
    for p in (1e-6, 1e-5, 1e-4, 3e-4, 6e-4, 1e-3, 2e-3):
        res = [trial(K, M, L, p, rng) for _ in range(trials)]
        print('   %-8g %-16s %-24s %-30s %-17s %s' % (p, '/'.join(str(x[0]) for x in res),
              '%d of %d' % (sum(x[1] for x in res), trials), '%d of %d' % (sum(x[2] for x in res), trials),
              '/'.join(str(x[3]) for x in res), sum(x[4] for x in res)))
    print('4. by the binomial tail, the bit-flip rate a group survives 99 times in 100:')
    print('   group                              shard bytes   lost shards (today)   by columns   gain')
    for name, K, M, L in (('16 MiB, -r 10 (K=200, M=20)', 200, 20, 83887), ('16 MiB, -r 5 (K=200, M=10)', 200, 10, 83887),
                          ('800 KB, -r 10 (K=196, M=20)', 196, 20, 4096), ('64 KB, -r 10 (K=16, M=2)', 16, 2, 4096),
                          ('16 MiB, -r 25 (K=200, M=50)', 200, 50, 83887)):
        n = K + M; t = M // 2
        pe = limit(lambda p: 1 - tail(n, 1 - (1 - p) ** (8 * L), M))
        pc = limit(lambda p: (1 - tail(n, 1 - (1 - p) ** 8, t)) ** L) if t >= 1 else 0.0
        print('   %-34s %-13d %-21.2g %-12s %s' % (name, L, pe, ('%.2g' % pc) if pc else 'none', ('%.0f times' % (pc / pe)) if pc else '-'))

main()
