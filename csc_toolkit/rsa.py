"""Textbook RSA recovery: direct keys, small primes, Fermat, small-e root, Wiener, and dp leaks."""

from __future__ import annotations

import math

from .core import Result, preview, preview_bytes

SMALL_PRIME_LIMIT = 100_000
FERMAT_STEPS = 50_000
SMALL_E_MAX = 17
SMALL_E_K_STEPS = 2_000


def _parse_int(raw: str | None, name: str) -> int | None:
    if raw is None:
        return None
    try:
        value = int(raw.strip(), 0)
    except ValueError as error:
        raise ValueError(f"--{name} must be a decimal or 0x... hex integer") from error
    if value < 0:
        raise ValueError(f"--{name} must be non-negative")
    return value


def _small_primes(limit: int) -> list[int]:
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for p in range(2, math.isqrt(limit) + 1):
        if sieve[p]:
            sieve[p * p:limit + 1:p] = b"\x00" * ((limit - p * p) // p + 1)
    return [i for i, flag in enumerate(sieve) if flag]


def _integer_root(x: int, e: int) -> tuple[int, bool]:
    if x < 2:
        return x, True
    lo = 1
    hi = 1 << ((x.bit_length() + e - 1) // e + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        val = pow(mid, e)
        if val == x:
            return mid, True
        if val < x:
            lo = mid + 1
        else:
            hi = mid
    return lo - 1, False


def _factor_small_primes(n: int) -> tuple[int, int] | None:
    for p in _small_primes(SMALL_PRIME_LIMIT):
        if p * p > n:
            break
        if n % p == 0:
            q = n // p
            if q > 1:
                return p, q
    return None


def _factor_fermat(n: int) -> tuple[int, int] | None:
    if n < 4 or n % 2 == 0:
        return None
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(FERMAT_STEPS):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if 1 < p < n:
                return p, q
        a += 1
    return None


def _attack_wiener(n: int, e: int) -> tuple[int, int, int] | None:
    if e <= 1 or n <= 3:
        return None
    num, den = e, n
    k0, k1 = 0, 1
    d0, d1 = 1, 0
    while den:
        q = num // den
        num, den = den, num - q * den
        k0, k1 = k1, q * k1 + k0
        d0, d1 = d1, q * d1 + d0
        k, d = k1, d1
        if k == 0 or d <= 1:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root != disc or (s + root) % 2 != 0:
            continue
        p = (s - root) // 2
        q = (s + root) // 2
        if 1 < p < n and p * q == n:
            return p, q, d
    return None


def _attack_dp(n: int, e: int, dp: int) -> tuple[int, int] | None:
    if dp <= 0 or e <= 0 or n <= 3:
        return None
    exp = e * dp
    for base in (2, 3, 5, 7, 11):
        if base >= n:
            continue
        g = math.gcd((pow(base, exp, n) - base) % n, n)
        if 1 < g < n:
            return g, n // g
    return None


def _attack_small_e(n: int, e: int, c: int) -> int | None:
    if not 2 <= e <= SMALL_E_MAX:
        return None
    for k in range(SMALL_E_K_STEPS):
        m, exact = _integer_root(c + k * n, e)
        if exact:
            return m
    return None


def solve_rsa(args) -> Result:
    n = _parse_int(args.n, "n")
    e = _parse_int(args.e, "e")
    c = _parse_int(args.c, "c")
    p = _parse_int(args.p, "p")
    q = _parse_int(args.q, "q")
    phi = _parse_int(args.phi, "phi")
    d = _parse_int(args.d, "d")
    dp = _parse_int(args.dp, "dp")

    if p is not None and q is not None:
        if p <= 1 or q <= 1:
            raise ValueError("--p and --q must be greater than 1")
        if n is None:
            n = p * q
        elif p * q != n:
            raise ValueError("p * q does not equal n")

    if n is None:
        raise ValueError("provide --n (or both --p and --q)")
    if n < 4:
        raise ValueError("--n must be at least 4")
    if e is None and d is None:
        raise ValueError("provide --e (or --d)")

    attack = None
    if p is not None and q is not None:
        attack = "given-factors"
        phi = (p - 1) * (q - 1)
    elif phi is not None:
        attack = "given-phi"
    elif d is not None:
        attack = "given-d"
    elif dp is not None and e is not None:
        factors = _attack_dp(n, e, dp)
        if factors:
            p, q = factors
            phi = (p - 1) * (q - 1)
            attack = "dp-leak"

    if attack is None and e is not None:
        factors = _factor_small_primes(n)
        if factors:
            p, q = factors
            phi = (p - 1) * (q - 1)
            attack = "small-prime"

    if attack is None and e is not None:
        factors = _factor_fermat(n)
        if factors:
            p, q = factors
            phi = (p - 1) * (q - 1)
            attack = "fermat"

    if attack is None and e is not None:
        wiener = _attack_wiener(n, e)
        if wiener:
            p, q, d = wiener
            phi = (p - 1) * (q - 1)
            attack = "wiener"

    if d is None and phi is not None and e is not None:
        try:
            d = pow(e, -1, phi)
        except ValueError as error:
            raise ValueError("e is not invertible modulo phi(n)") from error

    m = None
    if d is not None and c is not None:
        m = pow(c, d, n)
    elif c is not None and e is not None and attack is None:
        small_m = _attack_small_e(n, e, c)
        if small_m is not None:
            m = small_m
            attack = "small-e"

    solved = (m is not None) if c is not None else (attack is not None)
    data = {
        "solved": solved,
        "attack": attack,
        "n_bits": n.bit_length(),
    }
    if p is not None:
        data["p"] = str(p)
    if q is not None:
        data["q"] = str(q)
    if d is not None:
        data["d"] = str(d)

    lines = [f"RSA status: {'solved' if solved else 'unsolved'}" + (f" ({attack})" if attack else "")]
    if p is not None and q is not None:
        lines.append(f"  p = {preview(p, 80)}")
        lines.append(f"  q = {preview(q, 80)}")
    if d is not None:
        lines.append(f"  d = {preview(d, 80)}")

    if m is not None:
        raw_len = max(1, (m.bit_length() + 7) // 8)
        m_bytes = m.to_bytes(raw_len, "big")
        pt = preview_bytes(m_bytes, 512)
        data["m_int"] = str(m)
        data["m_hex"] = m_bytes.hex()
        data["plaintext"] = pt
        lines.append(f"  Plaintext ({pt['bytes']} bytes, {pt['encoding']}): {pt['preview']}")
    elif not solved:
        lines.append("  No supported textbook RSA weakness recovered the key or plaintext.")

    return Result(data, lines, 0 if solved else 1)


def register(parser):
    parser.add_argument("-n", "--n", help="RSA modulus (decimal or 0x... hex)")
    parser.add_argument("-e", "--e", help="public exponent")
    parser.add_argument("-c", "--c", help="ciphertext integer")
    parser.add_argument("-p", "--p", help="prime factor p")
    parser.add_argument("-q", "--q", help="prime factor q")
    parser.add_argument("--phi", help="Euler totient phi(n)")
    parser.add_argument("-d", "--d", help="private exponent d")
    parser.add_argument("--dp", help="CRT exponent dp = d mod (p - 1)")
    parser.set_defaults(action=solve_rsa)
