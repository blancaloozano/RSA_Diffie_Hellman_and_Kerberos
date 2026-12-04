import secrets
from basics import modinv
import time
from math import gcd


# A1. Primality and key generation

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller–Rabin, after trial division by small primes."""

    if n < 2:
        return False

    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    r = 0
    d = n - 1

    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)

            if x == n - 1:
                break
        else:
            return False

    return True


def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits."""

    if bits < 2:
        raise ValueError("At least 2 bits are required")

    while True:
        candidate = secrets.randbits(bits)

        # Set the highest and lowest bits
        candidate |= (1 << (bits - 1)) | 1

        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple, tuple]:
    """Returns ((n, e), (n, d)). d comes from YOUR modinv."""

    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits - bits // 2)

        if p == q:
            continue

        n = p * q

        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)

        if gcd(e, phi) != 1:
            continue

        d = modinv(e, phi)

        return (n, e), (n, d)

# A2. Encrypt and decrypt

def encrypt(pub, m: int) -> int:
    n, e = pub

    if not 0 <= m < n:
        raise ValueError("Message must satisfy 0 <= m < n")

    return pow(m, e, n)

def decrypt(priv, c: int) -> int:
    n, d = priv

    return pow(c, d, n)

def sign(priv, m: int) -> int:
    n, d = priv

    return pow(m, d, n)

def verify(pub, m: int, s: int) -> bool:
    n, e = pub

    return pow(s, e, n) == m


# A3. Textbook RSA is malleable

def forge_product(pub, m1, s1, m2, s2) -> tuple[int, int]:
    """Given valid signatures s1 on m1 and s2 on m2, return (m, s): a valid
    signature on a message that was never signed. No private key."""

    n, e = pub

    m = (m1 * m2) % n
    s = (s1 * s2) % n

    return m, s


if __name__ == "__main__":

    print("--- A1: Key generation benchmark ---")

    for bits in (1024, 2048):
        times = []

        for i in range(5):
            start = time.perf_counter()
            pub, priv = generate_keypair(bits)
            elapsed = time.perf_counter() - start

            times.append(elapsed)

            print(f"{bits} bits - Run {i+1}: {elapsed:.4f} s")

        average = sum(times) / len(times)
        print(f"Average {bits} bits: {average:.4f} s\n")