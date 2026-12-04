import secrets
from practice1_code.basics import modinv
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


if __name__ == "__main__":

    print("--- A1: Primality tests ---")

    assert not is_probable_prime(561)
    assert not is_probable_prime(2**67 - 1)
    assert is_probable_prime(2**89 - 1)
    assert is_probable_prime(2**127 - 1)

    print("All primality tests passed.")

    print("\n--- A1: Random prime ---")

    p = random_prime(128)
    assert p.bit_length() == 128
    print("Prime:", p)
    print("Bits:", p.bit_length())

    print("\n--- A1: Key generation benchmark ---")

    for bits in (1024, 2048):
        times = []

        for i in range(5):
            start = time.perf_counter()
            pub, priv = generate_keypair(bits)
            elapsed = time.perf_counter() - start

            times.append(elapsed)

            assert pub[0].bit_length() == bits

            print(f"{bits} bits - Run {i+1}: {elapsed:.4f} s")

        average = sum(times) / len(times)
        print(f"Average {bits} bits: {average:.4f} s\n")

