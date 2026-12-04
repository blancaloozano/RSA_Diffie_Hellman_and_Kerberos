import secrets
import time
from rsa import is_probable_prime, random_prime

# B1. The exchange

def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime. Use your own is_probable_prime."""

    while True:
        q = random_prime(bits - 1)
        p = 2 * q + 1

        if is_probable_prime(p):
            return p

def dh_keypair(p: int, g: int) -> tuple[int, int]:
    while True:
        private = secrets.randbelow(p - 3) + 2
        public = pow(g, private, p)

        if 2 <= public <= p - 2:
            return private, public


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    if not 2 <= other_public <= p - 2:
        raise ValueError("Invalid public value")

    return pow(other_public, mine_private, p)



if __name__ == "__main__":

    print("--- B1: Diffie-Hellman exchange ---")

    start = time.perf_counter()
    p = safe_prime(256)
    elapsed = time.perf_counter() - start

    g = 2

    alice_private, alice_public = dh_keypair(p, g)
    bob_private, bob_public = dh_keypair(p, g)

    alice_shared = dh_shared(p, bob_public, alice_private)
    bob_shared = dh_shared(p, alice_public, bob_private)

    print("Safe prime:", p)
    print("Bits:", p.bit_length())
    print(f"Safe prime generation time: {elapsed:.4f} s")
    print("Generator:", g)
    print("Shared secrets match:", alice_shared == bob_shared)
