import hashlib
from basics import xor_bytes
from dh import safe_prime, dh_keypair, dh_shared
from rsa import generate_keypair, sign, verify

# B2. Mallory in the middle, and the fix

class Participant:

    def __init__(self, p: int, g: int):
        self.p = p
        self.private, self.public = dh_keypair(p, g)

    def shared_secret(self, other_public: int) -> int:
        return dh_shared(self.p, other_public, self.private)


def hash_integer(value: int) -> bytes:
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return hashlib.sha256(data).digest()


def derive_key(secret: int) -> bytes:
    return hash_integer(secret)


def verify_signed_public(pub, public_value: int, signature: int) -> bool:
    n, e = pub

    h = int.from_bytes(hash_integer(public_value), "big") % n

    return verify(pub, h, signature)


def demonstrate_mitm():
    p = 23
    g = 5

    alice = Participant(p, g)
    bob = Participant(p, g)
    mallory = Participant(p, g)

    # Simulated public value substitution
    alice_key = derive_key(alice.shared_secret(mallory.public))
    bob_key = derive_key(bob.shared_secret(mallory.public))

    mallory_alice_key = derive_key(
        mallory.shared_secret(alice.public)
    )

    mallory_bob_key = derive_key(
        mallory.shared_secret(bob.public)
    )

    message = b"Hello Bob!"

    # Alice encrypts her message
    ciphertext = xor_bytes(message, alice_key)

    # Mallory reads and re-encrypts the message
    intercepted = xor_bytes(ciphertext, mallory_alice_key)
    forwarded = xor_bytes(intercepted, mallory_bob_key)

    # Bob decrypts the forwarded message
    received = xor_bytes(forwarded, bob_key)

    print("--- B2: Man-in-the-middle attack ---")
    print("Alice's public value:", alice.public)
    print("Bob's public value:", bob.public)
    print("Mallory's public value:", mallory.public)
    print("Alice sends:", message.decode())
    print("Alice's ciphertext:", ciphertext.hex())
    print("Mallory reads:", intercepted.decode())
    print("Forwarded ciphertext:", forwarded.hex())
    print("Bob receives:", received.decode())

    return received == message


def demonstrate_signed_exchange():
    p = 23
    g = 5

    bob = Participant(p, g)
    mallory = Participant(p, g)

    while mallory.public == bob.public:
        mallory = Participant(p, g)

    pub_bob, priv_bob = generate_keypair(2048)

    h = int.from_bytes(
        hash_integer(bob.public), "big"
    ) % pub_bob[0]

    signature = sign(priv_bob, h)

    original_valid = verify_signed_public(
        pub_bob, bob.public, signature
    )

    modified_valid = verify_signed_public(
        pub_bob, mallory.public, signature
    )

    print("\n--- B2: Signed Diffie-Hellman ---")
    print("Bob's public value:", bob.public)
    print("Mallory's substituted value:", mallory.public)
    print("Original signature accepted:", original_valid)
    print("Modified value accepted:", modified_valid)
    print("Substitution detected:", not modified_valid)

    return original_valid and not modified_valid

if __name__ == "__main__":
    demonstrate_mitm()
    demonstrate_signed_exchange()
