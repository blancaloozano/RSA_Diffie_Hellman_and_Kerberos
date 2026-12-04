# RSA, Diffie-Hellman and Kerberos

This practice forms part of the subject Cryptography for the Bachelor in Data Science and Engineering, CEU San Pablo University 26/27. It focuses on implementing RSA and Diffie–Hellman, studying the vulnerabilities of their textbook forms, and implementing a Kerberos client and service with mutual authentication and replay protection.

## 1. How to run everything

The project requires Python 3.11+ and uses the standard library for Parts A and B. Part C requires the cryptography package and the original p4_kdc.py file provided by the lecturer.

Install the required dependency:
```bash
python -m pip install cryptography
```
To run the automated tests and experiments:

```bash

python -m unittest discover -s tests -v
python rsa.py
python dh.py
python mitm.py
python service.py
```

## 2. A1 - Primality and key generation

### Measurements

The RSA key generation experiment was performed by generating five independent key pairs for each key size and measuring their execution times using `time.perf_counter()`.

| Run | 1024 bits (s) | 2048 bits (s) |
|---:|---:|---:|
| 1 | 0.0605 | 1.1836 |
| 2 | 0.0683 | 1.1405 |
| 3 | 0.1882 | 2.7248 |
| 4 | 0.2677 | 1.7064 |
| 5 | 0.1797 | 1.1039 |
| Average | 0.1529 | 1.5718 |

All four primality check values provided in the handout were reproduced correctly.

### Question
*Why is RSA with 1024-bit keys no longer enough?*

### Explanation
RSA with 1024-bit keys no longer provides an adequate security margin against modern integer factorization algorithms and computational capabilities. RSA keys of at least 2048 bits are recommended.

## 3. A2 - Encrypt and decrypt

### Results
All check values provided in the handout for the toy RSA key were reproduced correctly.

The encryption and decryption of 50 random messages under a fresh 2048-bit RSA key were successfully verified. Signature generation, signature verification and invalid message rejection were also tested successfully.

### Question
*Textbook RSA is deterministic. Explain why that matters when the message is "yes" or "no".*

### Explanation
Textbook RSA is deterministic because encrypting the same message with the same public key always produces the same ciphertext.

Since the public key is known, an attacker can encrypt both "yes" and "no" and compare the resulting ciphertexts with the intercepted ciphertext. This allows the attacker to identify the original message without knowing the private key.

Randomized padding, such as OAEP, prevents this attack by producing different ciphertexts even when the same message is encrypted multiple times.

## 4. A3 - Textbook RSA is malleable


### Results
Using the toy RSA key provided in the handout, the signatures 1027 and 1857 corresponding to messages 2 and 3 were combined to obtain a forged signature of 2902 for message 6.

The forged signature matched the signature generated using the private key and was successfully verified using the public key. All results were confirmed by `test_forge_product` in the tests.

### Question
*Why does this work, and why does the padding in real RSA signatures (PSS) stop it?*

### Explanation
Textbook RSA signatures have a multiplicative property: multiplying two valid signatures modulo n produces a valid signature for the product of their corresponding messages modulo n. This allows an attacker to forge a signature without knowing the private key.

RSA-PSS prevents this attack by applying a randomized encoding based on hashing and a salt before the RSA operation. This encoding does not preserve the multiplicative relationship between the original messages, making this forgery technique ineffective.

## 5. B1 - The exchange

### Measurements

The Diffie-Hellman exchange was performed using a randomly generated 256-bit safe prime and g = 2.

| Parameter | Value |
|---|---:|
| Safe prime size | 256 bits |
| Generator (g) | 2 |
| Safe prime generation time | 0.3982 s |
| Shared secrets match | True |

All check values provided in the handout were reproduced correctly, and out-of-range public values were successfully rejected.

### Question
*What could an attacker do if dh_shared accepted 1 or p-1? Why is 256 bits not enough?*

### Explanation
If the public value 1 were accepted, the shared secret would always be 1, regardless of the private exponent. If p-1 were accepted, the shared secret would be either 1 or p-1, depending on whether the private exponent is even or odd.

In both cases, an attacker could predict or easily guess the shared secret. Restricting public values to the range from 2 to p-2 prevents these particular attacks.

A 256-bit prime is insufficient for secure Diffie-Hellman because the discrete logarithm problem can be solved with feasible computational resources at this size. Modern finite-field Diffie-Hellman implementations require significantly larger primes, typically at least 2048 bits.

## 6. B2 - Mallory in the middle, and the fix

### Results
The Man-in-the-Middle attack was simulated using three participants (Alice, Bob and Mallory) in a single process, with p = 23 and g = 5.

The following transcript was obtained by running `python mitm.py`:
```text
--- B2: Man-in-the-middle attack ---
Alice's public value: 6
Bob's public value: 16
Mallory's public value: 14
Alice sends: Hello Bob!
Alice's ciphertext: ad48f03ce3706128566c
Mallory reads: Hello Bob!
Forwarded ciphertext: d57b6241fb79920a418c
Bob receives: Hello Bob!

--- B2: Signed Diffie-Hellman ---
Bob's public value: 18
Mallory's substituted value: 19
Original signature accepted: True
Modified value accepted: False
Substitution detected: True
```
Without authentication, Mallory successfully intercepted, decrypted and re-encrypted Alice's message without Bob detecting the attack.

After introducing RSA signatures, the original public value was accepted, while Mallory's substituted value was rejected.

### Question
*What does "Alice knows Bob's public key in advance" mean in practice, and how does Part C get the same guarantee without any public key?*

### Explanation
Alice must obtain an authentic copy of Bob's RSA public key through a trusted mechanism, such as a digital certificate or a previously verified key. Otherwise, Mallory could substitute the RSA public key as well.

Kerberos provides authentication through a trusted third party, the Key Distribution Center (KDC), using symmetric keys and encrypted tickets. Instead of trusting Bob's public key, the participants trust the KDC and their long-term shared keys with it.

## 7. C1 - The client

### Results
Alice successfully authenticated using her correct password and obtained a TGT and a session key. Authentication with an incorrect password was rejected.

The TGS exchange, authenticator generation and AP-REP verification were also tested successfully.

### Question
*Where is the wrong password detected, and by whom?*

### Explanation
The incorrect password is detected by the KDC during the AS exchange, when it attempts to decrypt the pre-authentication timestamp.

An incorrect password produces a different long-term key. Consequently, AES-GCM authentication fails during decryption inside `KDC.as_req()`, raising an `InvalidTag` exception.

The KDC rejects the authentication before issuing a TGT.

## 8. C2 - The service

### Results
All five cases specified in the handout were successfully tested.

| Case | Expected | Result |
|---|---|---|
| Alice's ticket and a fresh authenticator | Accepted | Accepted |
| Alice's ticket, authenticator naming bob | Rejected | Rejected |
| Authenticator dated 301 s in the future | Rejected | Rejected |
| Authenticator dated 120 s in the future | Accepted | Accepted |
| Authenticator made with a random key | Rejected | Rejected |

Mutual authentication was also successfully verified through the AP-REP response.

### Question
*Why does the service never contact the KDC, and what would it cost if it did?*

### Explanation
The service shares a long-term secret key with the KDC. This allows it to decrypt the service ticket, recover the session key and validate the client's authenticator independently.

Contacting the KDC for every authentication would introduce additional network traffic, latency and computational load. It would also make the service dependent on the availability of the KDC.

Local ticket validation improves scalability and allows authentication without continuous communication with the KDC.

## 9. C3 - The replay cache

### Results
Before implementing the replay cache, the same ticket and authenticator were accepted twice.

After implementing the replay cache, the first authentication was accepted, the replay was rejected, and a fresh authenticator using the same ticket was accepted.

### Measurements

| Parameter | Value |
|---|---:|
| Simulation duration | 1200 seconds |
| Authentications per second | 1 |
| Total authentications | 1200 |
| Final cache size | 301 |

The simulation was performed using the `now` parameter instead of sleeping. Expired entries were removed, preventing the cache from growing indefinitely under the simulated workload.

### Question
*For how long must an entry be kept, and why is that not SKEW seconds? What goes wrong if the intranet runs as two copies behind a load balancer, each with its own cache?*

### Explanation
Each authenticator must remain in the cache until its timestamp plus SKEW has passed.

Since timestamps up to 300 seconds in the future are accepted, an authenticator may remain valid for up to 600 seconds after its first acceptance. Keeping entries for only SKEW seconds could allow a replay after premature removal.

If two service instances maintain independent replay caches, an authenticator accepted by one instance could be replayed against the other. A shared replay cache with atomic replay checking and insertion would prevent this problem.

## 10. Public-key vs. symmetric-key authentication

### Question
*Part B needed Alice to know Bob's public key in advance. Part C authenticated Alice to a service that had never heard of her, with no public key at all. Say what each design has to trust in advance, and what an attacker gains by compromising that one thing.*

### Explanation
In Part B, Alice must trust the authenticity of Bob's RSA public key. If an attacker can replace this trusted public key, they can impersonate Bob and perform a Man-in-the-Middle attack. In Part C, both the client and the service trust the KDC and share long-term symmetric keys with it. If the KDC is compromised, an attacker can obtain secret keys, forge tickets and impersonate clients or services across the realm. Therefore, Kerberos centralizes trust in the KDC, while public-key authentication relies on the authenticity of public keys.

## 11. Limitations and Observations


## 11. Limitations and Observations

- Execution times depend on hardware and system conditions.
- Textbook RSA and the small Diffie-Hellman parameters are intended for educational purposes and are not suitable for production use.
- The Kerberos implementation uses the simplified KDC provided in the handout.
- The replay cache is stored locally in memory and is not shared between service instances.
- All 30 automated tests passed successfully in 2.117 seconds during local verification.

## 12. AI Assistance
ChatGPT and Claude were used throughout this practice to clarify cryptographic concepts, generate initial implementations and automated tests, assist with debugging, review the repository and draft explanations for the report.

The suggested code was incorporated manually, reviewed, corrected and tested locally by me. All reported experimental results were obtained from actual local executions.

The original `basics.py` file was reused from Practice 1, and the provided `p4_kdc.py` file was not modified.