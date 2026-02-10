"""
Cryptographic Utilities for Secure UAV Command and Control System
Manual implementation of ElGamal, Modular Math, and Symmetric Crypto Wrappers
"""

import hashlib
import hmac
import secrets
import struct
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Precompute a list of small primes for fast screening
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]


def generate_small_primes(n=1000):
    """Generate the first n primes using the Sieve of Eratosthenes."""
    primes = []
    limit = 10000  # Large enough to find 1000 primes
    sieve = [True] * limit
    for p in range(2, limit):
        if sieve[p]:
            primes.append(p)
            if len(primes) == n:
                break
            for i in range(p * p, limit, p):
                sieve[i] = False
    return primes


# Store this as a constant in your script
SMALL_PRIMES = generate_small_primes(1000)

# ==============================================================================
# SECTION 1: MODULAR ARITHMETIC (MANUAL IMPLEMENTATION)
# ==============================================================================


def modular_exponentiation(base, exponent, modulus):
    """
    Compute (base^exponent) mod modulus using square-and-multiply algorithm.
    This is the core of all ElGamal operations.

    Time Complexity: O(log exponent)

    Args:
        base: Base number
        exponent: Exponent
        modulus: Modulus

    Returns:
        Result of (base^exponent) mod modulus
    """
    if modulus == 1:
        return 0

    result = 1
    base = base % modulus

    while exponent > 0:
        # If exponent is odd, multiply base with result
        if exponent % 2 == 1:
            result = (result * base) % modulus

        # exponent must be even now
        exponent = exponent >> 1  # Divide by 2
        base = (base * base) % modulus

    return result


def extended_gcd(a, b):
    """
    Extended Euclidean Algorithm to find gcd(a, b) and coefficients x, y
    such that a*x + b*y = gcd(a, b)

    Args:
        a: First number
        b: Second number

    Returns:
        Tuple (gcd, x, y) where gcd = a*x + b*y
    """
    if a == 0:
        return b, 0, 1

    gcd, x1, y1 = extended_gcd(b % a, a)

    # Update x and y using results of recursive call
    x = y1 - (b // a) * x1
    y = x1

    return gcd, x, y


def modular_inverse(a, m):
    """
    Compute modular inverse of a modulo m using Extended Euclidean Algorithm.
    Returns x such that (a * x) % m == 1

    Args:
        a: Number to find inverse of
        m: Modulus

    Returns:
        Modular inverse of a mod m

    Raises:
        ValueError: If modular inverse doesn't exist (gcd(a, m) != 1)
    """
    gcd, x, _ = extended_gcd(a % m, m)

    if gcd != 1:
        raise ValueError(f"Modular inverse does not exist for {a} mod {m}")

    # Make sure x is positive
    return (x % m + m) % m


def gcd(a, b):
    """
    Compute greatest common divisor using Euclidean algorithm.

    Args:
        a: First number
        b: Second number

    Returns:
        GCD of a and b
    """
    while b:
        a, b = b, a % b
    return a


# ==============================================================================
# SECTION 2: PRIME NUMBER GENERATION
# ==============================================================================


def is_prime_miller_rabin(n, k=40):
    """
    Miller-Rabin primality test for large numbers.

    Args:
        n: Number to test for primality
        k: Number of rounds (higher = more accurate)

    Returns:
        True if n is probably prime, False if definitely composite
    """

    # print("testing", n)

    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Witness loop
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2  # Random in [2, n-2]
        x = modular_exponentiation(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = modular_exponentiation(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_large_prime(bit_length):
    """
    Generate a large prime number of specified bit length.

    Args:
        bit_length: Desired bit length of the prime (e.g., 2048)

    Returns:
        A large prime number
    """
    print(f"[INFO] Generating {bit_length}-bit prime... This may take a moment.")
    start_time = time.time()

    while True:
        # Generate random odd number of correct bit length
        candidate = secrets.randbits(bit_length)
        # Ensure it's in the right range and odd
        candidate |= (1 << bit_length - 1) | 1

        if is_prime_miller_rabin(candidate):
            elapsed = time.time() - start_time
            print(f"[INFO] Prime generated in {elapsed:.2f} seconds")
            return candidate


def is_low_level_prime(n):
    """Check if n is divisible by any small primes."""
    for prime in SMALL_PRIMES:
        if n % prime == 0 and n > prime:
            return False

    # print("prime", n)
    return True


def generate_safe_prime_fast(bit_length):
    print(f"[MCC] Searching for {bit_length}-bit safe prime...")

    while True:
        # Generate q
        q = secrets.randbits(bit_length - 1)
        q |= (1 << (bit_length - 2)) | 1  # force MSB + odd

        # Fast small-prime filter
        if not is_low_level_prime(q):
            continue

        # Use built-in pow inside Miller–Rabin
        if is_prime_miller_rabin(q):
            p = 2 * q + 1

            # Quick composite filter for p
            if p % 3 == 0 or p % 5 == 0 or p % 7 == 0:
                continue

            if is_low_level_prime(p) and is_prime_miller_rabin(p):
                return p, q


def find_primitive_root_safe(p, q):
    """
    Find primitive root for a safe prime p = 2q + 1.
    The only factors of p-1 are 2 and q.
    """
    for g in range(2, p):
        # Check if g^( (p-1)/factor ) mod p != 1 for all factors
        # Factor 1: 2
        if modular_exponentiation(g, (p - 1) // 2, p) == 1:
            continue
        # Factor 2: q
        if modular_exponentiation(g, (p - 1) // q, p) == 1:
            continue
        return g
    return None


def find_primitive_root_fast(p, q):
    """Instantly find g for a safe prime."""
    # For safe primes, most small numbers are primitive roots
    # Expanded list of candidates
    candidates = [
        2,
        3,
        5,
        7,
        11,
        13,
        17,
        19,
        23,
        29,
        31,
        37,
        41,
        43,
        47,
        53,
        59,
        61,
        67,
        71,
    ]

    for g in candidates:
        if g >= p:
            continue
        # g is a primitive root if g^q mod p != 1 and g^2 mod p != 1
        if pow(g, q, p) != 1 and pow(g, 2, p) != 1:
            return g

    # Fallback to random search
    for _ in range(100):
        g = secrets.randbelow(p - 2) + 2
        if pow(g, q, p) != 1 and pow(g, 2, p) != 1:
            return g

    raise ValueError("Could not find primitive root")


def find_primitive_root(p):
    """
    Find a primitive root (generator) modulo p.
    A primitive root g is a number where g^i mod p generates all values from 1 to p-1.

    For safe primes (p = 2q + 1 where q is prime), this is more efficient.

    Args:
        p: Prime number

    Returns:
        A primitive root modulo p
    """
    if p == 2:
        return 1

    # For efficiency, we'll test small candidates first
    # In practice, small numbers like 2, 3, 5 are often primitive roots
    candidates = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]

    # Find prime factors of p-1
    phi = p - 1
    prime_factors = []
    temp = phi

    # Factor out 2s
    if temp % 2 == 0:
        prime_factors.append(2)
        while temp % 2 == 0:
            temp //= 2

    # Check odd factors
    i = 3
    while i * i <= temp:
        if temp % i == 0:
            prime_factors.append(i)
            while temp % i == 0:
                temp //= i
        i += 2

    if temp > 1:
        prime_factors.append(temp)

    # Test each candidate
    for g in candidates:
        if g >= p:
            continue

        is_primitive = True
        for factor in prime_factors:
            if modular_exponentiation(g, phi // factor, p) == 1:
                is_primitive = False
                break

        if is_primitive:
            return g

    # If small candidates don't work, try random numbers
    for _ in range(100):
        print(_)
        g = secrets.randbelow(p - 2) + 2
        is_primitive = True

        for factor in prime_factors:
            if modular_exponentiation(g, phi // factor, p) == 1:
                is_primitive = False
                break

        if is_primitive:
            return g

    raise ValueError("Could not find primitive root")


# ==============================================================================
# SECTION 3: ELGAMAL KEY GENERATION
# ==============================================================================


def generate_elgamal_keys(p, g):
    """
    Generate ElGamal public/private key pair.

    Args:
        p: Large prime modulus
        g: Generator

    Returns:
        Tuple (private_key, public_key) where:
            private_key (x): Random in [1, p-2]
            public_key (y): y = g^x mod p
    """
    # Generate private key: random x in [1, p-2]
    x = secrets.randbelow(p - 2) + 1

    # Generate public key: y = g^x mod p
    y = modular_exponentiation(g, x, p)

    return x, y


def generate_elgamal_parameters(bit_length=2048):
    """
    Generate complete ElGamal parameters (p, g) and keys.

    Args:
        bit_length: Security level in bits (default 2048)

    Returns:
        Dictionary with keys: 'p', 'g', 'private_key', 'public_key', 'bit_length'
    """
    print(f"[INFO] Generating ElGamal parameters with {bit_length}-bit security...")

    # Generate large prime p
    p, q = generate_safe_prime_fast(bit_length)

    # Find generator g
    print("[INFO] Finding primitive root...")
    g = find_primitive_root_safe(p, q)

    # Generate keys
    private_key, public_key = generate_elgamal_keys(p, g)

    return {
        "p": p,
        "g": g,
        "private_key": private_key,
        "public_key": public_key,
        "bit_length": bit_length,
    }


# ==============================================================================
# SECTION 4: ELGAMAL ENCRYPTION/DECRYPTION
# ==============================================================================


def elgamal_encrypt(message, public_key, p, g):
    """
    ElGamal Encryption: Encrypt a message using recipient's public key.

    Ciphertext C = (c1, c2) where:
        c1 = g^k mod p
        c2 = (m * y^k) mod p

    Args:
        message: Message as integer (must be < p)
        public_key: Recipient's public key (y)
        p: Prime modulus
        g: Generator

    Returns:
        Tuple (c1, c2) representing the ciphertext
    """
    if message >= p:
        raise ValueError("Message must be smaller than p")

    # Select random k in [1, p-2]
    k = secrets.randbelow(p - 2) + 1

    # Compute c1 = g^k mod p
    c1 = modular_exponentiation(g, k, p)

    # Compute c2 = (m * y^k) mod p
    y_k = modular_exponentiation(public_key, k, p)
    c2 = (message * y_k) % p

    return c1, c2


def elgamal_decrypt(ciphertext, private_key, p):
    """
    ElGamal Decryption: Decrypt ciphertext using private key.

    Decryption: m = c2 * (c1^x)^(-1) mod p

    Args:
        ciphertext: Tuple (c1, c2)
        private_key: Private key (x)
        p: Prime modulus

    Returns:
        Decrypted message as integer
    """
    c1, c2 = ciphertext

    # Compute c1^x mod p
    c1_x = modular_exponentiation(c1, private_key, p)

    # Compute inverse: (c1^x)^(-1) mod p
    c1_x_inv = modular_inverse(c1_x, p)

    # Compute m = c2 * (c1^x)^(-1) mod p
    message = (c2 * c1_x_inv) % p

    return message


# ==============================================================================
# SECTION 5: ELGAMAL DIGITAL SIGNATURES
# ==============================================================================


def elgamal_sign(message_hash, private_key, p, g):
    """
    ElGamal Digital Signature: Sign a message hash.

    Signature σ = (r, s) where:
        r = g^k mod p
        s = (H(m) - x*r) * k^(-1) mod (p-1)

    Args:
        message_hash: Hash of the message (as integer)
        private_key: Signer's private key (x)
        p: Prime modulus
        g: Generator

    Returns:
        Tuple (r, s) representing the signature
    """
    phi = p - 1  # Euler's totient for prime p

    # Find k such that gcd(k, p-1) = 1
    while True:
        k = secrets.randbelow(phi - 2) + 1
        if gcd(k, phi) == 1:
            break

    # Compute r = g^k mod p
    r = modular_exponentiation(g, k, p)

    # Compute s = (H(m) - x*r) * k^(-1) mod (p-1)
    k_inv = modular_inverse(k, phi)
    s = ((message_hash - private_key * r) * k_inv) % phi

    return r, s


def elgamal_verify(message_hash, signature, public_key, p, g):
    """
    ElGamal Signature Verification: Verify a signature.

    Verification: Check if g^H(m) ≡ y^r * r^s (mod p)

    Args:
        message_hash: Hash of the message (as integer)
        signature: Tuple (r, s)
        public_key: Signer's public key (y)
        p: Prime modulus
        g: Generator

    Returns:
        True if signature is valid, False otherwise
    """
    r, s = signature

    # Check if r is in valid range
    if not (0 < r < p):
        return False

    # Compute left side: g^H(m) mod p
    left = modular_exponentiation(g, message_hash, p)

    # Compute right side: y^r * r^s mod p
    yr = modular_exponentiation(public_key, r, p)
    rs = modular_exponentiation(r, s, p)
    right = (yr * rs) % p

    return left == right


# ==============================================================================
# SECTION 6: SYMMETRIC CRYPTOGRAPHY WRAPPERS
# ==============================================================================


def aes_encrypt(plaintext, key, iv=None):
    """
    AES-256-CBC Encryption wrapper.

    Args:
        plaintext: Data to encrypt (bytes)
        key: 256-bit key (32 bytes)
        iv: Initialization vector (16 bytes), generated if None

    Returns:
        Tuple (ciphertext, iv)
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256")

    if iv is None:
        iv = secrets.token_bytes(16)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_plaintext = pad(plaintext, AES.block_size)
    ciphertext = cipher.encrypt(padded_plaintext)

    return ciphertext, iv


def aes_decrypt(ciphertext, key, iv):
    """
    AES-256-CBC Decryption wrapper.

    Args:
        ciphertext: Data to decrypt (bytes)
        key: 256-bit key (32 bytes)
        iv: Initialization vector (16 bytes)

    Returns:
        Decrypted plaintext (bytes)
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256")

    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_plaintext = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_plaintext, AES.block_size)

    return plaintext


def compute_hmac(message, key):
    """
    Compute HMAC-SHA256.

    Args:
        message: Message to authenticate (bytes)
        key: Secret key (bytes)

    Returns:
        HMAC digest (bytes)
    """
    return hmac.new(key, message, hashlib.sha256).digest()


def verify_hmac(message, key, received_hmac):
    """
    Verify HMAC-SHA256.

    Args:
        message: Original message (bytes)
        key: Secret key (bytes)
        received_hmac: HMAC to verify (bytes)

    Returns:
        True if HMAC is valid, False otherwise
    """
    expected_hmac = compute_hmac(message, key)
    return hmac.compare_digest(expected_hmac, received_hmac)


def sha256_hash(data):
    """
    Compute SHA-256 hash.

    Args:
        data: Data to hash (bytes)

    Returns:
        Hash digest (bytes)
    """
    return hashlib.sha256(data).digest()


def sha256_hash_int(data):
    """
    Compute SHA-256 hash and return as integer.
    Useful for digital signatures.

    Args:
        data: Data to hash (bytes)

    Returns:
        Hash as integer
    """
    hash_bytes = hashlib.sha256(data).digest()
    return int.from_bytes(hash_bytes, byteorder="big")


# ==============================================================================
# SECTION 7: UTILITY FUNCTIONS
# ==============================================================================


def int_to_bytes(n, length=None):
    """
    Convert integer to bytes.

    Args:
        n: Integer to convert
        length: Desired byte length (auto-calculated if None)

    Returns:
        Bytes representation
    """
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, byteorder="big")


def bytes_to_int(b):
    """
    Convert bytes to integer.

    Args:
        b: Bytes to convert

    Returns:
        Integer representation
    """
    return int.from_bytes(b, byteorder="big")


# ==============================================================================
# SECTION 8: KEY DERIVATION
# ==============================================================================


def derive_session_key(shared_secret, ts1, ts2, rn1, rn2):
    """
    Derive session key from shared parameters using SHA-256.
    SK = H(K || TS1 || TS2 || RN1 || RN2)

    Args:
        shared_secret: Shared secret (bytes)
        ts1: Timestamp 1 (bytes)
        ts2: Timestamp 2 (bytes)
        rn1: Random nonce 1 (bytes)
        rn2: Random nonce 2 (bytes)

    Returns:
        256-bit session key (32 bytes)
    """
    combined = shared_secret + ts1 + ts2 + rn1 + rn2
    return sha256_hash(combined)


def generate_group_key(session_keys, mcc_private_key):
    """
    Generate group key from multiple session keys.
    GK = H(SK1 || SK2 || ... || SKn || KR_MCC)

    Args:
        session_keys: List of session keys (bytes)
        mcc_private_key: MCC's private key (int)

    Returns:
        256-bit group key (32 bytes)
    """
    combined = b"".join(session_keys)
    combined += int_to_bytes(mcc_private_key)
    return sha256_hash(combined)
