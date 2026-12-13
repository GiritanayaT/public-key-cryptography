import hashlib
import hmac
import secrets


def mod_exp(base, exp, mod):
    """Square-and-multiply computes modular exponentiation in O(log exp)."""
    if mod <= 0 or exp < 0:
        raise ValueError("modulus must be positive and exponent non-negative")
    result, base = 1 % mod, base % mod
    # Square-and-multiply avoids doing exp full multiplications one by one.
    while exp:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result


def extended_gcd(a, b):
    """Iterative Extended GCD returns (g,x,y) satisfying ax+by=g."""
    old_r, r, old_s, s, old_t, t = a, b, 1, 0, 0, 1
    while r:
        z = old_r // r
        old_r, r = r, old_r - z * r
        old_s, s = s, old_s - z * s
        old_t, t = t, old_t - z * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(a, m):
    """Compute an inverse with Extended GCD; reject when gcd(a,m) is not 1."""
    gcd, x, _ = extended_gcd(a, m)
    # Modular inverse only exists when a and m are coprime.
    if m <= 1 or gcd != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def is_probable_prime(n, rounds=40):
    """Miller-Rabin probable-prime test with secrets-based witnesses."""
    if rounds < 1:
        raise ValueError("rounds must be at least one")
    if n < 2:
        return False
    # Filter out small prime factors early before running Miller-Rabin rounds.
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == prime:
            return True
        if n % prime == 0:
            return False
    # Write n - 1 = d * 2**s with d odd.
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        # Draw witnesses with secrets so attackers can't predict test bases.
        a = secrets.randbelow(n - 3) + 2
        x = mod_exp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    """Generate an exact-bit-length probable prime with CSPRNG candidates."""
    if bits < 2:
        raise ValueError("bits must be at least two")
    while True:
        # Set top bit for bit-length and bottom bit so the candidate is odd.
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(n):
            return n


def generate_safe_prime(bits=512):
    """Generate p=2q+1 with p and q probable prime, then choose subgroup g."""
    if bits < 5:
        raise ValueError("safe-prime size must be at least five bits")
    while True:
        # Safe primes p = 2q + 1 give a prime-order q subgroup to avoid small-subgroup leaks.
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            while True:
                a = secrets.randbelow(p - 3) + 2
                g = mod_exp(a, 2, p)
                if g != 1:
                    return p, q, g


# RFC 3526, 2048-bit MODP Group 14 prime. g=2 has order q=(p-1)/2.
RFC3526_GROUP14_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16)
RFC3526_GROUP14_Q = (RFC3526_GROUP14_P - 1) // 2
RFC3526_GROUP14_G = 2


def hkdf_extract(salt, ikm):
    """HKDF-Extract with HMAC-SHA256; salt may be empty (RFC default zeros)."""
    if not isinstance(salt, bytes) or not isinstance(ikm, bytes):
        raise TypeError("salt and input key material must be bytes")
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info=b"", length=32):
    """HKDF-Expand per RFC 5869, up to 255 SHA-256 digest blocks."""
    if not isinstance(prk, bytes) or not isinstance(info, bytes):
        raise TypeError("PRK and info must be bytes")
    if not 0 <= length <= 255 * hashlib.sha256().digest_size:
        raise ValueError("invalid HKDF output length")
    # Iteratively feed previous block + info + counter into HMAC-SHA256.
    output, previous = bytearray(), b""
    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.new(prk, previous + info + bytes((counter,)), hashlib.sha256).digest()
        output.extend(previous)
    return bytes(output[:length])


def hkdf(ikm, salt=b"", info=b"", length=32):
    """Convenience HKDF-SHA256 deriving length bytes from shared-secret bytes."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def validate_group(p, g, q):
    """Validate safe-prime subgroup parameters; malformed inputs raise ValueError."""
    if (not all(isinstance(v, int) for v in (p, g, q)) or p != 2 * q + 1 or
            not is_probable_prime(p) or not is_probable_prime(q) or
            not 1 < g < p or g == 1 or mod_exp(g, q, p) != 1):
        raise ValueError("invalid safe-prime subgroup parameters")


def validate_peer_public(peer_public, p, q=None, subgroup=True):
    """Reject trivial/out-of-range values and non-subgroup keys before DH."""
    if not isinstance(peer_public, int) or not 2 <= peer_public <= p - 2:
        raise ValueError("peer public value is out of range")
    # Verify peer_public**q == 1 (mod p) so it lies in the order-q subgroup.
    if subgroup:
        if q is None or mod_exp(peer_public, q, p) != 1:
            raise ValueError("peer public value is outside the prime-order subgroup")
    return True


def generate_private_public(p, g, q=None, subgroup=True):
    """Create one private exponent and public value using secrets randomness."""
    if subgroup:
        validate_group(p, g, q)
        upper = q
    else:
        if not (isinstance(p, int) and isinstance(g, int) and 1 < g < p):
            raise ValueError("invalid DH parameters")
        upper = p - 1
    while True:
        private = secrets.randbelow(upper - 1) + 1
        public = mod_exp(g, private, p)
        # Ensure generated public values satisfy the same anti-trivial-value
        # rule applied when validating a peer.
        if 2 <= public <= p - 2:
            return private, public


def compute_shared_secret(peer_public, private, p, q=None, subgroup=True):
    """Validate the peer then compute the shared group element."""
    if subgroup:
        if q is None:
            raise ValueError("q is required in subgroup mode")
        validate_peer_public(peer_public, p, q)
        if not isinstance(private, int) or not 1 <= private < q:
            raise ValueError("private exponent out of range")
    else:
        validate_peer_public(peer_public, p, subgroup=False)
        if not isinstance(private, int) or not 1 <= private <= p - 2:
            raise ValueError("private exponent out of range")
    return mod_exp(peer_public, private, p)


def derive_shared_key(shared_secret, p, salt=b"", info=b"diffie-hellman shared key", length=32):
    """HKDF-bind the DH result to its modulus and context before use as a key."""
    if not 1 < shared_secret < p:
        raise ValueError("invalid shared secret")
    width = (p.bit_length() + 7) // 8
    ikm = shared_secret.to_bytes(width, "big")
    # Include modulus p and context info so keys aren't reused across contexts.
    context = info + b"|p=" + p.to_bytes(width, "big")
    return hkdf(ikm, salt=salt, info=context, length=length)


def exchange(p, g, q=None, subgroup=True, salt=b"", info=b"diffie-hellman shared key"):
    """Run both sides locally, check equality, and derive a 256-bit key."""
    alice_private, alice_public = generate_private_public(p, g, q, subgroup)
    bob_private, bob_public = generate_private_public(p, g, q, subgroup)
    s_alice = compute_shared_secret(bob_public, alice_private, p, q, subgroup)
    s_bob = compute_shared_secret(alice_public, bob_private, p, q, subgroup)
    if s_alice != s_bob:
        raise ValueError("Diffie-Hellman shared secrets do not match")
    return alice_public, bob_public, s_alice, derive_shared_key(s_alice, p, salt, info)


if __name__ == "__main__":
    # Exercise 6.2.3: 5**6 mod 23 and 5**15 mod 23 produce shared secret 2.
    p, g, a, b = 23, 5, 6, 15
    alice_public, bob_public = mod_exp(g, a, p), mod_exp(g, b, p)
    s_alice = mod_exp(bob_public, a, p)
    s_bob = mod_exp(alice_public, b, p)
    print("Exercise 6.2.3:", alice_public, bob_public, s_alice, s_bob)

    group = (RFC3526_GROUP14_P, RFC3526_GROUP14_Q, RFC3526_GROUP14_G)
    p14, q14, g14 = group
    validate_group(p14, g14, q14)
    ap, bp, shared, key = exchange(p14, g14, q14)
    print("Group 14 exchange completed; HKDF key bytes:", len(key))
    try:
        validate_peer_public(1, p14, q14)
    except ValueError as exc:
        print("Invalid/small-subgroup public key rejected:", exc)