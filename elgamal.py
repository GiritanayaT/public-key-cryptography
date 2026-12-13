import secrets

def mod_exp(base, exp, mod):
    """Square-and-multiply computes modular powers in O(log exp) multiplies."""
    if mod <= 0 or exp < 0:
        raise ValueError("modulus must be positive and exponent non-negative")
    result, base = 1 % mod, base % mod
    # Square-and-multiply handles big exponents much faster than repeated multiplication.
    while exp:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result


def extended_gcd(a, b):
    """Iterative Extended GCD returns (g, x, y), where ax + by = g."""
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
    """Find a modular inverse using Extended GCD, or reject non-coprime input."""
    gcd, x, _ = extended_gcd(a, m)
    # Inverse only exists when gcd(a, m) == 1.
    if m <= 1 or gcd != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def is_probable_prime(n, rounds=40):
    """Miller-Rabin with random witnesses drawn from secrets, not random."""
    if rounds < 1:
        raise ValueError("rounds must be at least one")
    if n < 2:
        return False
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == prime:
            return True
        if n % prime == 0:
            return False
    # Factor n - 1 into d * 2**s with d odd.
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        # Use secrets instead of random so witnesses aren't predictable.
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
        # Force top bit to 1 for bit-length and bottom bit to 1 so it's odd.
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(n):
            return n


def generate_safe_prime(bits=512):
    """Generate p=2q+1 with both p and q probable prime."""
    if bits < 5:
        raise ValueError("safe-prime size must be at least five bits")
    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p, q


def generate_elgamal_parameters(bits=512):
    """Generate p=2q+1 and a generator of the order-q quadratic residues."""
    p, q = generate_safe_prime(bits)
    # For safe p, a nonidentity square has order q (q is prime).
    while True:
        a = secrets.randbelow(p - 3) + 2
        g = mod_exp(a, 2, p)
        if g != 1:
            return p, q, g


def _validate_parameters(p, g, q=None):
    if not isinstance(p, int) or p < 5 or not isinstance(g, int) or not 1 < g < p:
        raise ValueError("invalid ElGamal parameters")
    if q is not None:
        if q <= 2 or p != 2 * q + 1 or not is_probable_prime(p) or not is_probable_prime(q):
            raise ValueError("q must define a valid safe-prime group")
        if mod_exp(g, q, p) != 1 or g == 1:
            raise ValueError("g must be a nonidentity element of the order-q subgroup")


def generate_elgamal_keys(p, g, q=None):
    """Return public/private dictionaries; q selects prime-order subgroup mode."""
    _validate_parameters(p, g, q)
    x = secrets.randbelow((q if q is not None else p - 1) - 1) + 1
    return {"p": p, "g": g, "h": mod_exp(g, x, p), "q": q}, {"p": p, "g": g, "x": x, "q": q}


def _pack_text(message):
    # Put an 8-byte length header in front so we know exact byte count on decode.
    data = message.encode("utf-8")
    return len(data).to_bytes(8, "big") + data


def _unpack_text(data):
    if len(data) < 8:
        raise ValueError("invalid framed message")
    length = int.from_bytes(data[:8], "big")
    if length > len(data) - 8:
        raise ValueError("invalid framed message length")
    try:
        return data[8:8 + length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("decrypted bytes are not valid UTF-8") from exc


def _encode_subgroup(value, q, p):
    # Encode bytes injectively into a quadratic residue: value*256+counter.
    # The counter is recovered by integer division; candidates are tested until
    # one is in G_q. The byte block is kept small enough that candidates < p.
    base = value * 256
    for counter in range(256):
        candidate = base + counter
        if 1 <= candidate < p and mod_exp(candidate, q, p) == 1:
            return candidate
    raise ValueError("could not encode block in subgroup")


def elgamal_encrypt(message, pub):
    """Encrypt text as a list of (c1,c2) blocks, with fresh y per block."""
    if not isinstance(message, str):
        raise TypeError("message must be str")
    p, g, h, q = (pub.get(k) for k in ("p", "g", "h", "q"))
    _validate_parameters(p, g, q)
    if not isinstance(h, int) or not 1 < h < p or (q is not None and mod_exp(h, q, p) != 1):
        raise ValueError("invalid public key")

    payload = _pack_text(message)
    result = []

    if q is None:
        # Tiny textbook moduli may not hold even one byte. Pack fixed-width
        # bit chunks instead so every integer remains strictly below p.
        width = p.bit_length() - 1
        bits = "".join(format(byte, "08b") for byte in payload)
        bits += "0" * ((-len(bits)) % width)
        values = [int(bits[i : i + width], 2) for i in range(0, len(bits), width)]
    else:
        # Reserve 1 byte for the chunk length prefix so short/final blocks keep exact byte counts.
        max_framed_bytes = max(2, (q.bit_length() - 9) // 8)
        data_bytes = max(1, max_framed_bytes - 1)
        values = []
        for i in range(0, len(payload), data_bytes):
            part = payload[i : i + data_bytes]
            framed_part = bytes([len(part)]) + part
            values.append(int.from_bytes(framed_part, "big"))

    for value in values:
        m = _encode_subgroup(value, q, p) if q is not None else value
        # Fresh secrets.randbelow for every block prevents repeated masks.
        y = secrets.randbelow((q if q is not None else p - 1) - 1) + 1
        c1 = mod_exp(g, y, p)
        c2 = m * mod_exp(h, y, p) % p
        result.append((c1, c2))
    return result


def elgamal_decrypt(ciphertext, priv, pub):
    """Decrypt and validate every block before restoring the UTF-8 text."""
    p, g, x, q = (priv.get(k) for k in ("p", "g", "x", "q"))
    _validate_parameters(p, g, q)
    if not isinstance(x, int) or not 1 <= x < (q if q is not None else p - 1):
        raise ValueError("invalid private key")
    if pub.get("p") != p or pub.get("g") != g or pub.get("h") != mod_exp(g, x, p):
        raise ValueError("public and private keys do not match")
    if not isinstance(ciphertext, (list, tuple)) or not ciphertext:
        raise ValueError("ciphertext must contain at least one block")

    max_framed_bytes = max(2, (q.bit_length() - 9) // 8) if q is not None else 0
    data_bytes = max(1, max_framed_bytes - 1) if q is not None else 0
    chunks = []

    for pair in ciphertext:
        if (
            not isinstance(pair, (list, tuple))
            or len(pair) != 2
            or not all(isinstance(v, int) for v in pair)
        ):
            raise ValueError("invalid ciphertext block")
        c1, c2 = pair
        if not (1 <= c1 < p and 0 <= c2 < p):
            raise ValueError("ciphertext component out of range")
        if q is not None and mod_exp(c1, q, p) != 1:
            raise ValueError("ciphertext c1 is outside the subgroup")
        # Recover shared secret g^(xy) mod p and divide it out of c2.
        shared = mod_exp(c1, x, p)
        m = c2 * mod_inverse(shared, p) % p
        if q is not None:
            if m == 0 or mod_exp(m, q, p) != 1:
                raise ValueError("decrypted block is outside the subgroup")
            value = m // 256
            if value >= 1 << (8 * max_framed_bytes):
                raise ValueError("decrypted block is too large")
            framed_part = value.to_bytes(max_framed_bytes, "big")
            part_len = framed_part[0]
            if part_len > data_bytes:
                raise ValueError("invalid chunk length prefix")
            chunks.append(framed_part[1 : 1 + part_len])
        else:
            chunks.append(format(value := m, "0{}b".format(p.bit_length() - 1)))

    if q is None:
        bits = "".join(chunks)
        bits = bits[: len(bits) // 8 * 8]
        data = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
    else:
        data = b"".join(chunks)
    return _unpack_text(data)


if __name__ == "__main__":
    # Textbook example: private a=8, ephemeral b=18, message m=15.
    p, g, a, b, m = 31, 3, 8, 18, 15
    h = mod_exp(g, a, p)
    ciphertext = (mod_exp(g, b, p), m * mod_exp(h, b, p) % p)
    recovered = ciphertext[1] * mod_inverse(mod_exp(ciphertext[0], a, p), p) % p
    print("Example 6.2.6:", ciphertext, "->", recovered)

    public, private = generate_elgamal_keys(p, g)
    message = "ElGamal: café 🔐"
    c_a, c_b = elgamal_encrypt(message, public), elgamal_encrypt(message, public)
    print("Fresh randomness gives different ciphertexts:", c_a != c_b)
    print("Both recover:", elgamal_decrypt(c_a, private, public) == message,
          elgamal_decrypt(c_b, private, public) == message)
    long_message = "multi-block text — " * 100
    blocks = elgamal_encrypt(long_message, public)
    print("Multi-block round-trip:", elgamal_decrypt(blocks, private, public) == long_message)