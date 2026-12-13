
import secrets


# Check whether a number is prime
def is_prime(n, rounds=25):
    if n < 2:
        return False

    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == sp:
            return True
        if n % sp == 0:
            return False

    d, r = n - 1, 0

    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x in (1, n - 1):
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


# Validate ElGamal keys
def validate_keys(p, g, x):
    if not is_prime(p):
        raise ValueError("p must be a prime number.")

    if p < 5:
        raise ValueError("p must be at least 5.")

    if not 1 < g < p:
        raise ValueError("Invalid generator g.")

    if not 1 < x < p - 1:
        raise ValueError("Invalid private key x.")


# Calculate digits needed for one byte
def digits_per_byte(p):
    base = p - 1
    n = 1

    while base ** n < 256:
        n += 1

    return n


# Encrypt a message using the receiver's public key
def encrypt_text(text, public_key):

    p, g, y = public_key

    if p < 5:
        raise ValueError("p must be at least 5.")

    data = text.encode("utf-8")

    if not data:
        raise ValueError("Message is empty.")

    base = p - 1
    L = digits_per_byte(p)

    values = []

    for byte in data:
        digits = []

        for _ in range(L):
            digits.append(byte % base)
            byte //= base

        values.extend(d + 1 for d in reversed(digits))

    pairs = []

    for m in values:
        k = secrets.randbelow(p - 3) + 2

        c1 = pow(g, k, p)
        c2 = (m * pow(y, k, p)) % p

        pairs.append((c1, c2))

    return pairs


# Decrypt a message using the receiver's private key
def decrypt_pairs(pairs, p, x):

    base = p - 1
    L = digits_per_byte(p)

    digits = []

    for c1, c2 in pairs:

        if not 0 < c1 < p or not 0 <= c2 < p:
            raise ValueError("Invalid ciphertext.")

        s = pow(c1, x, p)
        m = (c2 * pow(s, -1, p)) % p

        if not 1 <= m <= base:
            raise ValueError("Decryption failed.")

        digits.append(m - 1)

    if len(digits) % L:
        raise ValueError("Incorrect ciphertext length.")

    out = bytearray()

    for i in range(0, len(digits), L):
        n = 0

        for d in digits[i:i + L]:
            n = n * base + d

        if n > 255:
            raise ValueError("Decryption failed.")

        out.append(n)

    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Wrong key or unreadable message.")
