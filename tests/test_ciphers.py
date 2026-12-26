"""Offline round-trip and known-vector tests for CipherXploit decoders.

Every test builds its own ciphertext in-process (either with a small inline
encoder that is the exact inverse of the decoder under test, or from a
published textbook vector) and asserts the tool recovers the known plaintext.
No network, no files, no external services.
"""
import math
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cipherxploit as cx  # noqa: E402


def _has(results, plaintext):
    """True if any Result in the list decodes to the expected bytes."""
    return any(r.data == plaintext for r in results)


# --------------------------------------------------------------------------
# Encodings and compression (inline encoder is exact inverse of the decoder)
# --------------------------------------------------------------------------

def test_hex():
    data = b"picoCTF{hex}"
    assert cx.dec_hex(data.hex().encode())[0].data == data


def test_binary():
    data = b"ABC"
    bits = "".join(f"{byte:08b}" for byte in data)
    assert cx.dec_binary(bits.encode())[0].data == data


def test_base64():
    import base64
    data = b"flag{base64_round_trip}"
    assert _has(cx.dec_base64(base64.b64encode(data)), data)


def test_base32():
    import base64
    data = b"flag{base32}"
    assert _has(cx.dec_base32(base64.b32encode(data)), data)


def test_base85_and_ascii85():
    import base64
    data = b"flag{b85}"
    assert _has(cx.dec_base85(base64.b85encode(data)), data)
    data2 = b"flag{a85}"
    assert _has(cx.dec_base85(base64.a85encode(data2)), data2)


def test_base58():
    data = b"picoCTF{b58}"
    n = int.from_bytes(data, "big")
    s = b""
    while n:
        n, r = divmod(n, 58)
        s = bytes([cx.B58_ALPH[r]]) + s
    s = bytes([cx.B58_ALPH[0]]) * (len(data) - len(data.lstrip(b"\x00"))) + s
    assert cx.dec_base58(s)[0].data == data


def test_base36():
    data = b"picoCTF{b36}"
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    s = ""
    while n:
        n, r = divmod(n, 36)
        s = digits[r] + s
    assert cx.dec_base36(s.encode())[0].data == data


def test_base62():
    data = b"picoCTF{b62}"
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    s = ""
    while n:
        n, r = divmod(n, 62)
        s = alphabet[r] + s
    assert _has(cx.dec_base62(s.encode()), data)


def test_base45():
    # RFC 9285 encoder, exact inverse of dec_base45
    b45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    data = b"picoCTF{b45}"
    out = ""
    for i in range(0, len(data), 2):
        if i + 1 < len(data):
            n = data[i] * 256 + data[i + 1]
            c = n % 45
            n //= 45
            d = n % 45
            e = n // 45
            out += b45[c] + b45[d] + b45[e]
        else:
            n = data[i]
            out += b45[n % 45] + b45[n // 45]
    assert _has(cx.dec_base45(out.encode()), data)


def test_url():
    import urllib.parse
    data = b"flag{a b&c}"
    enc = urllib.parse.quote_from_bytes(data).encode()
    assert cx.dec_url(enc)[0].data == data


def test_html():
    data = b"<flag>&amp"
    enc = b"&lt;flag&gt;&amp;amp"
    assert cx.dec_html(enc)[0].data == data


def test_zlib():
    import zlib
    data = b"flag{compressed_with_zlib_round_trip}"
    assert cx.dec_zlib(zlib.compress(data))[0].data == data


def test_gzip():
    import gzip
    data = b"flag{gzip_round_trip}"
    assert cx.dec_gzip(gzip.compress(data))[0].data == data


def test_bz2():
    import bz2
    data = b"flag{bz2_round_trip}"
    assert cx.dec_bz2(bz2.compress(data))[0].data == data


def test_lzma():
    import lzma
    data = b"flag{lzma_round_trip}"
    assert cx.dec_lzma(lzma.compress(data))[0].data == data


def test_ascii_decimal():
    data = b"HI"
    assert cx.dec_ascii_numbers(b"72 73")[0].data == data


def test_ascii_octal():
    results = cx.dec_octal_numbers(b"110 111")  # 0o110=72 'H', 0o111=73 'I'
    assert _has(results, b"HI")


def test_rot5_numbers():
    assert cx.rot5_numbers(b"12345")[0].data == b"67890"
    assert cx.rot5_numbers(cx.rot5_numbers(b"12345")[0].data)[0].data == b"12345"


# --------------------------------------------------------------------------
# Classical ciphers
# --------------------------------------------------------------------------

def _shift_enc(pt, k):
    out = []
    for ch in pt:
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr((o - 65 + k) % 26 + 65))
        elif 97 <= o <= 122:
            out.append(chr((o - 97 + k) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def test_caesar_direct():
    pt = b"HELLOWORLD"
    ct = _shift_enc("HELLOWORLD", 3).encode()
    assert cx.caesar_shift(ct, -3) == pt


def test_caesar_bruteforce_recovers():
    ct = _shift_enc("the quick brown fox jumps", 7).encode()
    assert _has(cx.caesar_bruteforce(ct), b"the quick brown fox jumps")


def test_rot47_self_inverse():
    data = b"Hello, World! 42"
    once = cx.rot47(data)[0].data
    assert cx.rot47(once)[0].data == data
    assert once != data


def test_atbash():
    assert cx.atbash(b"ABC")[0].data == b"ZYX"
    assert cx.atbash(cx.atbash(b"HELLO")[0].data)[0].data == b"HELLO"


def test_affine_bruteforce_recovers():
    a, b = 5, 8
    pt = "attackatdawn"
    ct = "".join(
        chr((a * (ord(c) - 97) + b) % 26 + 97) if c.isalpha() else c for c in pt
    )
    assert _has(cx.affine_bruteforce(ct.encode(), topn=320), pt.encode())


def test_xor_round_trip():
    data = b"flag{xor_key}"
    key = b"K"
    ct = cx.xor_bytes(data, key)
    assert cx.xor_bytes(ct, key) == data
    assert _has(cx.xor_with_user_key(ct, key), data)


def test_xor_repeating_key():
    data = b"the secret message here"
    key = b"KEY"
    ct = cx.xor_bytes(data, key)
    assert _has(cx.xor_with_user_key(ct, key), data)


def test_vigenere():
    pt = "ATTACKATDAWN"
    key = "LEMON"
    ks = [ord(c) - 65 for c in key]
    ct = "".join(
        chr((ord(c) - 65 + ks[i % len(ks)]) % 26 + 65) for i, c in enumerate(pt)
    )
    assert cx.vigenere_decrypt(ct.encode(), key.encode()) == pt.encode()


def test_beaufort_reciprocal():
    data = b"ATTACKATDAWN"
    once = cx.beaufort_decrypt(data, "KEY")
    assert cx.beaufort_decrypt(once, "KEY") == data


def test_gronsfeld():
    pt = "HELLO"
    digits = "31415"
    ds = [int(d) for d in digits]
    ct = "".join(
        chr((ord(c) - 65 + ds[i % len(ds)]) % 26 + 65) for i, c in enumerate(pt)
    )
    assert cx.gronsfeld_decrypt(ct.encode(), digits) == pt.encode()


def test_rail_fence():
    pt = "WEAREDISCOVEREDFLEEATONCE"
    rails = 3
    # build the zig-zag ciphertext (exact inverse of rail_fence_decrypt)
    fence = [[] for _ in range(rails)]
    rail, direction = 0, 1
    for ch in pt:
        fence[rail].append(ch)
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction = -direction
    ct = "".join("".join(row) for row in fence)
    assert cx.rail_fence_decrypt(ct, rails) == pt
    assert _has(cx.rail_fence_bruteforce(ct.encode()), pt.encode())


def test_scytale():
    pt = b"ATTACKATDAWNXYZQ"  # length 16, width 4 divides evenly
    width = 4
    rows = math.ceil(len(pt) / width)
    cells = [pt[i * width:(i + 1) * width] for i in range(rows)]
    ct = b"".join(bytes([row[c]]) for c in range(width) for row in cells if c < len(row))
    assert cx.scytale_decrypt(ct, width) == pt


def test_polybius():
    pt = "HELLO"
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    table = [alpha[i:i + 5] for i in range(0, 25, 5)]
    pos = {table[r][c]: (r + 1, c + 1) for r in range(5) for c in range(5)}
    ct = "".join(f"{pos[c][0]}{pos[c][1]}" for c in pt)
    assert cx.polybius_decrypt(ct.encode()) == pt.encode()


def test_baconian():
    inv = {v: k for k, v in cx._BACON.items()}
    pt = "HELLO"
    ct = "".join(inv[c] for c in pt)
    assert cx.baconian_decrypt(ct.encode()) == pt.encode()


def test_morse():
    inv = {v: k for k, v in cx._MORSE_TABLE.items()}
    pt = "HELP SOS"  # exercises the fixed 'P' mapping
    ct = " / ".join(" ".join(inv[c] for c in word) for word in pt.split())
    assert cx.morse_decrypt(ct.encode()) == pt.encode()


def test_morse_p_code_is_correct():
    # regression: '.--.' is P, not W
    assert cx._MORSE_TABLE[".--."] == "P"
    assert cx._MORSE_TABLE[".--"] == "W"


def test_playfair_known_vector():
    # key MONARCHY, plaintext INSTRUMENTS -> ciphertext GATLMZCLRQTX
    assert cx.playfair_decrypt("GATLMZCLRQTX", "MONARCHY") == b"INSTRUMENTSZ"


def test_bifid():
    pt = "HELLOWORLD"
    key = "CTF"
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    seen = []
    for ch in cx._normalize_alpha(key):
        if ch in alpha and ch not in seen:
            seen.append(ch)
    for ch in alpha:
        if ch not in seen:
            seen.append(ch)
    table = [seen[i:i + 5] for i in range(0, 25, 5)]
    pos = {table[r][c]: (r + 1, c + 1) for r in range(5) for c in range(5)}
    inv = {(r + 1, c + 1): table[r][c] for r in range(5) for c in range(5)}
    rows, cols = [], []
    for ch in pt:
        r, c = pos[ch]
        rows.append(r)
        cols.append(c)
    seq = rows + cols
    ct = "".join(inv[(seq[i], seq[i + 1])] for i in range(0, len(seq), 2))
    assert cx.bifid_decrypt(ct.encode(), key=key) == pt.encode()


def test_columnar_transposition():
    # length a multiple of the key length -> unambiguous
    pt = "WEAREDISCOVEREDXX"[:15]  # 15 chars, key len 5
    key = "ZEBRA"
    cols = len(key)
    rows = len(pt) // cols
    grid = [pt[i * cols:(i + 1) * cols] for i in range(rows)]
    order = sorted(range(cols), key=lambda i: (key[i], i))
    ct = "".join(grid[r][ci] for ci in order for r in range(rows))
    assert cx._col_transpose_decrypt(ct, key) == pt


def test_hill_2x2():
    mat = (3, 3, 2, 5)
    pt = "HELP"
    nums = [ord(c) - 65 for c in pt]
    ct = ""
    for i in range(0, len(nums), 2):
        x, y = nums[i], nums[i + 1]
        ct += chr((mat[0] * x + mat[1] * y) % 26 + 65)
        ct += chr((mat[2] * x + mat[3] * y) % 26 + 65)
    assert cx._hill_decrypt_2x2(ct.encode(), mat) == pt.encode()


def test_adfgx():
    table, pos = cx._build_polybius_from_key("SECRET", 5)
    setchars = "ADFGX"
    pt = "ATTACK"
    code = ""
    for ch in cx._normalize_alpha(pt):
        if ch == "J":
            ch = "I"
        r, c = pos[ch]
        code += setchars[r] + setchars[c]
    assert cx._adfgx_decode_pairs(code, setchars, table) == pt


# --------------------------------------------------------------------------
# Detection / scoring sanity
# --------------------------------------------------------------------------

def test_english_score_prefers_english():
    assert cx.english_score(b"the quick brown fox") > cx.english_score(b"\x01\x02\x03\xff\xfe")


def test_flag_detection():
    main_re = cx.build_main_regex("picoCTF")
    hits = cx.find_flags(b"junk picoCTF{found_it} tail", main_re, None, "picoCTF")
    assert any(h.match == "picoCTF{found_it}" for h in hits)


def test_detection_prioritization_runs():
    import base64
    data = base64.b64encode(b"picoCTF{detect}")
    ranked = cx.analyze_and_prioritize(data)
    assert ranked and isinstance(ranked[0], tuple)
