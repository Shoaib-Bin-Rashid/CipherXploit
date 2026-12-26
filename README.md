# CipherXploit

[![CI](https://github.com/Shoaib-Bin-Rashid/CipherXploit/actions/workflows/ci.yml/badge.svg)](https://github.com/Shoaib-Bin-Rashid/CipherXploit/actions/workflows/ci.yml)

A command-line cryptography and encoding solver for CTF challenges. Given a
ciphertext and a flag format, CipherXploit tries a library of decoders,
chains them to peel back nested encodings, and ranks the candidate outputs by
a lightweight English/flag-pattern score so the likely plaintext surfaces
first.

## Overview

CipherXploit works in phases:

1. **Single-layer analysis** — each decoder is tried once on the input,
   ordered by a pattern-detection heuristic.
2. **Multi-layer chaining** — decoders are chained up to a bounded depth to
   unwrap nested encodings (for example Base64 wrapped around hex).
3. **Hardcoded combinations** — a short list of common chains is tried
   directly.
4. **Scoring and ranking** — every candidate is scored for flag patterns,
   keywords, and English-likeness; the best are shown first.

## Supported methods

The table lists what the tool attempts. Methods marked ✅ are covered by the
automated round-trip / known-vector tests in `tests/test_ciphers.py`; the
others are best-effort helpers that may use simplified or heuristic logic.

| Category | Methods |
|----------|---------|
| Encodings & compression | Hex ✅, Binary ✅, Base32 ✅, Base36 ✅, Base45 ✅, Base58 ✅, Base62 ✅, Base64 ✅, Base85/ASCII85 ✅, Base91, Base92, URL ✅, HTML entities ✅, zlib ✅, gzip ✅, bz2 ✅, lzma ✅, ASCII decimal ✅, ASCII octal ✅, ROT5 (digits) ✅ |
| Substitution / shift | Caesar ✅, ROT47 ✅, Atbash ✅, Affine ✅, XOR (single & repeating key) ✅, Vigenère ✅, Beaufort ✅, Gronsfeld ✅, Autokey, Porta |
| Transposition | Rail Fence ✅, Scytale ✅, Columnar ✅ |
| Polybius-family & other classical | Polybius square ✅, Bifid ✅, ADFGX/ADFGVX ✅, Hill 2×2 ✅, Baconian ✅, Morse ✅, Nihilist, Four-square, Trifid |
| Heuristic | Frequency-based substitution, homophonic/ECV helpers |

> **Note:** Some ciphers are implemented as simplified versions for speed. For
> heavy manual cryptanalysis, dedicated tools such as dCode or CyberChef may
> give better results.

## Installation

```bash
git clone https://github.com/Shoaib-Bin-Rashid/CipherXploit.git
cd CipherXploit

# Optional: install colorama for nicer coloured output.
# The tool runs without any third-party packages.
pip install -r requirements.txt
```

Requires Python 3.10+ (standard library only, plus optional `colorama`).

## Usage

```bash
# Auto-detect and solve
python cipherxploit.py <flag_format> -c <ciphertext>

# Provide a key
python cipherxploit.py <flag_format> -c <ciphertext> -k <key>

# Read ciphertext or key from a file (pass a path to -c / -k)
python cipherxploit.py <flag_format> -c path/to/cipher.txt

# Custom flag regex
python cipherxploit.py custom -c <ciphertext> -r "FLAG\{.*?\}"

# Interactive mode
python cipherxploit.py
```

## Output and reporting

CipherXploit can write two report files in the working directory:

- `full_report.txt` — a log of printable outputs from successful decodes.
- `layer1_report.txt` — results from the single-layer pass.

Results are grouped so that candidates containing the flag format, common
keywords, or high English scores appear in a "likely" section.

## Testing

```bash
pip install pytest
python -m pytest tests/ -v
```

The suite is entirely offline. For every method marked ✅ above it builds the
ciphertext in the test itself — either with a small inline encoder that is the
exact inverse of the decoder, or from a published textbook vector — and
asserts the tool recovers the known plaintext. CI runs this suite on Python
3.10–3.12 on every push and pull request.

## Limits

- **Chaining depth and breadth are bounded** to keep runs fast, so deeply
  nested or unusual encodings may not be solved automatically.
- **Keyed ciphers need the right key.** Without `-k`, keyed ciphers
  (Vigenère, Playfair, Bifid, ADFGX, Hill, …) are only tried against a small
  built-in list of common keys and cannot be expected to crack arbitrary keys.
- **Simplified ciphers.** Porta, Autokey, Four-square, Nihilist, Trifid and
  the frequency/homophonic helpers use simplified logic and are *not* part of
  the round-trip test set; treat their output as a hint, not a guarantee.
- **Scoring is heuristic.** Ranking favours English text and the flag format;
  a correct but non-English plaintext may rank below noise.

## Authorised use

For CTF practice, education, and work on data you are authorised to analyse.
Do not use it against systems or data you do not have permission to test.

## Contributing

1. Fork the repository.
2. Create a feature branch.
3. Add or update tests in `tests/` and make sure `python -m pytest tests/`
   passes.
4. Open a pull request describing the change.

## License

MIT License — see [LICENSE](LICENSE).

## Contact

**Shoaib Bin Rashid (R3D_XplOiT)**

- LinkedIn: [Shoaib Bin Rashid](https://www.linkedin.com/in/shoaib-bin-rashid/)
- Email: [shoaibbinrashid11@gmail.com](mailto:shoaibbinrashid11@gmail.com)
- GitHub: [Shoaib-Bin-Rashid](https://github.com/Shoaib-Bin-Rashid)
