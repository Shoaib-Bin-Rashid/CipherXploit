#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cipherxploit.py — improved version with clean flag output and partial matches
Author: Shoaib Bin Rashid (R3D_XplOiT)
"""

import argparse
import base64
import binascii
import bz2
import html
import lzma
import math
import os
import re
import string
import sys
import urllib.parse
import zlib
from dataclasses import dataclass
from itertools import permutations
from typing import Callable, List, Optional, Sequence, Tuple, Dict
import unicodedata as _ud


# ---------- Colors ----------
try:
    from colorama import init as _init_colorama, Fore, Style
    _init_colorama(autoreset=True)
    BOLD = Style.BRIGHT
    RESET = Style.RESET_ALL
    CYAN, GREEN, YELLOW, BLUE, MAGENTA, WHITE, RED = (
        Fore.CYAN, Fore.GREEN, Fore.YELLOW, Fore.BLUE, Fore.MAGENTA, Fore.WHITE, Fore.RED
    )
except Exception:
    BOLD = "\033[1m"
    RESET = "\033[0m"
    CYAN = "\033[36m"; GREEN = "\033[32m"; YELLOW = "\033[33m"
    BLUE = "\033[34m"; MAGENTA = "\033[35m"; WHITE = "\033[37m"; RED = "\033[31m"

def _wrap(col: str, s: str, bold: bool = True) -> str:
    if bold:
        return f"{BOLD}{col}{s}{RESET}"
    else:
        return f"{col}{s}{RESET}"

def cCYN(s): return _wrap(CYAN, s)
def cGRN(s): return _wrap(GREEN, s)
def cYEL(s): return _wrap(YELLOW, s)
def cBLU(s): return _wrap(BLUE, s, bold=False)
def cMAG(s): return _wrap(MAGENTA, s)
def cWHT(s): return _wrap(WHITE, s, bold=False)
def cRED(s): return _wrap(RED, s)
def cORNG(s):
    # Use an ANSI orange-like color where available (some terminals)
    ORANGE = "\033[38;5;208m"  # xterm 256-orange; safe fallback to YELLOW if not supported
    return f"{BOLD}{ORANGE}{s}{RESET}"


# ---------- ANSI utilities (for correct padding with color) ----------
_ansi_re = re.compile(r'\x1b\[[0-9;]*m')  # matches typical ANSI sequences

def strip_ansi(s: str) -> str:
    return _ansi_re.sub('', s)

def pad_color(s: str, width: int, align: str = 'left') -> str:
    """Pad a colored string to width (accounts for ANSI codes)."""
    raw = strip_ansi(s)
    if len(raw) >= width:
        return s + " " * max(0, width - len(raw))
    pad = width - len(raw)
    if align == 'left':
        return s + " " * pad
    elif align == 'right':
        return " " * pad + s
    elif align == 'center':
        left = pad // 2
        right = pad - left
        return " " * left + s + " " * right
    else:
        return s + " " * pad


def eprint(*a, **k): print(*a, file=sys.stderr, **k)

# ---------- Report (CLEAN FILTERED VERSION) ----------
REPORT_PATH = "full_report.txt"
LAYER1_REPORT_PATH = "layer1_report.txt"

# Now store *all* matched tokens (list), not a single word
_report_all: List[Tuple[str, str]] = []  # (operation, text)
_report_might: List[Tuple[str, str, List[str]]] = []  # (operation, text, matched_words)

_layer1_all: List[Tuple[str, str]] = []  # Phase 1 (operation, text)
_layer1_might: List[Tuple[str, str, List[str]]] = []  # Phase 1 (operation, text, matched_words)

_in_phase1: bool = True  # Track whether we're in Phase 1



COMMON_WORDS = {
    "flag","ctf","capture","challenge","exploit","crypto","cipher","decode","decrypt","encode",
    "key","password","secret","hidden","plaintext","message","data","binary","hash","xor",
    "caesar","base64","hex","encoded","value","leet","pico","nactf","inctf","ractf","hackthebox",
    "tryhackme","root","user","login","system","success","found","access","result","correct",
    "admin","shell","proof","token","hint","win","unlock","vigenere","beaufort","rail","porta",
    "gronsfeld","solve","keygen","text","true","good","here","rcsc","flagged", "not","cocomelon",
    "easy","hard","medium","simple","complex","fun","funny","nice","great","well","done", "work",
    "box" , "like" ,"chinese" ,"have", "second","first", "third", "fourth", "fifth", "sixth","base",
    "drive","http" , "https" , "www." , ".com" , ".org" , ".net", ".gov" , ".edu" , ".mil","cyber","security",
    "information","tech","technology","computer","network","admin","administrator","superuser",
    "pastebin","github","gitlab","bitbucket","sourceforge","codeberg","file","document","report",
}

_LEET_TABLE = str.maketrans({
    '4': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'i', '!': 'i', '|': 'i',
    '0': 'o', '9': 'g', '5': 's', '$': 's', '7': 't', '+': 't', '@': 'a',
})

def printable_only(s: str) -> str:
    """Keep only printable characters."""
    return "".join(ch for ch in s if 32 <= ord(ch) < 127)

def leet_normalize(s: str) -> str:
    """Convert leetspeak to normal for matching."""
    return s.lower().translate(_LEET_TABLE)

# NOTE: Use ONLY for partial-match comparisons (never for exact)
def _norm_partial(s: str) -> str:
    return leet_normalize((s or "").strip()).lower()

def _should_save_to_report(data: bytes, threshold: float = 0.4) -> bool:
    """Keep only reasonably printable results."""
    printable = sum(1 for c in data if 32 <= c < 127) / max(1, len(data))
    return printable >= threshold

def _collect_hint_matches(oneline: str) -> List[str]:
    """
    Return a list of matched tokens for reporting:
      - All COMMON_WORDS found (leet-aware, case-insensitive)
      - 'flag-pattern' only if it matches a single brace pair TOKEN{...} with no nested braces
    """
    matches: List[str] = []

    # 1) keyword matches (leet-aware)
    norm = leet_normalize(oneline)
    kw = sorted({w for w in COMMON_WORDS if w in norm})
    matches.extend(kw)

    # 2) flag-pattern: exactly one well-formed single brace pair TOKEN{...}
    flag_matches = re.findall(r"\b[A-Za-z0-9_]+{[^{}]+}", oneline)
    if len(flag_matches) == 1:
        token = flag_matches[0]
        # Ensure there’s only one "{" and one "}" total in the whole string
        if oneline.count("{") == 1 and oneline.count("}") == 1:
            # Ensure order: "{" occurs before "}"
            if oneline.index("{") < oneline.index("}"):
                matches.append("flag-pattern")


    return matches


def save_report_entry(operation: str, data: bytes):
    """Save printable results and mark meaningful ones with *all* matches collected."""
    if not data or not _should_save_to_report(data):
        return
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        text = data.decode("latin1", errors="ignore")

    printable = printable_only(text)
    if not printable:
        return

    _report_all.append((operation, printable))
    if _in_phase1:
        _layer1_all.append((operation, printable))

    # collect *all* hint matches (keywords + single-pair flag-pattern)
    matches = _collect_hint_matches(printable)
    if matches:
        _report_might.append((operation, printable, matches))
        if _in_phase1:
            _layer1_might.append((operation, printable, matches))



def write_report_file(path: str = REPORT_PATH):
    """Write clean report with 'Might make sense' first, sorted by number of matches (desc)."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            # 🔹 Section 1: meaningful results, sorted by #matches desc
            f.write("============================================\n")
            f.write("               Might make sense\n")
            f.write("============================================\n\n\n")
            # sort by number of matches (desc), tie-break by operation
            for op, txt, matches in sorted(_report_might, key=lambda t: (len(t[2]), t[0]), reverse=True):
                match_str = ", ".join(matches)
                f.write(f"[{op}] {txt} -- [{match_str}] (matches={len(matches)})\n")

            # 🔹 Section 2: all printable outputs (unsorted, as-is)
            f.write("\n\n\n============================================\n")
            f.write("          All printable outputs\n")
            f.write("============================================\n\n\n")
            for op, txt in _report_all:
                f.write(f"[{op}] {txt}\n")
    except Exception as e:
        print("Failed to write report:", e, file=sys.stderr)


def write_layer1_report_file(path: str = LAYER1_REPORT_PATH):
    """Write Phase 1 operations summary, sorted by #matches for the meaningful section."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            # First section: meaningful Phase 1 results (sorted by #matches desc)
            f.write("============================================\n")
            f.write("               Might make sense\n")
            f.write("============================================\n\n\n")
            for op, txt, matches in sorted(_layer1_might, key=lambda t: (len(t[2]), t[0]), reverse=True):
                match_str = ", ".join(matches)
                f.write(f"[{op}] {txt} -- [{match_str}] (matches={len(matches)})\n")

            # Second section: all Phase 1 operations (unsorted)
            f.write("\n\n\n============================================\n")
            f.write("            All operations\n")
            f.write("============================================\n\n\n")
            for op, txt in _layer1_all:
                f.write(f"[{op}] {txt}\n")
    except Exception as e:
        print("Failed to write layer1 report:", e, file=sys.stderr)


def write_all_reports():
    """Write both the full report and layer1 operations summary."""
    write_report_file()
    write_layer1_report_file()




# near top of file, with other globals
CURRENT_FLAG_TOKEN: Optional[str] = None
_seen_partials: set = set()


    

# ---------- Auto-Detection Engine ----------
def detect_base64_pattern(data: bytes) -> float:
    s = data.decode('utf-8', 'ignore').strip()
    if not s: return 0.0
    b64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    if not all(c in b64_chars for c in s): return 0.0
    # Penalize hex-like streams (no +/=/uppercase mix)
    hexish = all(c in '0123456789abcdefABCDEF' for c in s)
    length_score = 0.8 if len(s) % 4 == 0 else 0.3
    diversity = len(set(s.replace('=', '')))
    diversity_score = min(diversity / 10.0, 1.0)
    score = (length_score + diversity_score) / 2.0
    if hexish and '+' not in s and '/' not in s and '=' not in s:
        score *= 0.4
    return score


def detect_hex_pattern(data: bytes) -> float:
    """Detect hexadecimal encoding. Returns confidence 0.0-1.0"""
    try:
        s = data.decode('utf-8', errors='ignore').strip()
    except Exception:
        return 0.0
    
    if len(s) < 2:
        return 0.0
    
    # Remove common hex prefixes
    s_clean = s.lower()
    if s_clean.startswith('0x'):
        s_clean = s_clean[2:]
    
    # Check if all characters are hex
    hex_chars = set('0123456789abcdef')
    if not all(c in hex_chars for c in s_clean):
        return 0.0
    
    # Even length is more likely for proper hex
    length_score = 0.9 if len(s_clean) % 2 == 0 else 0.6
    
    # Longer hex strings are more confident
    confidence = min(len(s_clean) / 20.0, 1.0) * length_score
    
    return confidence

def detect_binary_pattern(data: bytes) -> float:
    s = data.decode('utf-8', 'ignore').strip()
    if not s: return 0.0
    if not set(s) <= set('01 \t\n'): return 0.0
    bits = ''.join(c for c in s if c in '01')
    return 0.8 if len(bits) >= 8 and len(bits) % 8 == 0 else 0.2


def detect_caesar_pattern(data: bytes) -> float:
    """Detect potential Caesar cipher text. Returns confidence 0.0-1.0"""
    try:
        s = data.decode('utf-8', errors='ignore').upper()
    except Exception:
        return 0.0
    
    # Must be mostly letters
    letters = [c for c in s if 'A' <= c <= 'Z']
    if len(letters) < len(s) * 0.7:  # At least 70% letters
        return 0.0
    
    if len(letters) < 10:  # Too short for frequency analysis
        return 0.3
    
    # Check if frequency distribution is "off" (indicating cipher)
    from collections import Counter
    freq = Counter(letters)
    
    # In English, 'E' should be most common (~12.7%)
    # If 'E' is rare, might be Caesar cipher
    total = len(letters)
    e_freq = freq.get('E', 0) / total
    
    # Low E frequency suggests Caesar cipher
    if e_freq < 0.05:  # Much lower than expected 12.7%
        return 0.6
    elif e_freq < 0.08:
        return 0.4
    
    return 0.2

def detect_numbers_pattern(data: bytes) -> float:
    """Detect ASCII number sequences. Returns confidence 0.0-1.0"""
    try:
        s = data.decode('utf-8', errors='ignore')
    except Exception:
        return 0.0
    
    # Look for space/comma separated numbers
    import re
    numbers = re.findall(r'\b\d{1,3}\b', s)
    if len(numbers) < 3:
        return 0.0
    
    # Check if numbers are in ASCII range (32-126)
    ascii_count = sum(1 for n in numbers if 32 <= int(n) <= 126)
    if ascii_count >= len(numbers) * 0.8:  # 80% in ASCII range
        return 0.7
    
    return 0.3

def detect_morse_pattern(data: bytes) -> float:
    """Detect Morse code patterns. Returns confidence 0.0-1.0"""
    try:
        s = data.decode('utf-8', errors='ignore')
    except Exception:
        return 0.0
    
    # Morse uses dots, dashes, spaces
    morse_chars = set('.- /\t\n')
    if not all(c in morse_chars for c in s):
        return 0.0
    
    # Must have both dots and dashes
    if '.' in s and '-' in s:
        return 0.7
    
    return 0.0


def detect_rot8000_pattern(data: bytes) -> float:
    """
    Detects if the text might be ROT8000-encoded Unicode.
    Returns confidence between 0 and 1.
    """
    try:
        s = data.decode('utf-8', errors='ignore')
    except Exception:
        return 0.0

    weird_chars = sum(1 for c in s if ord(c) > 0x8000)
    if not s:
        return 0.0
    ratio = weird_chars / len(s)
    # If 60–90% of chars are in high Unicode range, it's likely ROT8000
    if 0.6 < ratio < 0.9:
        return 0.85
    return 0.0


def analyze_and_prioritize(data: bytes) -> List[Tuple[str, float]]:
    """Analyze data and return prioritized list of likely methods."""
    detections = []
    
    # Run all detection functions
    base64_conf = detect_base64_pattern(data)
    if base64_conf > 0.3:
        detections.append(("base64", base64_conf))
    
    hex_conf = detect_hex_pattern(data)
    if hex_conf > 0.3:
        detections.append(("hex", hex_conf))
    
    binary_conf = detect_binary_pattern(data)
    if binary_conf > 0.3:
        detections.append(("binary", binary_conf))
    
    caesar_conf = detect_caesar_pattern(data)
    if caesar_conf > 0.3:
        detections.append(("caesar", caesar_conf))
    
    numbers_conf = detect_numbers_pattern(data)
    if numbers_conf > 0.3:
        detections.append(("ascii_numbers", numbers_conf))
    
    morse_conf = detect_morse_pattern(data)
    if morse_conf > 0.3:
        detections.append(("morse", morse_conf))

    rot8000_conf = detect_rot8000_pattern(data)
    if rot8000_conf > 0.3:
        detections.append(("rot8000", rot8000_conf))
    
    # Sort by confidence (highest first)
    return sorted(detections, key=lambda x: x[1], reverse=True)

# ---------- Helpers ----------
def is_file(p: str) -> bool:
    try:
        return os.path.isfile(p)
    except Exception:
        return False

def read_value_or_file(v: Optional[str]):
    if v is None: return None
    if is_file(v):
        with open(v, "rb") as f:
            return f.read()
    return v.encode()

# ---------- Key normalization ----------
def normalize_key_map(key_bytes: Optional[bytes]) -> Dict[str, Optional[bytes]]:
    """
    Return a dictionary with several normalized key forms:
      - raw: bytes (original)
      - text: decoded utf-8/latin1 bytes (full original text)
      - digits: bytes of digits-only portion (b'12345') or None
      - vigenere: letters-only uppercase bytes (b'KEY') if any letters exist
      - vigenere_from_digits: if only digits present, map 0->A,1->B,...,9->J to produce a letter key
    """
    out = {'raw': None, 'text': None, 'digits': None, 'vigenere': None, 'vigenere_from_digits': None}
    if not key_bytes:
        return out
    
    # First, decode the key bytes to text
    try:
        text = key_bytes.decode("utf-8", errors="ignore")
    except Exception:
        text = key_bytes.decode("latin1", errors="ignore")
    
    # Check if this is a hex value (e.g., "0x13" or just "13")
    text_stripped = text.strip()
    if text_stripped.startswith('0x') or text_stripped.startswith('0X'):
        # Parse as hex
        try:
            hex_value = int(text_stripped, 16)
            if 0 <= hex_value <= 255:  # Single byte hex value
                out['raw'] = bytes([hex_value])
            else:
                # Multi-byte hex value, convert to bytes
                hex_str = text_stripped[2:]  # Remove 0x prefix
                if len(hex_str) % 2:
                    hex_str = '0' + hex_str  # Pad with leading zero if odd length
                out['raw'] = bytes.fromhex(hex_str)
        except ValueError:
            # If hex parsing fails, treat as regular text
            out['raw'] = key_bytes
    elif text_stripped.isdigit() and len(text_stripped) <= 3:  # Likely a decimal byte value
        try:
            dec_value = int(text_stripped)
            if 0 <= dec_value <= 255:
                out['raw'] = bytes([dec_value])
            else:
                out['raw'] = key_bytes
        except ValueError:
            out['raw'] = key_bytes
    else:
        out['raw'] = key_bytes
    
    # Now process the text for other key forms
    if text:
        out['text'] = text.encode()
        letters = "".join(ch for ch in text if ch.isalpha())
        if letters:
            out['vigenere'] = letters.upper().encode()
        digits = "".join(ch for ch in text if ch.isdigit())
        if digits:
            out['digits'] = digits.encode()
            mapping = {str(i): chr(ord('A') + i) for i in range(10)}
            mapped = "".join(mapping[d] for d in digits)
            out['vigenere_from_digits'] = mapped.encode()
    return out

# ---------- Data classes ----------
@dataclass
class Hit:
    match: str
    span: Tuple[int, int]
    case: str  # "exact" | "partial" | "extra"

@dataclass
class Result:
    data: bytes
    method: str
    score: float = 0.0
    notes: str = ""

@dataclass
class Candidate:
    data: bytes
    chain: Tuple[str, ...]
    depth: int
    score: float = 0.0

# ---------- Scoring & helpers ----------
EN_FREQ = {
    'a':0.08167,'b':0.01492,'c':0.02782,'d':0.04253,'e':0.12702,
    'f':0.02228,'g':0.02015,'h':0.06094,'i':0.06966,'j':0.00153,
    'k':0.00772,'l':0.04025,'m':0.02406,'n':0.06749,'o':0.07507,
    'p':0.01929,'q':0.00095,'r':0.05987,'s':0.06327,'t':0.09056,
    'u':0.02758,'v':0.00978,'w':0.02360,'x':0.0015,'y':0.01974,'z':0.00074,
}

def printable_ratio(b: bytes)->float:
    if not b: return 0.0
    return sum(1 for x in b if 32<=x<127 or x in (9,10,13))/len(b)

def entropy(b: bytes)->float:
    if not b: return 0.0
    freq=[0]*256
    for x in b: freq[x]+=1
    n=len(b); ent=0.0
    for c in freq:
        if c:
            p=c/n
            ent-=p*math.log2(p)
    return ent

def english_score(b: bytes)->float:
    if not b: return -1e9
    pr=printable_ratio(b)
    if pr<0.2: return -1e6+pr
    text=b.decode('utf-8',errors='ignore').lower()
    if not text: return -1e6+pr
    letters=[ch for ch in text if 'a'<=ch<='z']
    if not letters: return -1e3*(1-pr)
    counts={c:0 for c in EN_FREQ}
    for ch in letters: counts[ch]+=1
    n=len(letters); chi=0.0
    for c,exp in EN_FREQ.items():
        obs=counts[c]; E=exp*n
        chi += (obs-E)**2/(E+1e-9)
    ent=entropy(b)
    return -chi + pr*5.0 - abs(ent-4.5)

# ---------- Flag detection & display ----------
def build_main_regex(flag_format: str) -> re.Pattern:
    pat = rf"{re.escape(flag_format)}\{{.*?\}}"
    return re.compile(pat)

def compile_extra_regex(rx: Optional[str]) -> Optional[re.Pattern]:
    if not rx: return None
    try: return re.compile(rx, re.IGNORECASE)
    except re.error: return None

def find_flags(blob: bytes, main_re: re.Pattern, extra_re: Optional[re.Pattern], flag_format: str) -> List[Hit]:
    """
    Flag detector for terminal output.

    ✅ Exact matches: full TOKEN{...}
    ✅ Partial matches: any leet-normalized substring that includes the base flag token (like "pico")
    ✅ URL matches
    ❌ No keyword/COMMON_WORDS matching (report handles that separately)
    """
    hits: List[Hit] = []
    txt = blob.decode('utf-8', errors='ignore')

    # 1️⃣ — Exact flag match, e.g., picoctf{something}
    for m in main_re.finditer(txt):
        hits.append(Hit(m.group(), (m.start(), m.end()), "exact"))
    if hits:
        return hits

    # 2️⃣ — FULL flag format match (not substring) with leet/case-insensitive
    # Normalize the FULL flag format (e.g., "shoai" not just "sho")
    flag_norm = _norm_partial(flag_format)
    norm_txt = _norm_partial(txt)
    
    # Find all occurrences of the FULL normalized flag format
    found_indices = []
    start = 0
    while True:
        idx = norm_txt.find(flag_norm, start)
        if idx == -1:
            break
        found_indices.append(idx)
        start = idx + 1

    for idx in found_indices:
        # Store the actual match position
        match_start = idx
        match_end = idx + len(flag_norm)
        # Extract the original text (preserving case and leet)
        snippet = txt[match_start:match_end]
        hits.append(Hit(snippet, (match_start, match_end), "partial"))

    # 4️⃣ — URLs (blue-highlighted)
    url_pattern = re.compile(r'(?i)\b(?:https?://|www\.)\S+')
    for m in url_pattern.finditer(txt):
        hits.append(Hit(m.group(), (m.start(), m.end()), "partial"))

    # 5️⃣ — Extra regex (if user provided)
    if extra_re:
        for m in extra_re.finditer(txt):
            hits.append(Hit(m.group(), (m.start(), m.end()), "extra"))

    return hits

# ---------- Partial Match Detector ----------
def find_partial_matches(
    chain: Sequence[str],
    blob: Optional[bytes],
    main_re: re.Pattern,
    extra_re: Optional[re.Pattern],
    flag_format: str
) -> List[Tuple[Sequence[str], 'Hit', Optional[bytes]]]:
    """
    Detects partial matches based on flag format only (for terminal printing)
    and stores keyword-based matches silently for reports.
    """
    out = []
    if not blob:
        return out

    txt = blob.decode('utf-8', errors='ignore')

    # --- 1️⃣ Terminal-worthy matches: flag format like picoctf{...} ---
    flag_hits = []
    flag_pattern = re.compile(rf"\b{re.escape(flag_format)}\{{[^{{}}]*\}}", re.IGNORECASE)
    for m in flag_pattern.finditer(txt):
        flag_hits.append(Hit(m.group(), (m.start(), m.end()), "partial"))

    # --- 2️⃣ Report-only keyword matches (not printed) ---
    keyword_hits = []
    if not flag_hits:  # only if no flag-like found
        for w in COMMON_WORDS:
            if w.lower() in txt.lower():
                idx = txt.lower().find(w.lower())
                keyword_hits.append(Hit(w, (idx, idx + len(w)), "report"))

    # --- 3️⃣ Process flag-format partials for terminal printing ---
    for hit in flag_hits:
        start, end = hit.span
        context = ""
        if blob:
            start_line = txt.rfind("\n", 0, start)
            end_line = txt.find("\n", end)
            if start_line == -1:
                start_line = 0
            else:
                start_line += 1
            if end_line == -1:
                end_line = len(txt)
            context = txt[start_line:end_line].strip()
        op_display = " -> ".join(chain) if isinstance(chain, (list, tuple)) else str(chain)
        if '_report_might' in globals():
            _report_might.append((op_display, context or hit.match, [flag_format, "flag-pattern"]))
        out.append((chain, hit, blob))

    # --- 4️⃣ Report-only matches (no terminal print) ---
    for hit in keyword_hits:
        op_display = " -> ".join(chain) if isinstance(chain, (list, tuple)) else str(chain)
        if '_report_might' in globals():
            _report_might.append((op_display, hit.match, [hit.match]))

    return out



_seen_partials = set()  # global memory for deduplication across layers

def print_partial(chain: Sequence[str], hit: Hit, blob: Optional[bytes] = None):
    """
    Print the entire decoded output and highlight ONLY the substring that matched
    the provided flag token (leet-aware). Deduplicate identical full outputs.
    Example output:
    -----------------------------------------------
    Partial Match : kirespicoctfsh0a1b{...} --> matched [sh0a]
    Operation : [hex -> base64]
    -----------------------------------------------
    """
    global _seen_partials, CURRENT_FLAG_TOKEN

    # 1) decode blob to full_text
    full_text = ""
    if blob:
        try:
            full_text = blob.decode("utf-8", errors="ignore")
        except Exception:
            try:
                full_text = blob.decode("latin1", errors="ignore")
            except Exception:
                full_text = str(blob)
    if not full_text:
        full_text = getattr(hit, "match", "") or str(hit)

    # 2) dedupe (skip if we've already printed this exact full_text)
    dedupe_key = re.sub(r"\s+", "", strip_ansi(full_text)).lower()
    if dedupe_key in _seen_partials:
        return
    _seen_partials.add(dedupe_key)

    # 3) prepare normalized flag token
    norm_flag = None
    if CURRENT_FLAG_TOKEN:
        try:
            norm_flag = _norm_partial(CURRENT_FLAG_TOKEN)
            if not norm_flag:
                norm_flag = None
        except Exception:
            norm_flag = None

    # 4) Find the match and highlight it
    matched_part = None
    orig_start = orig_end = None
    try:
        if norm_flag:
            # Build a regex that can find the leet-speak version of the flag token
            rev_leet = {}
            for k, v in _LEET_TABLE.items():
                if v not in rev_leet:
                    rev_leet[v] = [v]
                rev_leet[v].append(k)

            # Build a pattern for the flag token
            token_pattern = ''
            for char in norm_flag.lower():
                if char in rev_leet:
                    opts = [re.escape(c) for c in rev_leet[char]]
                    token_pattern += f"[{''.join(opts)}]"
                else:
                    token_pattern += re.escape(char)
            
            # Search for the token pattern anywhere in text
            # Capture ONLY the matched token (not surrounding text)
            match = re.search(f'({token_pattern})', full_text, re.IGNORECASE)
            if match:
                # Extract only the matched token part (group 1)
                matched_part = match.group(1)
                orig_start, orig_end = match.span(1)
    except Exception as e:
        # Debug: print error if pattern matching fails
        # eprint(f"DEBUG: pattern match failed: {e}")
        matched_part = None
        orig_start = orig_end = None

    # 5) fallback: if we didn't find matched_part via normalized mapping, try hit.span
    if not matched_part:
        try:
            if hasattr(hit, "span"):
                s, e = hit.span
                if 0 <= s < e <= len(full_text):
                    orig_start, orig_end = s, e
                    matched_part = full_text[orig_start:orig_end]
        except Exception:
            matched_part = None

    # Another fallback: if hit.match substring exists somewhere in full_text, use that
    if not matched_part and getattr(hit, "match", None):
        mm = str(hit.match)
        pos = full_text.find(mm)
        if pos != -1:
            orig_start, orig_end = pos, pos + len(mm)
            matched_part = full_text[orig_start:orig_end]

    # 6) prepare highlighted display: highlight only matched_part in green inside full_text
    display_text = full_text
    if matched_part and orig_start is not None and orig_end is not None and 0 <= orig_start < orig_end <= len(full_text):
        # build highlighted string
        pre = full_text[:orig_start]
        mid = full_text[orig_start:orig_end]
        post = full_text[orig_end:]
        display_text = f"{cYEL(pre)}{cGRN(mid)}{cYEL(post)}"
    else:
        # no matched part found; no highlighting
        display_text = full_text

    # 7) print the block
    print(cWHT("------------------------------------------------------------------------------"))
    # Full output label + highlighted full text
    print(f"{cORNG('Partial Match : ')}{cYEL(display_text)}", end=cYEL(""))
    # matched part marker
    if matched_part:
        # Display only the actual matched portion
        token_to_display = strip_ansi(matched_part)
        print(f" {cMAG('--> matched [')}{cORNG(token_to_display)}{cMAG(']')}")
    else:
        print("")  # newline if no matched-part info
    print((f"Operation : [{' -> '.join(chain)}]"))
    print(cWHT("------------------------------------------------------------------------------"))




def print_flag(chain: Sequence[str], hit: Hit):
    print("\n============================================")
    print(f"Flag Found : {cGRN(hit.match)}")
    print(f"Operation :  [{ ' -> '.join(chain) }]")
    print("==============================================\n")




# ---------- ASCII-decimal / octal decoders & ascii-shift bruteforce ----------

def dec_ascii_numbers(b: bytes) -> List[Result]:
    """
    Decode decimal ASCII code sequences to bytes.
    Accept many separators: spaces, commas, dashes, slashes, or contiguous digits.
    Returns [] if no plausible tokens found.
    Examples handled:
      "65 66 67" -> ABC
      "65,66,67" -> ABC
      "65-66-67" -> ABC
      "656667" -> ABC  (even-length contiguous fallback)
    """
    try:
        s = b.decode('utf-8', errors='ignore').strip()
    except Exception:
        s = b.decode('latin1', errors='ignore').strip()

    # find tokens: 0xhh, decimal 1..3 digits
    tokens = re.findall(r'0x[0-9A-Fa-f]{1,2}|\b\d{1,3}\b', s)
    if not tokens:
        # Fallback: contiguous digits that form even-length string (e.g., "656667")
        compact = "".join(ch for ch in s if ch.isdigit())
        if len(compact) >= 4 and len(compact) % 2 == 0:
            tokens = [compact[i:i+2] for i in range(0, len(compact), 2)]
        else:
            return []

    out = bytearray()
    ok = False
    for tok in tokens:
        if tok.lower().startswith("0x"):
            try:
                val = int(tok, 16)
            except Exception:
                continue
        else:
            try:
                val = int(tok, 10)
            except Exception:
                continue
        if 0 <= val <= 255:
            out.append(val)
            ok = True
    if not ok:
        return []
    return [Result(bytes(out), "ascii(dec)")]


def dec_octal_numbers(b: bytes) -> List[Result]:
    """
    Decode octal ASCII code sequences such as '101 102 103' or '\101\102'.
    Returns [] if nothing plausible.
    """
    try:
        s = b.decode('utf-8', errors='ignore')
    except Exception:
        s = b.decode('latin1', errors='ignore')

    # tokens of backslash + 1-3 octal digits, or standalone octal tokens
    tokens = re.findall(r'\\[0-7]{1,3}|\b[0-7]{2,3}\b', s)
    if not tokens:
        return []
    out = bytearray()
    ok = False
    for tok in tokens:
        tok_clean = tok.lstrip("\\")
        try:
            val = int(tok_clean, 8)
        except Exception:
            continue
        if 0 <= val <= 255:
            out.append(val)
            ok = True
    if not ok:
        return []
    return [Result(bytes(out), "ascii(oct)")]


def ascii_shift_bruteforce(b: bytes, topn:int = 6, span:int = 32) -> List[Result]:
    """
    Try additive shifts on raw bytes: for k in -span..+span (excluding 0),
    produce candidate by (byte + k) & 0xFF and score with english_score.
    Returns topn candidates.
    Default span 32 is cheap (63 candidates).
    """
    outs=[]
    if not b:
        return outs
    for k in range(-span, span+1):
        if k == 0:
            continue
        try:
            cand = bytes(((byte + k) & 0xFF) for byte in b)
            outs.append(Result(cand, f"ascii_shift({k:+d})", english_score(cand)))
        except Exception:
            pass
    outs.sort(key=lambda r: r.score, reverse=True)
    return outs[:topn]


# ---------- Base/encoding decoders ----------

def dec_hex(b: bytes)->List[Result]:
    s = re.sub(rb'[^0-9a-fA-F]', b'', b)
    if len(s) < 2: return []
    if len(s) % 2: s = b'0' + s
    try:
        out = binascii.unhexlify(s)
        return [Result(out, "hex")]
    except Exception:
        return []

def dec_binary(b: bytes)->List[Result]:
    s = re.sub(rb'[^01]', b'', b)
    if len(s) < 8 or len(s) % 8: return []
    try:
        out = bytes(int(s[i:i+8],2) for i in range(0,len(s),8))
        return [Result(out, "binary")]
    except Exception:
        return []

def dec_base64(b: bytes)->List[Result]:
    outs=[]
    s=b.strip()
    for p in (0,1,2,3):
        try:
            cand=base64.b64decode(s+b'='*p, validate=False)
            if cand: 
                outs.append(Result(cand,"base64"))
                # Also try UTF-16LE decoding for the decoded bytes
                if len(cand) > 2 and cand[1::2] == b'\x00' * (len(cand)//2):
                    try:
                        utf16_decoded = cand.decode('utf-16le')
                        outs.append(Result(utf16_decoded.encode('utf-8'), "base64(utf16le)"))
                    except Exception:
                        pass
        except Exception: pass
    try:
        cand=base64.urlsafe_b64decode(s+b'==')
        if cand: 
            outs.append(Result(cand,"base64(urlsafe)"))
            # Also try UTF-16LE decoding for urlsafe
            if len(cand) > 2 and cand[1::2] == b'\x00' * (len(cand)//2):
                try:
                    utf16_decoded = cand.decode('utf-16le')
                    outs.append(Result(utf16_decoded.encode('utf-8'), "base64(urlsafe+utf16le)"))
                except Exception:
                    pass
    except Exception: pass
    return outs

def dec_base32(b: bytes)->List[Result]:
    outs=[]
    for casefold in (True,False):
        for p in (0,1,4,6):
            try:
                cand=base64.b32decode(b.strip()+b'='*p, casefold=casefold)
                if cand: outs.append(Result(cand,"base32"))
            except Exception: pass
    return outs

B58_ALPH=b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
B58_INDEX={c:i for i,c in enumerate(B58_ALPH)}
def dec_base58(b: bytes)->List[Result]:
    s=bytes(ch for ch in b.strip() if ch in B58_ALPH)
    if not s: return []
    try:
        n=0
        for c in s: n = n*58 + B58_INDEX[c]
        h=f"{n:x}"; h=("0"+h) if len(h)%2 else h
        out=bytes.fromhex(h)
        pad=len(s)-len(s.lstrip(B58_ALPH[:1]))
        out=b"\x00"*pad + out
        if out: return [Result(out,"base58")]
    except Exception: pass
    return []

def dec_base85(b: bytes)->List[Result]:
    outs=[]
    for fn,name in ((base64.b85decode,"base85"), (base64.a85decode,"ascii85")):
        try:
            cand=fn(b.strip())
            if cand: outs.append(Result(cand,name))
        except Exception:
            pass
    return outs

def dec_base36(b: bytes) -> List[Result]:
    """Decode base36 (0-9, a-z) to bytes."""
    try:
        s = b.decode('utf-8', errors='ignore').strip()
    except Exception:
        s = b.decode('latin1', errors='ignore').strip()
    
    # Remove non-base36 chars
    clean = ''.join(ch for ch in s.lower() if ch in '0123456789abcdefghijklmnopqrstuvwxyz')
    if len(clean) < 2:
        return []
    
    try:
        # Convert base36 to integer, then to hex, then to bytes
        num = int(clean, 36)
        hex_str = hex(num)[2:]  # remove '0x'
        if len(hex_str) % 2:
            hex_str = '0' + hex_str
        out = bytes.fromhex(hex_str)
        return [Result(out, "base36")]
    except Exception:
        return []


def dec_base62(b: bytes) -> List[Result]:
    # blocks and a helper to produce human-readable name
    DIGITS = "0123456789"
    UPPER  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    LOWER  = "abcdefghijklmnopqrstuvwxyz"
    BLOCKS = [DIGITS, UPPER, LOWER]
    BLOCK_NAMES = {DIGITS: "D", UPPER: "U", LOWER: "L"}

    # decode input bytes to string
    try:
        s = b.decode('utf-8', errors='ignore').strip()
    except Exception:
        s = b.decode('latin1', errors='ignore').strip()

    # store decoded results grouped by output bytes
    decoded_map = {}  # bytes -> set of variant-names

    for perm in permutations(BLOCKS, 3):
        alphabet = "".join(perm)
        # name like "DUL", "DLU", etc.
        name = "".join(BLOCK_NAMES[p] for p in perm)

        # clean input (keep only characters present in this alphabet)
        clean = ''.join(ch for ch in s if ch in alphabet)
        if len(clean) < 2:
            # skip too-short cleaned strings (your original check used <2)
            continue

        # build fast lookup for values
        value_of = {ch: idx for idx, ch in enumerate(alphabet)}

        # convert base62 string -> integer
        try:
            num = 0
            for ch in clean:
                # if character not in alphabet, abort this variant (shouldn't happen due to clean)
                if ch not in value_of:
                    raise ValueError("char not in alphabet")
                num = num * 62 + value_of[ch]

            # integer -> bytes (big-endian), mimic previous behavior (no forced nibble padding)
            if num == 0:
                out = b'\x00'
            else:
                blen = (num.bit_length() + 7) // 8
                out = num.to_bytes(blen, 'big')

            # record variant for this output
            if out in decoded_map:
                decoded_map[out].add(name)
            else:
                decoded_map[out] = {name}
        except Exception:
            # ignore this alphabet if it fails
            continue

    # build Result list: one Result per unique decoded bytes, method lists variants
    results: List[Result] = []
    for out_bytes, names in decoded_map.items():
        variant_tag = "base62:" + ",".join(sorted(names))
        results.append(Result(out_bytes, variant_tag))

    return results


def rot5_numbers(b: bytes) -> List[Result]:
    """ROT5 for numbers (0-9 rotated by 5)."""
    try:
        s = b.decode('utf-8', errors='ignore')
    except Exception:
        s = b.decode('latin1', errors='ignore')
    
    # ROT5 (numbers only)
    rot5 = ''.join(
        str((int(ch) + 5) % 10) if ch.isdigit() else ch
        for ch in s
    )
    if rot5 != s:  # only if different from original
        return [Result(rot5.encode(), "rot5")]
    return []

def dec_base92(b: bytes) -> List[Result]:
    base92_mapping = {
        0: '!', 1: '#', 2: '$', 3: '%', 4: '&', 5: "'", 6: '(', 7: ')', 8: '*', 9: '+',
        10: ',', 11: '-', 12: '.', 13: '/', 14: '0', 15: '1', 16: '2', 17: '3', 18: '4', 19: '5',
        20: '6', 21: '7', 22: '8', 23: '9', 24: ':', 25: ';', 26: '<', 27: '=', 28: '>', 29: '?',
        30: '@', 31: 'A', 32: 'B', 33: 'C', 34: 'D', 35: 'E', 36: 'F', 37: 'G', 38: 'H', 39: 'I',
        40: 'J', 41: 'K', 42: 'L', 43: 'M', 44: 'N', 45: 'O', 46: 'P', 47: 'Q', 48: 'R', 49: 'S',
        50: 'T', 51: 'U', 52: 'V', 53: 'W', 54: 'X', 55: 'Y', 56: 'Z', 57: '[', 58: '\\', 59: ']',
        60: '^', 61: '_', 62: 'a', 63: 'b', 64: 'c', 65: 'd', 66: 'e', 67: 'f', 68: 'g', 69: 'h',
        70: 'i', 71: 'j', 72: 'k', 73: 'l', 74: 'm', 75: 'n', 76: 'o', 77: 'p', 78: 'q', 79: 'r',
        80: 's', 81: 't', 82: 'u', 83: 'v', 84: 'w', 85: 'x', 86: 'y', 87: 'z', 88: '{', 89: '|', 90: '}',
    }
    # build reverse map
    symbol_to_index = {v: k for k, v in base92_mapping.items()}

    try:
        s = b.decode('utf-8', errors='ignore')
    except Exception:
        s = b.decode('latin1', errors='ignore')

    # filter only allowed symbols (keep order)
    filtered = "".join(ch for ch in s if ch in symbol_to_index)
    if not filtered:
        return []

    # if odd length, pad with the first symbol '!' (index 0) — same behaviour as your snippet
    if len(filtered) % 2 != 0:
        filtered += '!'

    bit_buffer = 0
    bit_count = 0
    out = bytearray()

    # process pairs -> 0..(91*91-1) -> 13 bits per pair
    for i in range(0, len(filtered), 2):
        ch1 = filtered[i]; ch2 = filtered[i+1]
        idx1 = symbol_to_index.get(ch1)
        idx2 = symbol_to_index.get(ch2)
        if idx1 is None or idx2 is None:
            # skip invalid pair (shouldn't happen after filtering)
            continue
        num = idx1 * 91 + idx2  # in 0..(91*91-1)
        # append 13 bits
        bit_buffer = (bit_buffer << 13) | (num & 0x1FFF)
        bit_count += 13
        # extract bytes while possible (from left-most bits)
        while bit_count >= 8:
            shift = bit_count - 8
            byte = (bit_buffer >> shift) & 0xFF
            out.append(byte)
            bit_count -= 8
            # mask off the top-extracted byte
            bit_buffer &= (1 << shift) - 1 if shift > 0 else 0

    # Return result like other decoders: list of Result
    if out:
        return [Result(bytes(out), "base92")]
    return []

B45_ALPH=b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
B45_INDEX={c:i for i,c in enumerate(B45_ALPH)}
def dec_base45(b: bytes)->List[Result]:
    s=bytes(ch for ch in b.strip() if ch in B45_ALPH)
    if not s: return []
    out=bytearray(); i=0
    try:
        while i<len(s):
            if i+2<len(s):
                x = B45_INDEX[s[i]] + B45_INDEX[s[i+1]]*45 + B45_INDEX[s[i+2]]*45*45
                out.append(x//256); out.append(x%256); i+=3
            elif i+1<len(s):
                x = B45_INDEX[s[i]] + B45_INDEX[s[i+1]]*45
                out.append(x); i+=2
            else: break
        return [Result(bytes(out),"base45")]
    except Exception: return []

B91_ALPH=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\""
B91_DEC={c:i for i,c in enumerate(B91_ALPH)}
def dec_base91(b: bytes)->List[Result]:
    s=bytes(ch for ch in b if ch in B91_DEC)
    if not s: return []
    v=-1; bval=0; nbits=0; out=bytearray()
    try:
        for ch in s:
            c=B91_DEC[ch]
            if v<0: v=c
            else:
                v+=c*91
                bval |= v<<nbits
                nbits += 13 if (v & 8191)>88 else 14
                while nbits>7:
                    out.append(bval & 255); bval >>= 8; nbits-=8
                v=-1
        if v>=0: out.append((bval | (v<<nbits)) & 255)
        if out: return [Result(bytes(out),"base91")]
    except Exception: pass
    return []

def dec_url(b: bytes)->List[Result]:
    try:
        return [Result(urllib.parse.unquote_to_bytes(b.decode('utf-8',errors='ignore')), "url")]
    except Exception: return []

def dec_html(b: bytes)->List[Result]:
    try:
        s=html.unescape(b.decode('utf-8',errors='ignore'))
        return [Result(s.encode(),"html")]
    except Exception: return []

def dec_zlib(b: bytes)->List[Result]:
    try: return [Result(zlib.decompress(b),"zlib")]
    except Exception: return []

def dec_gzip(b: bytes)->List[Result]:
    try:
        import gzip
        return [Result(gzip.decompress(b),"gzip")]
    except Exception: return []

def dec_bz2(b: bytes)->List[Result]:
    try: return [Result(bz2.decompress(b),"bz2")]
    except Exception: return []

def dec_lzma(b: bytes)->List[Result]:
    try: return [Result(lzma.decompress(b),"lzma")]
    except Exception: return []

# ---------- Tiny transforms ----------
def do_reverse(b: bytes) -> List[Result]:
    return [Result(b[::-1], "reverse")]


# ---------- Classical & simple ciphers ----------
def caesar_shift(b: bytes, k:int)->bytes:
    out=bytearray()
    for ch in b:
        if 65<=ch<=90: out.append(((ch-65+k)%26)+65)
        elif 97<=ch<=122: out.append(((ch-97+k)%26)+97)
        else: out.append(ch)
    return bytes(out)

def caesar_bruteforce(b: bytes, topn:int=26)->List[Result]:
    c=[]
    for k in range(26):
        pt=caesar_shift(b,k)
        c.append(Result(pt, f"caesar(+{k})", english_score(pt)))
    c.sort(key=lambda r:r.score, reverse=True)
    return c[:topn]

def rot47(b: bytes)->List[Result]:
    out=bytearray()
    for ch in b:
        if 33<=ch<=126:
            out.append(33 + ((ch-33+47)%94))
        else:
            out.append(ch)
    return [Result(bytes(out), "rot47")]

def atbash(b: bytes)->List[Result]:
    out=bytearray()
    for ch in b:
        if 65<=ch<=90: out.append(90-(ch-65))
        elif 97<=ch<=122: out.append(122-(ch-97))
        else: out.append(ch)
    return [Result(bytes(out),"atbash")]

_VALID_A = [1,3,5,7,9,11,15,17,19,21,23,25]
def _inv_mod(a:int,m:int)->Optional[int]:
    a=a%m
    for x in range(1,m):
        if (a*x)%m==1: return x
    return None

def affine_bruteforce(b: bytes, topn:int=12)->List[Result]:
    outs=[]
    for a in _VALID_A:
        inv=_inv_mod(a,26)
        if inv is None: continue
        for beta in range(26):
            out=bytearray()
            for ch in b:
                if 65<=ch<=90: out.append(((inv*((ch-65)-beta))%26)+65)
                elif 97<=ch<=122: out.append(((inv*((ch-97)-beta))%26)+97)
                else: out.append(ch)
            out=bytes(out)
            outs.append(Result(out, f"affine(a={a},b={beta})", english_score(out)))
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def xor_bytes(data: bytes, key: bytes)->bytes:
    return bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))

def xor_single_byte_bruteforce(b: bytes, key_hint: Optional[bytes]=None, topn:int=6)->List[Result]:
    outs=[]
    
    if key_hint and len(key_hint)==1:
        # Direct XOR with the provided key
        pt=xor_bytes(b,key_hint)
        outs.append(Result(pt,f"xor(0x{key_hint[0]:02x})",english_score(pt)))
        
        # Also try hex-decode then XOR if input looks like hex
        try:
            # Check if input might be hex (even length, only hex chars)
            input_str = b.decode('utf-8', errors='ignore')
            if (len(input_str) >= 4 and len(input_str) % 2 == 0 and 
                all(c in '0123456789abcdefABCDEF' for c in input_str)):
                import binascii
                hex_decoded = binascii.unhexlify(input_str)
                pt_hex = xor_bytes(hex_decoded, key_hint)
                outs.append(Result(pt_hex, f"hex->xor(0x{key_hint[0]:02x})", english_score(pt_hex)))
        except Exception:
            pass
        
        # Return results sorted by score
        outs.sort(key=lambda r:r.score, reverse=True)
        return outs
    
    # Bruteforce mode when no specific key is provided
    for k in range(256):
        key=bytes([k]); pt=xor_bytes(b,key)
        outs.append(Result(pt, f"xor(0x{k:02x})", english_score(pt)))
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def xor_with_user_key(b: bytes, key: bytes) -> List[Result]:
    """
    XOR using a user-supplied key.
    - single-byte key: delegate to xor_single_byte_bruteforce(..., key_hint=key)
    - multi-byte key: do repeating-key XOR and return one Result
    - if key looks like hex ascii, try hex-decoded variant too
    """
    if not key:
        return []

    alt_results: List[Result] = []

    # try: if key looks like ascii hex (e.g., '0x4142' or '4142'), try hex decode variant
    try:
        key_text = None
        try:
            key_text = key.decode('utf-8', errors='ignore').strip()
        except Exception:
            key_text = None

        if key_text:
            hex_candidate = key_text[2:] if key_text.lower().startswith("0x") else key_text
            if re.fullmatch(r'[0-9a-fA-F]+', hex_candidate) and len(hex_candidate) % 2 == 0:
                try:
                    hex_key = bytes.fromhex(hex_candidate)
                    if len(hex_key) == 1:
                        alt_results.extend(xor_single_byte_bruteforce(b, key_hint=hex_key, topn=6))
                    else:
                        pt = xor_bytes(b, hex_key)
                        alt_results.append(Result(pt, f"xor-repeat(hex_key={hex_candidate[:16]}{'...' if len(hex_candidate)>16 else ''})", english_score(pt)))
                except Exception:
                    pass
    except Exception:
        pass

    # single-byte: use single-byte bruteforce function with hint (preserves scoring & variants)
    if len(key) == 1:
        return xor_single_byte_bruteforce(b, key_hint=key, topn=6)

    # multi-byte: repeating XOR
    try:
        pt = xor_bytes(b, key)
        label = f"xor-repeat(key={key.hex()[:32]}{'...' if len(key.hex())>32 else ''})"
        res = Result(pt, label, english_score(pt))
        # prefer the direct-key result, but include hex-variant alternatives if any
        return [res] + alt_results
    except Exception:
        return alt_results


def xor_repeating_key_guess(b: bytes, max_len:int=6, topn:int=4)->List[Result]:
    outs=[]
    for L in range(2, max_len+1):
        key=bytearray()
        for pos in range(L):
            block=b[pos::L]
            bestk=0; bests=-1e9
            for k in range(256):
                s=english_score(bytes(x^k for x in block))
                if s>bests: bests=s; bestk=k
            key.append(bestk)
        keyb=bytes(key); pt=xor_bytes(b,keyb)
        outs.append(Result(pt, f"xor-repeat(len={L},key={keyb.hex()})", english_score(pt)))
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def _shift_letter_dec(ch:int,k:int)->int:
    if 65<=ch<=90: return ((ch-65 - k)%26)+65
    if 97<=ch<=122: return ((ch-97 - k)%26)+97
    return ch

def vigenere_decrypt(b: bytes, key: bytes)->bytes:
    if not key: return b
    keyshifts=[(c-65 if 65<=c<=90 else c-97)%26 for c in key if (65<=c<=90 or 97<=c<=122)]
    if not keyshifts: return b
    out=bytearray(); j=0
    for ch in b:
        if 65<=ch<=90 or 97<=ch<=122:
            k=keyshifts[j%len(keyshifts)]; out.append(_shift_letter_dec(ch,k)); j+=1
        else: out.append(ch)
    return bytes(out)

def guess_key_length_ic(b: bytes, max_len:int=12)->List[int]:
    letters=bytes(ch for ch in b if (65<=ch<=90) or (97<=ch<=122))
    if not letters: return [1,2,3]
    def IC(seq:bytes)->float:
        from collections import Counter
        N=len(seq);
        if N<=1: return 0.0
        cnt=Counter(seq)
        return sum(c*(c-1) for c in cnt.values())/(N*(N-1))
    scores=[]
    for L in range(1,max_len+1):
        parts=[letters[i::L] for i in range(L)]
        avg=sum(IC(p) for p in parts)/max(1,L)
        scores.append((avg,L))
    scores.sort(reverse=True)
    return [L for _,L in scores[:5]]

def vigenere_quick(b: bytes, key_hint: Optional[bytes]=None, topn:int=4)->List[Result]:
    outs=[]
    if key_hint:
        key = key_hint.decode('utf-8',errors='ignore')
        kbytes = key.encode().upper()
        pt=vigenere_decrypt(b,kbytes)
        outs.append(Result(pt,f"vigenere(key='{key}')", english_score(pt)))
        return outs[:topn]
    for L in guess_key_length_ic(b):
        key=[]
        for pos in range(L):
            block=bytes(ch for i,ch in enumerate(b) if i%L==pos and (65<=ch<=90 or 97<=ch<=122))
            bestk=0; bests=-1e9
            for k in range(26):
                dec=bytes(_shift_letter_dec(ch,k) for ch in block)
                s=english_score(dec)
                if s>bests: bests=s; bestk=k
            key.append(bestk)
        keytxt="".join(chr(65+k) for k in key)
        pt=vigenere_decrypt(b, keytxt.encode())
        outs.append(Result(pt, f"vigenere(len={L}, key~='{keytxt}')", english_score(pt)))
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def autokey_decrypt(b:bytes, key_text:str)->bytes:
    key_stream=[(ord(c.upper())-65)%26 for c in key_text if c.isalpha()]
    out=bytearray(); j=0
    for ch in b:
        if 65<=ch<=90 or 97<=ch<=122:
            k = key_stream[j % len(key_stream)] if key_stream else 0
            out.append(_shift_letter_dec(ch, k)); j+=1
        else: out.append(ch)
    return bytes(out)

def beaufort_decrypt(b:bytes, key:str)->bytes:
    ks = [(ord(c.upper())-65)%26 for c in key if c.isalpha()]
    if not ks:
        return b
    out=bytearray(); j=0
    for ch in b:
        if 65<=ch<=90:
            out.append(((ks[j%len(ks)] - (ch-65))%26)+65); j+=1
        elif 97<=ch<=122:
            out.append(((ks[j%len(ks)] - (ch-97))%26)+97); j+=1
        else:
            out.append(ch)
    return bytes(out)

def porta_decrypt(b:bytes, key:str)->bytes:
    def porta_shift(c,k):
        kpair=(ord(k.upper())-65)//2
        alpha="ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        left="NOPQRSTUVWXYZABCDEFGHIJKLM"
        right="ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if 'A'<=c<='Z':
            i=alpha.index(c)
            return right[(i+kpair)%26] if i<13 else left[(i+kpair)%26]
        if 'a'<=c<='z':
            i=alpha.lower().index(c)
            return right.lower()[(i+kpair)%26] if i<13 else left.lower()[(i+kpair)%26]
        return c
    ks=[k for k in key if k.isalpha()]
    out=[]
    j=0
    for ch in b.decode('utf-8',errors='ignore'):
        if ch.isalpha():
            out.append(porta_shift(ch, ks[j%len(ks)] if ks else 'A')); j+=1
        else:
            out.append(ch)
    return "".join(out).encode()

def gronsfeld_decrypt(b:bytes, key_digits:str)->bytes:
    digs=[int(c) for c in key_digits if c.isdigit()]
    if not digs: return b
    out=bytearray(); j=0
    for ch in b:
        if 65<=ch<=90: out.append(((ch-65 - digs[j%len(digs)])%26)+65); j+=1
        elif 97<=ch<=122: out.append(((ch-97 - digs[j%len(digs)])%26)+97); j+=1
        else: out.append(ch)
    return bytes(out)

def rail_fence_decrypt(ct: str, rails:int)->str:
    if rails <= 1 or rails >= len(ct):
        return ct
    
    # Create the rail pattern to know where characters go
    fence = [[None for _ in range(len(ct))] for _ in range(rails)]
    
    # Mark the positions in the zigzag pattern
    rail = 0
    direction = 1
    for i in range(len(ct)):
        fence[rail][i] = True
        rail += direction
        if rail == rails - 1 or rail == 0:
            direction = -direction
    
    # Fill the marked positions with ciphertext characters
    index = 0
    for r in range(rails):
        for c in range(len(ct)):
            if fence[r][c] is True:
                fence[r][c] = ct[index]
                index += 1
    
    # Read off the characters in zigzag order
    result = []
    rail = 0
    direction = 1
    for i in range(len(ct)):
        result.append(fence[rail][i])
        rail += direction
        if rail == rails - 1 or rail == 0:
            direction = -direction
    
    return "".join(result)

def rail_fence_bruteforce(b: bytes, min_r:int=2, max_r:int=10, topn:int=5)->List[Result]:
    txt=b.decode('utf-8',errors='ignore')
    outs=[]
    for r in range(min_r, min(max_r+1, max(3, len(txt)) )):
        try:
            pt=rail_fence_decrypt(txt,r).encode()
            outs.append(Result(pt, f"railfence(rails={r})", english_score(pt)))
        except Exception: pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def scytale_decrypt(b:bytes, width:int)->bytes:
    txt=b.decode('utf-8',errors='ignore')
    if width<=0: return b
    
    # For scytale cipher: reverse the encryption process
    # Encryption fills grid row-wise and reads column-wise
    # So decryption should fill column-wise and read row-wise
    
    length = len(txt)
    rows = math.ceil(length / width)
    
    # Calculate how many columns will have an extra character
    extra_chars = length % width
    
    # Create the grid
    grid = []
    for r in range(rows):
        grid.append([''] * width)
    
    # Fill the grid column by column
    idx = 0
    for col in range(width):
        # Some columns may have one less character if length % width != 0
        col_height = rows if col < extra_chars else rows - 1 if extra_chars > 0 and rows > 1 else rows
        
        for row in range(col_height):
            if idx < length:
                grid[row][col] = txt[idx]
                idx += 1
    
    # Read row by row to get the plaintext
    result = ''
    for row in range(rows):
        for col in range(width):
            if grid[row][col]:
                result += grid[row][col]
    
    return result.encode()

def scytale_bruteforce(b: bytes, min_w:int=2, max_w:int=12, topn:int=4)->List[Result]:
    outs=[]
    for w in range(min_w, max_w+1):
        try:
            pt=scytale_decrypt(b,w)
            outs.append(Result(pt, f"scytale(width={w})", english_score(pt)))
        except Exception:
            pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

def polybius_decrypt(b:bytes, merge_ij:bool=True)->bytes:
    s=re.sub(r'[^1-5]', '', b.decode('utf-8',errors='ignore'))
    if len(s)%2: s=s[:-1]
    alpha="ABCDEFGHIKLMNOPQRSTUVWXYZ" if merge_ij else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    table=[alpha[i:i+5] for i in range(0,25,5)]
    out=[]
    for i in range(0,len(s),2):
        r=int(s[i])-1; c=int(s[i+1])-1
        if 0<=r<5 and 0<=c<5:
            out.append(table[r][c])
    return "".join(out).encode()

_BACON = { 'AAAAA':'A','AAAAB':'B','AAABA':'C','AAABB':'D','AABAA':'E','AABAB':'F','AABBA':'G','AABBB':'H',
    'ABAAA':'I','ABAAB':'J','ABABA':'K','ABABB':'L','ABBAA':'M','ABBAB':'N','ABBBA':'O','ABBBB':'P',
    'BAAAA':'Q','BAAAB':'R','BAABA':'S','BAABB':'T','BABAA':'U','BABAB':'V','BABBA':'W','BABBB':'X',
    'BBAAA':'Y','BBAAB':'Z' }

def baconian_decrypt(b:bytes)->bytes:
    s=b.decode('utf-8',errors='ignore').upper()
    s=s.replace('0','A').replace('1','B')
    s="".join(ch for ch in s if ch in "AB")
    out=[]
    for i in range(0,len(s)-4,5):
        chunk=s[i:i+5]
        out.append(_BACON.get(chunk,'?'))
    return "".join(out).encode()

_MORSE_TABLE = {
    '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F','--.':'G','....':'H','..':'I',
    '.---':'J','-.-':'K','.-..':'L','--':'M','-.':'N','---':'O','.--.':'P','--.-':'Q','.-.':'R',
    '...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X','-.--':'Y','--..':'Z',
    '-----':'0','.----':'1','..---':'2','...--':'3','....-':'4','.....':'5','-....':'6','--...':'7','---..':'8','----.':'9'
}
def morse_decrypt(b:bytes)->bytes:
    s=b.decode('utf-8',errors='ignore').strip()
    words = re.split(r'\s{3,}|/', s)
    out_words=[]
    for w in words:
        letters=w.strip().split()
        out_letters=[_MORSE_TABLE.get(L,'?') for L in letters]
        out_words.append("".join(out_letters))
    return " ".join(out_words).encode()

# ---------- Additional lightweight ciphers & bruteforce wrappers ----------

def _normalize_alpha(text: str) -> str:
    return "".join(ch.upper() for ch in text if ch.isalpha())

# -------- Playfair --------
def playfair_build_table(key: str, merge_j: bool = True) -> List[List[str]]:
    key = _normalize_alpha(key)
    seen = []
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ" if merge_j else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    for ch in key:
        if ch not in seen and ch in alpha:
            seen.append(ch)
    for ch in alpha:
        if ch not in seen:
            seen.append(ch)
    table = [seen[i:i+5] for i in range(0,25,5)]
    return table

def playfair_decrypt(ct: str, key: str, merge_j: bool = True) -> bytes:
    table = playfair_build_table(key, merge_j)
    pos = {}
    for r in range(5):
        for c in range(5):
            pos[table[r][c]] = (r,c)
    s = "".join(ch.upper() for ch in ct if ch.isalpha())
    out=[]
    i=0
    while i < len(s)-1:
        a,b = s[i], s[i+1]
        ra,ca = pos.get(a, (None,None))
        rb,cb = pos.get(b, (None,None))
        if ra is None or rb is None:
            out.append(a); i+=1; continue
        if ra==rb:
            out.append(table[ra][(ca-1)%5]); out.append(table[rb][(cb-1)%5])
        elif ca==cb:
            out.append(table[(ra-1)%5][ca]); out.append(table[(rb-1)%5][cb])
        else:
            out.append(table[ra][cb]); out.append(table[rb][ca])
        i+=2
    if i < len(s):
        out.append(s[i])
    return "".join(out).encode()

def playfair_bruteforce(b: bytes, key_hint: Optional[str]=None, topn:int=4) -> List[Result]:
    txt = b.decode('utf-8', errors='ignore')
    common_keys = []
    if key_hint:
        common_keys.append(key_hint)
    common_keys.extend(["KEY","FLAG","SECRET","PASSWORD","CTF","CRYPTO"])
    outs=[]
    for key in common_keys:
        for merge in (True, False):
            try:
                pt = playfair_decrypt(txt, key, merge_j=merge)
                label = f"playfair(key='{key}',merge_j={merge})"
                outs.append(Result(pt, label, english_score(pt)))
            except Exception:
                pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Bifid --------
def bifid_decrypt(b: bytes, key: str = "", merge_j: bool = True) -> bytes:
    txt = re.sub(r'[^A-Za-z]', '', b.decode('utf-8', errors='ignore')).upper()
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ" if merge_j else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    keyseq = _normalize_alpha(key)
    seen=[]
    for ch in keyseq:
        if ch in alpha and ch not in seen: seen.append(ch)
    for ch in alpha:
        if ch not in seen: seen.append(ch)
    table = [seen[i:i+5] for i in range(0,25,5)]
    pos = {table[r][c]:(r+1,c+1) for r in range(5) for c in range(5)}
    inv = { (r+1,c+1): table[r][c] for r in range(5) for c in range(5) }
    coords=[]
    for ch in txt:
        if ch in pos:
            r,c = pos[ch]; coords.append(r); coords.append(c)
    if not coords:
        return b""
    half = len(coords)//2
    row_coords = coords[:half]
    col_coords = coords[half:]
    plain=[]
    for r,c in zip(row_coords, col_coords):
        plain.append(inv.get((r,c),'?'))
    return "".join(plain).encode()

def bifid_bruteforce(b: bytes, key_hint: Optional[str]=None, topn:int=4) -> List[Result]:
    keys = []
    if key_hint: keys.append(key_hint)
    keys.extend(["KEY","FLAG","SECRET","CTF"])
    outs=[]
    for key in keys:
        for merge in (True, False):
            try:
                pt = bifid_decrypt(b, key=key, merge_j=merge)
                outs.append(Result(pt, f"bifid(key='{key}',merge_j={merge})", english_score(pt)))
            except Exception:
                pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Columnar Transposition (robust decrypt) --------
def _col_transpose_decrypt(text: str, key: str) -> str:
    if not key:
        return text
    # Build key order with stable sort to handle duplicates
    key_tuples = sorted([(ch, idx) for idx, ch in enumerate(key)], key=lambda x: (x[0], x[1]))
    cols = len(key)
    base = len(text) // cols
    extra = len(text) % cols
    col_lens = [base] * cols
    for i in range(extra):
        orig_idx = key_tuples[i][1]
        col_lens[orig_idx] += 1
    cols_data = {}
    idx = 0
    for ch, orig_idx in key_tuples:
        l = col_lens[orig_idx]
        cols_data[orig_idx] = text[idx:idx+l]; idx += l
    rows = max(len(cols_data.get(k,"")) for k in cols_data) if cols_data else 0
    out=[]
    for r in range(rows):
        for j in range(cols):
            col_text = cols_data.get(j, "")
            if r < len(col_text):
                out.append(col_text[r])
    return "".join(out)

# -------- ADFGX / ADFGVX (lightweight) --------
def _build_polybius_from_key(key: str, size: int = 5) -> Tuple[List[List[str]], Dict[str, Tuple[int,int]]]:
    if size == 5:
        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # J merged
    else:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    seq = _normalize_alpha(key)
    # allow digits for 6x6
    seq = "".join(ch for ch in (key.upper() if key else "") if (ch.isalnum()))
    seen=[]
    for ch in seq:
        if ch in alphabet and ch not in seen: seen.append(ch)
    for ch in alphabet:
        if ch not in seen: seen.append(ch)
    table = [seen[i:i+size] for i in range(0, size*size, size)]
    pos = { table[r][c]: (r,c) for r in range(size) for c in range(size) }
    return table, pos

def _adfgx_decode_pairs(code: str, setchars: str, table: List[List[str]]) -> str:
    idxmap = {ch:i for i,ch in enumerate(setchars)}
    size = len(setchars)
    out=[]
    for i in range(0, len(code), 2):
        pair = code[i:i+2]
        if len(pair) < 2 or pair[0] not in idxmap or pair[1] not in idxmap:
            continue
        r = idxmap[pair[0]]
        c = idxmap[pair[1]]
        if 0 <= r < len(table) and 0 <= c < len(table):
            out.append(table[r][c])
    return "".join(out)

def adfgx_adfgvx_bruteforce(b: bytes, key_hint: Optional[str]=None, topn:int=3) -> List[Result]:
    s = b.decode('utf-8', errors='ignore').upper()
    outs=[]
    for setchars, size in (("ADFGX",5), ("ADFGVX",6)):
        code = re.sub(f"[^{setchars}]", "", s)
        if len(code) < 4:  # too short to be meaningful
            continue
        # square keys and column keys to try
        sq_keys = []
        col_keys = []
        if key_hint:
            kh = "".join(ch for ch in key_hint.upper() if ch.isalnum())
            if kh: 
                sq_keys.append(kh)
                col_keys.append(kh)
        sq_keys.extend(["KEY","SECRET"])
        col_keys.extend(["KEY","PASSWORD","SECRET"])
        # try (1) columnar decrypt then pair decode, and (2) direct pair decode
        for sk in sq_keys:
            table, _ = _build_polybius_from_key(sk, size=size)
            # (2) direct decode
            pt = _adfgx_decode_pairs(code, setchars, table)
            outs.append(Result(pt.encode(), f"adf{setchars.lower()}(square='{sk}')", english_score(pt.encode())))
            # (1) with columnar key
            for ck in col_keys:
                try:
                    decol = _col_transpose_decrypt(code, ck)
                    pt2 = _adfgx_decode_pairs(decol, setchars, table)
                    outs.append(Result(pt2.encode(), f"adf{setchars.lower()}(square='{sk}',col='{ck}')", english_score(pt2.encode())))
                except Exception:
                    pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Hill 2x2 (proper) --------
def _mod_inv(a: int, m: int) -> Optional[int]:
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def _hill_decrypt_2x2(b: bytes, mat: Tuple[int,int,int,int]) -> bytes:
    txt = re.sub(r'[^A-Za-z]', '', b.decode('utf-8',errors='ignore')).upper()
    if not txt: return b""
    a, b2, c, d = mat
    det = (a * d - b2 * c) % 26
    inv_det = _mod_inv(det, 26)
    if inv_det is None:
        return txt.encode()
    inv_mat = [
        ( inv_det * d) % 26,
        (-inv_det * b2) % 26,
        (-inv_det * c) % 26,
        ( inv_det * a) % 26
    ]
    nums = [ord(ch) - 65 for ch in txt]
    out_chars = []
    for i in range(0, len(nums), 2):
        x = nums[i]
        y = nums[i+1] if i+1 < len(nums) else ord('X') - 65
        p0 = (inv_mat[0]*x + inv_mat[1]*y) % 26
        p1 = (inv_mat[2]*x + inv_mat[3]*y) % 26
        out_chars.append(chr(p0 + 65))
        out_chars.append(chr(p1 + 65))
    return "".join(out_chars).encode()

def hill_bruteforce(b: bytes, topn:int=4) -> List[Result]:
    candidates = [
        (3,3,2,5), (9,2,7,3), (11,8,3,7), (5,17,8,3), (7,8,11,11)
    ]
    outs=[]
    for m in candidates:
        try:
            pt = _hill_decrypt_2x2(b, m)
            outs.append(Result(pt, f"hill2x2(mat={m})", english_score(pt)))
        except Exception:
            pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Four-square (simple) --------
def four_square_decrypt(b: bytes, key1: str="", key2: str="", merge_j: bool=True) -> bytes:
    txt = re.sub(r'[^A-Za-z]', '', b.decode('utf-8',errors='ignore')).upper()
    if not txt: return b""
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ" if merge_j else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    def build_grid(k):
        seq=_normalize_alpha(k)
        seen=[]
        for ch in seq:
            if ch in alpha and ch not in seen: seen.append(ch)
        for ch in alpha:
            if ch not in seen: seen.append(ch)
        return [seen[i:i+5] for i in range(0,25,5)]
    g0 = build_grid("")       # top-left (plain)
    g1 = build_grid(key1)     # top-right
    g2 = build_grid(key2)     # bottom-left
    g3 = build_grid("")       # bottom-right
    pos0 = {g0[r][c]:(r,c) for r in range(5) for c in range(5)}
    pos3 = {g3[r][c]:(r,c) for r in range(5) for c in range(5)}
    out=[]
    for i in range(0,len(txt),2):
        a=txt[i]; bch = txt[i+1] if i+1 < len(txt) else 'X'
        ra,ca = pos3.get(a,(None,None))
        rb,cb = pos0.get(bch,(None,None))
        if ra is None or rb is None:
            out.append(a); continue
        out.append(g2[ra][cb]); out.append(g1[rb][ca])
    return "".join(out).encode()

def four_square_bruteforce(b: bytes, key_hint: Optional[str]=None, topn:int=4) -> List[Result]:
    keys = []
    if key_hint: keys.append(key_hint)
    keys.extend(["KEY","SECRET","CTF"])
    outs=[]
    for k1 in keys:
        for k2 in keys:
            try:
                pt=four_square_decrypt(b,k1,k2,merge_j=True)
                outs.append(Result(pt, f"foursquare(k1='{k1}',k2='{k2}')", english_score(pt)))
            except Exception:
                pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Nihilist (very light) --------
def nihilist_decrypt(b: bytes, key: str="") -> bytes:
    s = re.sub(r'[^0-9A-Za-z]', '', b.decode('utf-8',errors='ignore')).upper()
    if not s: return b""
    alpha="ABCDEFGHIKLMNOPQRSTUVWXYZ"
    table=[alpha[i:i+5] for i in range(0,25,5)]
    pos = {table[r][c]:(r+1,c+1) for r in range(5) for c in range(5)}
    digits = re.findall(r'\d+', s)
    if digits:
        letters=[]
        for chunk in digits:
            for i in range(0,len(chunk),2):
                p=chunk[i:i+2]
                if len(p)<2: continue
                r=int(p[0])-1; c=int(p[1])-1
                if 0<=r<5 and 0<=c<5:
                    letters.append(table[r][c])
        return "".join(letters).encode()
    # fallback: return filtered letters
    letters = "".join(ch for ch in s if ch.isalpha())
    return letters.encode()

def nihilist_bruteforce(b: bytes, key_hint: Optional[str]=None, topn:int=3) -> List[Result]:
    keys = []
    if key_hint: keys.append(key_hint)
    keys.extend(["KEY","SECRET","CTF"])
    outs=[]
    for k in keys:
        try:
            pt = nihilist_decrypt(b, key=k)
            outs.append(Result(pt, f"nihilist(key='{k}')", english_score(pt)))
        except Exception:
            pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Trifid (very light) --------
def trifid_decrypt(b: bytes, period: int = 5) -> bytes:
    s = re.sub(r'[^A-Za-z]', '', b.decode('utf-8',errors='ignore')).upper()
    if not s: return b""
    out=[]
    for i in range(0,len(s),period):
        block = s[i:i+period]
        out.append(block[::-1] if len(block)==period else block)
    return "".join(out).encode()

def trifid_bruteforce(b: bytes, topn:int=3) -> List[Result]:
    outs=[]
    for p in (3,5,7):
        try:
            pt = trifid_decrypt(b, period=p)
            outs.append(Result(pt, f"trifid(period={p})", english_score(pt)))
        except Exception:
            pass
    outs.sort(key=lambda r:r.score, reverse=True)
    return outs[:topn]

# -------- Tiny Substitution helper (cheap) --------
def substitution_simple_swaps(b: bytes, topn:int=4) -> List[Result]:
    """
    Cheap heuristic substitution attempts:
    - Find the top up-to-4 most frequent letters in the ciphertext.
    - Map them to the top target letters ('E','T','A','O',...) in a few shifted ways.
    - Return best scoring results.
    This avoids ValueError by ensuring source and dest strings have equal length.
    """
    txt = b.decode('utf-8',errors='ignore')
    letters = [ch for ch in txt.upper() if 'A'<=ch<='Z']
    if not letters:
        return []
    from collections import Counter
    freq = [x for x,_ in Counter(letters).most_common(8)]
    # limit to at most 4 source letters (as the old logic attempted)
    src_letters = freq[:4]
    if not src_letters:
        return []

    # Choose target letters (length must match src_letters)
    base_targets = ['E','T','A','O','I','N','S','R']
    max_map = len(src_letters)
    targets = base_targets[:max_map]

    outs: List[Result] = []
    # Try a few shifted mappings of targets to avoid combinatorial explosion
    for shift in range(max_map):
        src = ''.join(src_letters[:max_map])
        dst = ''.join(targets[(i+shift) % max_map] for i in range(max_map))
        try:
            trans = str.maketrans(src, dst)
            cand = txt.upper().translate(trans)
            outs.append(Result(cand.encode(), f"subst_map(shift={shift},{src}->{dst})", english_score(cand.encode())))
        except Exception:
            continue

    # If we didn't create any mapping (unlikely), return empty
    if not outs:
        return []

    outs.sort(key=lambda r: r.score, reverse=True)
    return outs[:topn]


# -------- Fibonacci cipher --------
def fibonacci_generate_sequence(n: int) -> List[int]:
    """Generate first n Fibonacci numbers."""
    if n <= 0: return []
    if n == 1: return [1]
    if n == 2: return [1, 1]
    fib = [1, 1]
    for i in range(2, n):
        fib.append(fib[i-1] + fib[i-2])
    return fib

def fibonacci_encrypt_text(text: str, start_pos: int = 0) -> bytes:
    """Encrypt text using Fibonacci sequence as shift values."""
    if not text: return b""
    letters = [ch for ch in text.upper() if 'A' <= ch <= 'Z']
    if not letters: return text.encode()
    
    # Generate enough Fibonacci numbers
    fib_seq = fibonacci_generate_sequence(len(letters) + start_pos)
    if len(fib_seq) < len(letters): 
        return text.encode()  # fallback
    
    result = []
    for i, ch in enumerate(letters):
        shift = fib_seq[i + start_pos] % 26
        new_ch = chr(((ord(ch) - ord('A') + shift) % 26) + ord('A'))
        result.append(new_ch)
    
    return ''.join(result).encode()

def fibonacci_decrypt_text(text: str, start_pos: int = 0) -> bytes:
    """Decrypt text using Fibonacci sequence as shift values."""
    if not text: return b""
    letters = [ch for ch in text.upper() if 'A' <= ch <= 'Z']
    if not letters: return text.encode()
    
    # Generate enough Fibonacci numbers
    fib_seq = fibonacci_generate_sequence(len(letters) + start_pos)
    if len(fib_seq) < len(letters): 
        return text.encode()  # fallback
    
    result = []
    for i, ch in enumerate(letters):
        shift = fib_seq[i + start_pos] % 26
        new_ch = chr(((ord(ch) - ord('A') - shift) % 26) + ord('A'))
        result.append(new_ch)
    
    return ''.join(result).encode()

def fibonacci_bruteforce(b: bytes, topn: int = 8) -> List[Result]:
    """Try Fibonacci cipher with different starting positions."""
    try:
        text = b.decode('utf-8', errors='ignore')
    except Exception:
        text = b.decode('latin1', errors='ignore')
    
    if not text or not any('A' <= ch <= 'Z' or 'a' <= ch <= 'z' for ch in text):
        return []
    
    outs = []
    # Try different starting positions in Fibonacci sequence
    for start in range(min(10, len(text))):
        try:
            pt = fibonacci_decrypt_text(text, start_pos=start)
            if pt:
                score = english_score(pt)
                outs.append(Result(pt, f"fibonacci(start={start})", score))
        except Exception:
            continue
    
    outs.sort(key=lambda r: r.score, reverse=True)
    return outs[:topn]

# -------- Homophonic substitution (CTF-friendly) --------
def homophonic_decode_bytes(b: bytes) -> bytes:
    """
    Decode a homophonic substitution that encodes letters as 2-digit codes.
    Accepts bytes, tolerates separators, returns bytes plaintext (uppercase).
    Unknown codes become '?'
    """
    # mapping derived from your table (string keys '00'..'99' -> letters)
    M = {
        '21': 'A', '27': 'A', '31': 'A', '40': 'A',
        '15': 'B',
        '01': 'C', '33': 'C',
        '20': 'D', '34': 'D',
        '22': 'E', '28': 'E', '32': 'E', '36': 'E', '37': 'E',
        '05': 'F',
        '17': 'G',
        '14': 'H',
        '02': 'I', '29': 'I', '38': 'I', '41': 'I',
        '19': 'J',
        '03': 'K',
        '07': 'L', '39': 'L', '42': 'L',
        '09': 'M', '43': 'M',
        '12': 'N', '48': 'N', '97': 'N',
        '18': 'O', '60': 'O', '85': 'O',
        '26': 'P', '44': 'P',
        '25': 'Q',
        '24': 'R', '49': 'R',
        '10': 'S', '30': 'S', '45': 'S', '99': 'S',
        '06': 'T', '96': 'T', '55': 'T',
        '16': 'U', '94': 'U',
        '23': 'V',
        '13': 'W',
        '11': 'X',
        '08': 'Y',
        '04': 'Z'
    }

    # Decode: Remove non-digit characters, then chunk into 2-digit groups.
    try:
        s = b.decode('utf-8', errors='ignore')
    except Exception:
        s = b.decode('latin1', errors='ignore')

    digits = "".join(ch for ch in s if ch.isdigit())
    if not digits:
        # maybe ciphertext contains letters that are actually digit pairs separated by spaces,
        # try splitting by whitespace and taking tokens that look like 2-digit.
        tokens = re.findall(r'\b\d{2}\b', s)
        if tokens:
            decoded = "".join(M.get(tok, '?') for tok in tokens)
            return decoded.encode()
        return b""

    # if odd length, drop trailing char (could also try prefixing 0, but safer to drop)
    if len(digits) % 2 == 1:
        digits = digits[:-1]

    out_chars = []
    for i in range(0, len(digits), 2):
        chunk = digits[i:i+2]
        out_chars.append(M.get(chunk, '?'))
    return "".join(out_chars).encode()

def homophonic_bruteforce(b: bytes, topn: int = 3) -> List[Result]:
    """
    Wrapper to fit pipeline: returns a small list of Result objects.
    Currently we only try the single known mapping (cheap). If you add
    alternate mappings or key-based variants, extend here.
    """
    try:
        pt = homophonic_decode_bytes(b)
        return [Result(pt, "homophonic", english_score(pt))]
    except Exception:
        return []




# -------- Caesar Box / Columnar Box (Rectangle Transposition) --------
def box_cipher_bruteforce(b: bytes, max_width: int = 20, topn: int = 5) -> List[Result]:
    """
    Try multiple rectangle widths for 'Caesar Box' style transposition.
    Returns a list of Result objects ranked by english_score.
    """

    try:
        s = b.decode('utf-8', errors='ignore')
    except Exception:
        s = b.decode('latin1', errors='ignore')

    L = len(s)
    if L < 4:
        return []

    outs = []

    # generate candidate widths
    sizes = set()
    for w in range(2, min(max_width, L) + 1):
        sizes.add(w)
    for w in range(2, int(math.sqrt(L)) + 1):
        if L % w == 0:
            sizes.add(w)
            sizes.add(L // w)

    for width in sorted(sizes):
        height = math.ceil(L / width)
        num_long = L - (height - 1) * width
        cols = []
        idx = 0
        for col in range(width):
            col_len = height if col < num_long else height - 1
            cols.append(s[idx:idx + col_len])
            idx += col_len

        # reconstruct plaintext reading row-wise
        grid = []
        for r in range(height):
            row_chars = []
            for c in range(width):
                if r < len(cols[c]):
                    ch = cols[c][r]
                else:
                    ch = '_'
                row_chars.append(ch)
            grid.append(row_chars)

        plaintext = "".join(ch for row in grid for ch in row)
        clean = plaintext.rstrip('_')
        score = english_score(clean.encode('utf-8', errors='ignore'))
        outs.append(Result(clean.encode(), f"box(width={width},height={height})", score))

    outs.sort(key=lambda r: r.score, reverse=True)
    return outs[:topn]



# ---------- ECV (reverse reduce) decoder ----------
import ast

def _decrypt_ecv_single_int(encrypted_value: int) -> str:
    """
    Reverse the reduce-like obfuscation that was described:
      for s in reversed([16,32,64,128]):
          value = value ^ s
          value = value >> s
      root = isqrt(value); return chr(root)

    This function implements that and returns a single-character string.
    If any step fails or root is out-of-range, returns '?'.
    """
    try:
        # sequence used in your snippet
        n = [16, 32, 64, 128]
        value = int(encrypted_value)
        for s in reversed(n):
            # undo the XOR and the left shift
            value = value ^ s
            value = value >> s
        # integer sqrt
        root = math.isqrt(value)
        if 0 <= root <= 0x10FFFF:
            return chr(root)
        return '?'
    except Exception:
        return '?'

def _parse_big_ints_from_text(s: str) -> List[int]:
    """
    Try several heuristics to pull out big integers from the text:
      - Python-style list literal: [1234, 5678, ...]
      - Comma/space/dash-separated numbers
      - Multi-line numbers
      - Fallback: any long integer tokens (10+ digits) found by regex
    Returns a list of ints (may be empty).
    """
    nums = []
    s = s.strip()
    # 1) try to parse a python list literal
    if s.startswith('[') and s.endswith(']'):
        try:
            lst = ast.literal_eval(s)
            if isinstance(lst, (list, tuple)) and all(isinstance(x, int) for x in lst):
                return list(lst)
        except Exception:
            pass

    # 2) find all integer tokens (allow very large)
    token_matches = re.findall(r'\d{6,}', s)  # tokens of length >=6 digits (tunable)
    if token_matches:
        try:
            return [int(t) for t in token_matches]
        except Exception:
            pass

    # 3) split on common separators and parse
    sep_tokens = re.split(r'[,\s\]\[\(\)\-;:]+', s)
    for tok in sep_tokens:
        if not tok: continue
        if re.fullmatch(r'\d{1,}', tok):
            try:
                nums.append(int(tok))
            except Exception:
                pass
    return nums

def dec_ecv(b: bytes) -> List[Result]:
    """
    Decoder wrapper to detect and attempt ECV-style big-integer list decoding.
    If the input contains large integers, attempts to decode each into a character
    using the reversal algorithm. Returns a Result with plaintext when found,
    otherwise returns [].
    """
    try:
        s = b.decode('utf-8', errors='ignore').strip()
    except Exception:
        s = b.decode('latin1', errors='ignore').strip()

    ints = _parse_big_ints_from_text(s)
    if not ints:
        return []

    # Cap how many we decode to prevent huge loops
    MAX_DECODE = 4096
    if len(ints) > MAX_DECODE:
        ints = ints[:MAX_DECODE]

    chars = []
    for val in ints:
        ch = _decrypt_ecv_single_int(val)
        chars.append(ch)
    plain = "".join(chars)

    # Filter out degenerate results (too many ? or non-printable)
    printable = "".join(ch for ch in plain if 32 <= ord(ch) < 127)
    ratio = len(printable) / max(1, len(plain))
    if len(plain) == 0 or ratio < 0.25:
        # not a promising decode
        return []
    return [Result(plain.encode('utf-8', errors='ignore'), "ecv", english_score(plain.encode('utf-8', errors='ignore')))]


# -------- Twin Hex (trigrams base36 -> ASCII bigrams) --------
ASCII_MIN = 32
ASCII_MAX = 127
ALPHABET_SIZE = ASCII_MAX - ASCII_MIN + 1  # 96
MAX_TWIN_INDEX = ALPHABET_SIZE * ALPHABET_SIZE - 1  # 9215

def _base36_to_int_token(s: str) -> int:
    """Convert base36 token (0-9,a-z) to integer (case-insensitive)."""
    s = s.lower()
    # allow tokens up to length 3 (base36) — int(s,36) will raise if invalid
    return int(s, 36)

def _index_to_bigram(idx: int) -> str:
    """Map integer 0..9215 into two ASCII chars (range 32..127 inclusive)."""
    if not (0 <= idx <= MAX_TWIN_INDEX):
        raise ValueError(f"Index {idx} out of TwinHex range (0..{MAX_TWIN_INDEX})")
    a = idx // ALPHABET_SIZE
    b = idx % ALPHABET_SIZE
    return chr(ASCII_MIN + a) + chr(ASCII_MIN + b)

def _tokenize_twinhex_text(s: str):
    """
    Split input into base36 tokens of length up to 3.
    Accepts whitespace-separated tokens; if a token has longer length,
    it is chunked into 3-char pieces. E.g. "52b5wk540" -> ["52b","5wk","540"].
    """
    parts = []
    for tok in s.split():
        if not tok:
            continue
        i = 0
        while i < len(tok):
            parts.append(tok[i:i+3])
            i += 3
    # fallback: if user provided a continuous string without spaces, and split() yields single token,
    # the loop above already chunked it. So parts will be non-empty.
    return parts

def decode_twinhex_text(ciphertext: str, verbose: bool = False) -> str:
    """
    Decode a Twin Hex textual ciphertext into plaintext string.
    Tokenizes into base36 1..3 char tokens, converts each token -> index -> two ASCII chars.
    """
    if not ciphertext:
        return ""
    tokens = _tokenize_twinhex_text(ciphertext.strip())
    if verbose:
        # debug printing if needed
        print(f"[twinhex] tokens: {tokens}")
    out = []
    for t in tokens:
        if not t:
            continue
        try:
            idx = _base36_to_int_token(t)
        except Exception as e:
            raise ValueError(f"Invalid TwinHex token {t!r}: {e}") from e
        if idx > MAX_TWIN_INDEX:
            raise ValueError(f"TwinHex token {t!r} decoded to {idx}, > {MAX_TWIN_INDEX}")
        out.append(_index_to_bigram(idx))
    return "".join(out)

def dec_twinhex(b: bytes) -> List[Result]:
    """
    Bytes -> List[Result] wrapper so TwinHex fits into your decoder pipeline.
    Accepts any bytes, decodes to str (latin1/utf-8 tolerant), extracts tokens and returns result.
    """
    try:
        s = b.decode('utf-8', errors='ignore').strip()
    except Exception:
        s = b.decode('latin1', errors='ignore').strip()
    if not s:
        return []
    try:
        pt = decode_twinhex_text(s, verbose=False)
        return [Result(pt.encode('utf-8', errors='ignore'), "twinhex")]
    except Exception:
        # if decoding fails, return empty list (so it doesn't spam errors)
        return []


# ---------- ROT8000 (dcode.fr variant) ----------
def rot8000(text: str) -> str:
    """
    Encrypts or decrypts a string using the ROT8000 cipher (dcode.fr variant).
    This version uses a pre-computed character map.
    """
    import json
    valid_code_points_str = '{\"33\":true,\"127\":false,\"161\":true,\"5760\":false,\"5761\":true,\"8192\":false,\"8203\":true,\"8232\":false,\"8234\":true,\"8239\":false,\"8240\":true,\"8287\":false,\"8288\":true,\"12288\":false,\"12289\":true,\"55296\":false,\"57344\":true}'
    valid_code_points = {int(k): v for k, v in json.loads(valid_code_points_str).items()}

    BMP_SIZE = 0x10000
    validintlist = []
    currvalid = False

    for i in range(BMP_SIZE):
        if i in valid_code_points:
            currvalid = valid_code_points[i]
        if currvalid:
            validintlist.append(i)
    
    rotatenum = len(validintlist) // 2

    rotlist = {}
    for i in range(len(validintlist)):
        rotlist[chr(validintlist[i])] = chr(validintlist[(i + rotatenum) % (rotatenum * 2)])

    outstring = ""
    for char in text:
        if char not in rotlist:
            outstring += char
            continue
        outstring += rotlist[char]
    
    return outstring

def rot8000_bytes(data: bytes) -> bytes:
    """Wrapper: decode -> rot8000 -> encode (utf-8)."""
    s = data.decode("utf-8", errors="ignore")
    return rot8000(s).encode("utf-8", errors="ignore")






































# ---------- Registries ----------
PHASE1_DECODERS: List[Callable[[bytes], List[Result]]] = [
    dec_hex, dec_binary, dec_ascii_numbers, dec_octal_numbers,dec_ecv,
    dec_base64, dec_base32, dec_base36, dec_base62, dec_base58, dec_base85, dec_base45, dec_base91, dec_base92,
    dec_url, dec_html,
    dec_zlib, dec_gzip, dec_bz2, dec_lzma,
    lambda b: atbash(b),
    lambda b: rot47(b),
    rot5_numbers,
    do_reverse,
    dec_twinhex,
    lambda b: [Result(rot8000_bytes(b), "rot8000")]
]

BASE_NAMES = {"base64","base32","base36","base62","base58","base85","ascii85","base45","base91","base92","hex","binary","url","html","zlib","gzip","bz2","lzma","atbash","rot47","rot5","reverse","ascii(dec)","ascii(oct)","ascii_shift","ecv","twinhex","caesar","rot13",'rot8000'}

hardcoded_combos = [
    # HIGH priority / very common (3-4 layers)
    ['base64','hex','rot13'],
    ['base64','hex','base32'],
    ['base32','hex','base64'],
    ['base64','xor','rot13'],
    ['base64','base32','xor'],
    ['hex','base64','xor'],
    ['binary','base64','gzip'],
    ['url','base64','hex'],
    ['base64','gzip','hex'],
    ['base64','base85','hex'],
    ['hex','base64','base32'],
    ['base64','hex','base32'],
    ['base64','rot13','base64'],
    ['hex','xor','rot13'],
    ['morse','binary','base64'],
    ['binary','hex','base64'],
    ['base64','xor','base32'],
    ['base32','base64','rot13'],
    ['base64','base32','base85'],
    ['base64','base92','hex'],
    ['base92','base64','rot13'],
    ['base64','base91','xor'],
    ['base58','base64','hex'],
    ['base64','base58','hex'],
    ['hex','vigenere','base64'],
    ['base36','base64','rot13'],
    ['rot8000','base64','hex'],
    ['rot8000','base58','hex'],
    ['rot8000','base64','hex'],
    ['hex','base64','rot8000'],

    # common mixes 4 layers
    ['base64','hex','xor','rot13'],
    ['binary','base64','gzip','hex'],
    ['url','base64','hex','rot13'],
    ['base85','base64','xor','rot13'],
    ['hex','gzip','base64','rot13'],
    ['base64','gzip','bz2','hex'],
    ['base64','hex','base85','rot13'],
    ['base64','base92','base32','xor'],
    ['base64','xor','hex','rot13'],
    ['base91','base64','gzip','hex'],
    ['base58','base64','gzip','hex'],
    ['base64','rot13','xor','base32'],
    ['binary','base64','base32','rot13'],
    ['morse','binary','hex','base64'],
    ['hex','base32','base64','gzip'],
    ['base36','base64','xor','rot13'],
    ['base64','hex','base32','rot13'],
    ['vigenere','base32','hex','base64'],
    ['rot8000','base64','gzip','hex'],
    ['rot8000','base85','base64','hex'],
    ['rot8000','base64','caesar','hex'],
    ['rot8000','base58','caesar','hex'],
    ['hex','base64','gzip','rot13'],

    # 5-layer common / realistic
    ['base64','hex','xor','base32','rot13'],
    ['binary','base64','gzip','hex','xor'],
    ['base64','base85','hex','rot13','base32'],
    ['url','base64','hex','base32','gzip'],
    ['morse','binary','base64','gzip','hex'],
    ['base58','base64','base85','xor','rot13'],
    ['base64','gzip','bz2','hex','rot13'],
    ['binary','hex','base64','xor','rot13'],
    ['base91','base64','gzip','hex','rot13'],
    ['base92','base64','hex','xor','rot13'],
    ['base64','base32','base85','hex','rot13'],
    ['rot8000','base64','hex','xor','rot13'],

    # 6-layer realistic / harder
    ['base64','base85','hex','xor','rot13','gzip'],
    ['binary','base64','base32','base58','caesar','xor'],
    ['base64','gzip','hex','base32','rot13','base85'],
    ['url','base91','base64','gzip','xor','hex'],
    ['base58','base64','base85','xor','rot13','base32'],
    ['base64','hex','base85','rot13','xor','gzip'],
    ['binary','hex','base64','gzip','rot13','bz2'],
    ['base92','base64','base85','hex','xor','rot13'],
    ['base64','rot13','xor','base32','gzip','hex'],
    ['rot8000','base64','gzip','hex','xor','rot13'],

    # 7-layer combos (complex)
    ['base64','hex','xor','base32','rot13','gzip','bz2'],
    ['binary','base64','gzip','hex','xor','rot13','base32'],
    ['base64','base85','hex','xor','rot13','base32','gzip'],
    ['url','base64','base85','hex','rot13','xor','base32'],
    ['morse','binary','base64','gzip','hex','xor','rot13'],
    ['base92','base85','base64','hex','xor','rot13','gzip'],
    ['base64','base91','base85','hex','rot13','xor','base32'],
    ['rot8000','base64','base85','hex','xor','rot13','gzip'],

    # 8-layer combos (final-boss)
    ['base64','base85','hex','xor','rot13','gzip','bz2','base32'],
    ['binary','base64','base32','base58','caesar','xor','gzip','hex'],
    ['base92','base64','gzip','hex','base32','rot13','xor','bz2'],
    ['url','base91','base64','gzip','hex','xor','rot13','base32'],
    ['base58','base64','base85','xor','rot13','base32','gzip','hex'],
    ['rot8000','binary','base64','gzip','hex','xor','rot13','base32'],

    # archive/container + encoding mixes
    ['hex','gzip','tar'],
    ['base64','gzip','tar','hex'],
    ['base64','bz2','hex'],
    ['base64','xz','hex'],
    ['hex','bz2','base64'],
    ['hex','gzip','tar','xz','base64'],
    ['zip','base64','gzip','hex'],
    ['tar','gzip','base64','hex','rot13'],
    ['base92','base64','gzip','hex'],

    # stego/chunk extraction mixes
    ['jpeg_chunks','base64','gzip'],
    ['png_chunks','base64','gzip'],
    ['jpeg_chunks','base64','hex','rot13'],
    ['png_chunks','base64','hex','xor'],
    ['jpeg_chunks','base92','base64'],
    ['png_chunks','base92','base64','gzip'],

    # morse/binary heavy chains
    ['morse','binary','hex','base64'],
    ['morse','base64','gzip','hex'],
    ['binary','morse','base64','rot13'],
    ['binary','morse','hex','rot13'],
    ['morse','binary','base92','base64'],
    ['morse','binary','base64','base85','rot13'],

    # repeated transforms, atbash, caesar variants
    ['rot13','rot13','base64'],
    ['caesar','rot13','base64','hex'],
    ['atbash','base64','rot13'],
    ['atbash','hex','base64','rot13'],
    ['base64','atbash','rot13','hex'],
    ['base92','rot13','base64','hex'],

    # url-heavy obfuscation combos
    ['url','hex','base64','gzip'],
    ['url','base32','base64','rot13'],
    ['url','base85','base64','hex','rot13'],
    ['url','base91','base64','gzip','hex'],
    ['url','base92','base64','hex','xor'],

    # cipher-including combos (low priority, require keys/bruteforce)
    ['base64','aes','hex','rot13'],
    ['base64','vigenere','hex','rot13'],
    ['hex','des','base64','rot13'],
    ['base64','xor','vigenere','rot13'],
    ['base92','aes','base64','hex'],
    ['base64','vigenere','base32','rot13','gzip'],

    # rare/exotic base mixes
    ['base36','base64','rot13'],
    ['base62','base64','hex'],
    ['base91','base58','base64','rot13'],
    ['base58','hex','base64','gzip'],
    ['ascii85','base64','rot13'],
    ['btoa','atob','base64','hex'],
    ['base92','base58','base64','hex'],
    ['base64','base92','base85','hex','rot13'],

    # mixed permutations & filler combos
    ['hex','base85','base64','rot13'],
    ['base85','hex','base64','rot13'],
    ['base32','rot13','base64','gzip'],
    ['base64','hex','morse','rot13'],
    ['binary','hex','rot13','base64'],
    ['base64','hex','rot13','base32','gzip'],
    ['base92','hex','base64','rot13','gzip'],
    ['base64','base85','base91','hex','xor','rot13'],

    # multi-base aggressive permutations
    ['base64','base85','base91','hex','xor'],
    ['base92','base85','base64','hex','xor','rot13'],
    ['binary','base91','base58','base64','gzip','hex','rot13'],
    ['morse','base91','base64','gzip','hex','xor','rot13'],

    # final fallback/experimental (use with --aggressive)
    ['base91','base58','base64','gzip','hex','rot13','bz2'],
    ['base36','base62','base64','rot13','xor'],
    ['base64','gzip','bz2','xz','hex','rot13','base92'],
    ['base92','base91','base58','base64','gzip','hex','rot13','bz2'],

    # >>> Newly added combos <<<
    ['base64','hex','rot47'],
    ['base64','rot47','base64'],
    ['hex','xor','rot47'],
    ['base92','base64','rot47'],
    ['base64','hex','base85','rot47','xor','gzip'],
    ['base64','hex','decimal'],
    ['base64','hex','octal'],
    ['reverse','base64','hex'],
    ['base64','hex','reverse'],
    ['reverse','hex','base64'],
    ['hex','base64','reverse'],
    ['zip','gzip','bzip2','xz','base64'],
    ['base64','zip','gzip','bzip2','xz']
]

DEFAULT_COMBO_TRY_LIMIT = 4000

def phase1_solvers(b: bytes, key_map: Dict[str, Optional[bytes]]) -> List[Result]:
    outs: List[Result] = []
    # Caesar / Affine
    outs.extend(caesar_bruteforce(b, topn=26))
    outs.extend(affine_bruteforce(b, topn=8))
    # XOR single-byte + guessed repeating
    outs.extend(xor_single_byte_bruteforce(b, key_hint=key_map.get('raw') if key_map else None, topn=8))
    outs.extend(xor_repeating_key_guess(b, max_len=6, topn=3))
    # XOR with user multi-byte key if given
    if key_map and key_map.get('raw') and len(key_map['raw']) > 1:
        outs.extend(xor_with_user_key(b, key_map['raw']))
    # Vigenere
    if key_map:
        if key_map.get('vigenere'):
            outs.append(Result(vigenere_decrypt(b, key_map['vigenere']), f"vigenere(key='{key_map['vigenere'].decode()}')", english_score(vigenere_decrypt(b, key_map['vigenere']))))
        elif key_map.get('vigenere_from_digits'):
            outs.append(Result(vigenere_decrypt(b, key_map['vigenere_from_digits']), f"vigenere_from_digits(key='{key_map['vigenere_from_digits'].decode()}')", english_score(vigenere_decrypt(b, key_map['vigenere_from_digits']))))
        else:
            outs.extend(vigenere_quick(b, key_hint=None, topn=3))
    else:
        outs.extend(vigenere_quick(b, key_hint=None, topn=3))
    outs.extend(rail_fence_bruteforce(b, min_r=2, max_r=10, topn=6))
    outs.extend(scytale_bruteforce(b, min_w=2, max_w=12, topn=4))
    outs.extend(box_cipher_bruteforce(b, max_width=15, topn=4))
    # Always-on light decoders
    outs.append(Result(baconian_decrypt(b), "baconian", english_score(baconian_decrypt(b))))
    outs.append(Result(morse_decrypt(b), "morse", english_score(morse_decrypt(b))))
    # Lightweight additions (now key-aware)
    key_hint_text = key_map.get('text').decode(errors='ignore') if key_map and key_map.get('text') else None
    outs.extend(playfair_bruteforce(b, key_hint=key_hint_text, topn=3))
    outs.extend(bifid_bruteforce(b, key_hint=key_hint_text, topn=3))
    outs.extend(adfgx_adfgvx_bruteforce(b, key_hint=key_hint_text, topn=3))
    outs.extend(hill_bruteforce(b, topn=3))
    outs.extend(four_square_bruteforce(b, key_hint=key_hint_text, topn=3))
    outs.extend(nihilist_bruteforce(b, key_hint=key_hint_text, topn=2))
    outs.extend(trifid_bruteforce(b, topn=2))
    outs.extend(substitution_simple_swaps(b, topn=3))
    outs.extend(homophonic_bruteforce(b, topn=2))
    outs.extend(fibonacci_bruteforce(b, topn=4))
    outs.extend(ascii_shift_bruteforce(b, topn=6, span=32))
    # Key-based variants
    if key_map:
        key_txt = key_hint_text
        if key_txt:
            outs.append(Result(autokey_decrypt(b, key_txt), f"autokey(key='{key_txt}')", english_score(autokey_decrypt(b, key_txt))))
            if any(ch.isalpha() for ch in key_txt):
                outs.append(Result(beaufort_decrypt(b, key_txt), f"beaufort(key='{key_txt}')", english_score(beaufort_decrypt(b, key_txt))))
            outs.append(Result(porta_decrypt(b, key_txt), f"porta(key='{key_txt}')", english_score(porta_decrypt(b, key_txt))))
        if key_map.get('digits'):
            digs = key_map['digits'].decode()
            outs.append(Result(gronsfeld_decrypt(b, digs), f"gronsfeld(key='{digs}')", english_score(gronsfeld_decrypt(b, digs))))
    return outs

def should_expand(res: Result) -> bool:
    pr = printable_ratio(res.data)
    ent = entropy(res.data)
    # Normalize method prefix: text before '(' or ':'
    method_base = res.method.split('(')[0].split(':')[0]
    if any(method_base == name or res.method.startswith(name) for name in BASE_NAMES):
        return True
    return pr > 0.25 and ent > 3.0


# ---------- Phase runners ----------
@dataclass
class PhaseStats:
    ops:int=0
    yellow:int=0
    exact:int=0

def try_specific_decoder_by_name(data: bytes, method_name: str, key_map: Dict[str, Optional[bytes]], main_re, extra_re, flag_format: str) -> Optional[Tuple[bytes, str]]:
    """Try a specific decoder by name. Returns (decoded_data, method) if successful flag found, None otherwise."""
    
    # Map method names to decoder functions
    decoder_map = {
        "base64": dec_base64,
        "hex": dec_hex, 
        "binary": dec_binary,
        "ascii_numbers": dec_ascii_numbers,
        "morse": lambda b: [Result(morse_decrypt(b), "morse", english_score(morse_decrypt(b)))],
        "caesar": lambda b: caesar_bruteforce(b, topn=26),
        "rot13": lambda b: caesar_bruteforce(b, topn=26),
        "base32": dec_base32,
        "base85": dec_base85,
        "url": dec_url,
        "html": dec_html,
        "twinhex": dec_twinhex,
        "rot8000": lambda b, **k: rot8000_bytes(b),

    }
    
    decoder_func = decoder_map.get(method_name)
    if not decoder_func:
        return None
    
    try:
        results = decoder_func(data)
        if not results:
            return None
        
        # Try each result to see if it contains a flag
        for result in results:
            save_report_entry(result.method, result.data)
            hits = find_flags(result.data, main_re, extra_re, flag_format)
            if hits:
                exact = [h for h in hits if h.case == "exact"]
                partial = [h for h in hits if h.case != "exact"]
                if exact:
                    for h in exact:
                        print_flag((result.method,), h)
                    return result.data, result.method
                # Also show partial matches for priority methods
                elif partial:
                    for h in partial:
                        print_partial((result.method,), h, result.data)
        
    except Exception:
        pass  # Failed, continue to next method
    
    return None

def run_phase1(b: bytes, main_re, extra_re, key_map: Dict[str, Optional[bytes]], debug_on: bool, flag_format: str) -> Tuple[Optional[bytes], Optional[Tuple[str,...]], PhaseStats]:
    st = PhaseStats()
    
    # NEW: Smart detection and prioritized execution
    try:
        predictions = analyze_and_prioritize(b)
        if predictions:
            top_pred = predictions[0]
            print(f"💡 {cCYN('Smart suggestion:')} {top_pred[0]} ({top_pred[1]*100:.0f}% confidence) - trying first...")
            if len(predictions) > 1:
                others = ", ".join(f"{p[0]} ({p[1]*100:.0f}%)" for p in predictions[1:3])
                print(f"   {cBLU('Also trying:')} {others}")
            
            # Try high-confidence predictions first (>70% confidence)
            high_confidence = [p for p in predictions if p[1] > 0.7]
            for method_name, confidence in high_confidence:
                if debug_on:
                    eprint(cCYN(f"[PRIORITY] Trying: {method_name}"))
                
                result = try_specific_decoder_by_name(b, method_name, key_map, main_re, extra_re, flag_format)
                if result:
                    st.exact += 1
                    st.ops += 1
                    return result[0], (result[1],), st
                st.ops += 1
        else:
            print(f"💡 {cCYN('No clear pattern detected - using comprehensive scan')}")
            
    except Exception as e:
        if debug_on:
            eprint(f"Detection error: {e}")
    
    # FALLBACK: If high-confidence methods didn't work, use comprehensive scan
    print(f"🔄 {cCYN('Comprehensive scan - trying all methods...')}")
    
    try:
        save_report_entry("orig", b)
    except Exception:
        pass

    hits = find_flags(b, main_re, extra_re, flag_format)
    if hits:
        st.yellow += sum(1 for h in hits if h.case!="exact")
        if any(h.case=="exact" for h in hits):
            st.exact += 1
            for h in hits:
                if h.case=="exact":
                    print_flag(("orig",), h)
            st.ops += 1
            return b, ("orig",), st

    for dec in PHASE1_DECODERS:
        try:
            reslist = dec(b)
        except Exception:
            continue
        for res in reslist:
            st.ops += 1
            if debug_on:
                eprint(cCYN(f"Trying: [{res.method}]"))
            try:
                save_report_entry(res.method, res.data)
            except Exception:
                pass

            hits = find_flags(res.data, main_re, extra_re, flag_format)
            if hits:
                st.yellow += sum(1 for h in hits if h.case!="exact")
                exact = [h for h in hits if h.case=="exact"]
                if exact:
                    st.exact += 1
                    for h in exact: print_flag((res.method,), h)
                    return res.data, (res.method,), st
                else:
                    try:
                        partials = find_partial_matches((res.method,), res.data, main_re, extra_re, flag_format)
                        for p in partials:
                            chain_p, hit_obj, blob_p = p
                            print_partial(chain_p, hit_obj, blob_p)
                    except Exception:
                        for h in hits:
                            print_partial((res.method,), h, res.data)


    for res in phase1_solvers(b, key_map):
        st.ops += 1
        if debug_on:
            eprint(cCYN(f"Trying: [{res.method}]"))
        try:
            save_report_entry(res.method, res.data)
        except Exception:
            pass

        hits = find_flags(res.data, main_re, extra_re, flag_format)
        if hits:
            st.yellow += sum(1 for h in hits if h.case!="exact")
            exact = [h for h in hits if h.case=="exact"]
            if exact:
                st.exact += 1
                for h in exact: print_flag((res.method,), h)
                return res.data, (res.method,), st
            else:
                try:
                    partials = find_partial_matches((res.method,), res.data, main_re, extra_re, flag_format)
                    for p in partials:
                        chain_p, hit_obj, blob_p = p
                        print_partial(chain_p, hit_obj, blob_p)
                except Exception:
                    for h in hits:
                        print_partial((res.method,), h, res.data)


    return None, None, st

def run_combo_layers(b: bytes, main_re, extra_re, key_map: Dict[str, Optional[bytes]], max_depth: int, debug_on: bool, phase_name:str, flag_format: str) -> Tuple[Optional[bytes], Optional[Tuple[str,...]], PhaseStats]:
    st = PhaseStats()

    def apply_all_transforms(data: bytes) -> List[Result]:
        out: List[Result] = []
        # decoders + cheap transforms
        for dec in PHASE1_DECODERS:
            try: out.extend(dec(data))
            except Exception: pass
        # bruteforces & ciphers
        out.extend(caesar_bruteforce(data, topn=26))
        out.extend(affine_bruteforce(data, topn=8))
        out.extend(xor_single_byte_bruteforce(data, key_hint=key_map.get('raw') if key_map else None, topn=8))
        out.extend(ascii_shift_bruteforce(data, topn=4, span=24))
        out.extend(xor_repeating_key_guess(data, max_len=6, topn=3))
        if key_map and key_map.get('raw') and len(key_map['raw'])>1:
            out.extend(xor_with_user_key(data, key_map['raw']))
        if key_map:
            if key_map.get('vigenere'):
                out.append(Result(vigenere_decrypt(data, key_map['vigenere']), f"vigenere(key='{key_map['vigenere'].decode()}')", english_score(vigenere_decrypt(data, key_map['vigenere']))))
            elif key_map.get('vigenere_from_digits'):
                out.append(Result(vigenere_decrypt(data, key_map['vigenere_from_digits']), f"vigenere_from_digits(key='{key_map['vigenere_from_digits'].decode()}')", english_score(vigenere_decrypt(data, key_map['vigenere_from_digits']))))
            else:
                out.extend(vigenere_quick(data, key_hint=None, topn=3))
        else:
            out.extend(vigenere_quick(data, key_hint=None, topn=3))
        # lightweight additions (ALWAYS run; bug fixed)
        key_hint_text = key_map.get('text').decode(errors='ignore') if key_map and key_map.get('text') else None
        out.extend(playfair_bruteforce(data, key_hint=key_hint_text, topn=2))
        out.extend(bifid_bruteforce(data, key_hint=key_hint_text, topn=2))
        out.extend(adfgx_adfgvx_bruteforce(data, key_hint=key_hint_text, topn=2))
        out.extend(hill_bruteforce(data, topn=2))
        out.extend(four_square_bruteforce(data, key_hint=key_hint_text, topn=2))
        out.extend(nihilist_bruteforce(data, key_hint=key_hint_text, topn=1))
        out.extend(trifid_bruteforce(data, topn=1))
        out.extend(substitution_simple_swaps(data, topn=2))
        out.extend(fibonacci_bruteforce(data, topn=2))
        # rail fence / scytale
        out.extend(rail_fence_bruteforce(data, min_r=2, max_r=10, topn=6))
        out.extend(scytale_bruteforce(data, min_w=2, max_w=12, topn=4))
        out.extend(homophonic_bruteforce(data, topn=1))
        out.extend(box_cipher_bruteforce(data, max_width=15, topn=2))
        # light decoders
        out.append(Result(baconian_decrypt(data), "baconian", english_score(baconian_decrypt(data))))
        out.append(Result(morse_decrypt(data), "morse", english_score(morse_decrypt(data))))
        return out

    start = Candidate(b, ("orig",), 0, english_score(b))
    Q: List[Candidate] = [start]
    visited=set()
    shown_yellow=set()

    while Q:
        node = Q.pop(0)
        if node.depth >= max_depth:
            continue

        next_res = apply_all_transforms(node.data)
        next_res.sort(key=lambda r: (r.method in BASE_NAMES, getattr(r,"score",0)), reverse=True)

        for res in next_res:
            chain = node.chain + (res.method,)
            st.ops += 1
            if debug_on:
                eprint(cCYN(f"Trying: [{' -> '.join(chain[1:])}]"))

            try:
                op_name = " -> ".join(chain[1:]) if len(chain) > 1 else res.method
                save_report_entry(op_name, res.data)
            except Exception:
                pass

            hits = find_flags(res.data, main_re, extra_re, flag_format)
            if hits:
                st.yellow += sum(1 for h in hits if h.case!="exact")
                exact = [h for h in hits if h.case=="exact"]
                if exact:
                    st.exact += 1
                    for h in exact: print_flag(chain[1:], h)
                    return res.data, chain[1:], st
                else:
                    key=(res.method, res.data[:64])
                    if key not in shown_yellow:
                        shown_yellow.add(key)
                        for h in hits: print_partial(chain[1:], h, res.data)

            pr = printable_ratio(res.data); ent=entropy(res.data)
            if not should_expand(res):
                continue
            if pr < 0.12 and ent < 3.0:
                continue

            hsh=(hash(res.data), chain[-1])
            if hsh in visited: continue
            visited.add(hsh)

            Q.append(Candidate(res.data, chain, node.depth+1, getattr(res,"score",0.0)))

    return None, None, st


# ----------------- Insert: COMMON COMBOS runner -----------------
from typing import Iterable

def _method_xor_guess_wrap(data: bytes) -> List[Result]:
    return xor_single_byte_bruteforce(data, key_hint=None, topn=6)

def _method_xor_with_key_wrap(data: bytes, key_map: Dict[str, Optional[bytes]]) -> List[Result]:
    if key_map and key_map.get('raw') and len(key_map['raw'])>0:
        return xor_with_user_key(data, key_map['raw'])
    return []

METHOD_MAP = {
    "base64": dec_base64,
    "hex": dec_hex,
    "binary": dec_binary,
    "base32": dec_base32,
    "base85": dec_base85,
    "base58": dec_base58,
    "base36": dec_base36,
    "base62": dec_base62,
    "base91": dec_base91,
    "base45": dec_base45,
    "base92": dec_base92,
    "url": dec_url,
    "html": dec_html,
    "twinhex": dec_twinhex,
    "rot13": lambda b: caesar_bruteforce(b, topn=26),
    "caesar": lambda b: caesar_bruteforce(b, topn=26),
    "reverse": do_reverse,
    "atbash": atbash,
    "rot47": rot47,
    "gzip": dec_gzip,
    "bz2": dec_bz2,
    "lzma": dec_lzma,
    "morse": lambda b: [Result(morse_decrypt(b), "morse", english_score(morse_decrypt(b)))],
    "rot8000": lambda b: [Result(rot8000_bytes(b), "rot8000")]

    # add more mappings if you use other tokens in hardcoded_combos
}

def apply_combo_sequence(data: bytes, combo: Iterable[str], key_map: Dict[str, Optional[bytes]], debug: bool = False) -> Tuple[Optional[bytes], List[str]]:
    cur = data
    labels: List[str] = []
    for token in combo:
        token_l = token.lower()
        if debug:
            eprint(cCYN(f"[combo] applying '{token_l}'"))
        if token_l == "xor":
            # prefer user-key if present, otherwise bruteforce
            if key_map and key_map.get('raw') and len(key_map['raw']) > 0:
                results = _method_xor_with_key_wrap(cur, key_map)
            else:
                results = _method_xor_guess_wrap(cur)
        elif token_l == "xor-key":
            results = _method_xor_with_key_wrap(cur, key_map)
        else:
            fn = METHOD_MAP.get(token_l)
            if fn is None:
                if debug:
                    eprint(cYEL(f"[combo] unknown token '{token_l}'; aborting combo"))
                return None, labels
            try:
                results = fn(cur)
            except Exception:
                results = []
        if not results:
            if debug:
                eprint(cYEL(f"[combo] no results for '{token_l}'"))
            return None, labels
        results_sorted = sorted(results, key=lambda r: getattr(r, "score", 0.0), reverse=True)
        chosen = results_sorted[0]
        cur = chosen.data
        labels.append(chosen.method or token_l)
    return cur, labels

def try_common_combos(
    b: bytes,
    main_re,
    extra_re,
    key_map: Dict[str, Optional[bytes]],
    debug_on: bool,
    flag_format: str,
    try_limit: int = 1000
) -> Tuple[Optional[bytes], Optional[Tuple[str, ...]], PhaseStats]:

    st = PhaseStats()
    tried = 0
    shown_yellow = set()

    # ---------- 1. Hardcoded combos ----------
    for combo in hardcoded_combos:
        if tried >= try_limit:
            break
        tried += 1
        if debug_on:
            eprint(cCYN(f"[COMMON_COMBO] trying: {combo}"))
        final, labels = apply_combo_sequence(b, combo, key_map, debug=debug_on)
        st.ops += 1
        if final is None:
            continue
        op_name = " -> ".join(labels) if labels else "combo"
        try:
            save_report_entry(op_name, final)
        except Exception:
            pass
        hits = find_flags(final, main_re, extra_re, flag_format)
        if hits:
            st.yellow += sum(1 for h in hits if h.case != "exact")
            exact = [h for h in hits if h.case == "exact"]
            if exact:
                st.exact += 1
                for h in exact:
                    print_flag(tuple(labels), h)
                return final, tuple(labels), st
            else:
                key = (op_name, final[:64])
                if key not in shown_yellow:
                    shown_yellow.add(key)
                    for h in hits:
                        print_partial(tuple(labels), h, final)

    # ---------- 2. Generated permutations ----------
    base_algos = ["base64", "hex", "base32", "base58", "base85", "rot13"]
    # Add XOR/Vigenere only if user provided key
    if key_map and key_map.get("raw"):
        base_algos.append("xor")
    if key_map and (key_map.get("vigenere") or key_map.get("vigenere_from_digits")):
        base_algos.append("vigenere")

    from itertools import permutations

    for L in (3, 4, 5):
        for combo in permutations(base_algos, L):
            if tried >= try_limit:
                break
            tried += 1
            if debug_on:
                eprint(cCYN(f"[COMMON_COMBO-PERM] trying: {combo}"))

            final, labels = apply_combo_sequence(b, combo, key_map, debug=debug_on)
            st.ops += 1
            if final is None:
                continue
            op_name = " -> ".join(labels) if labels else "combo"
            try:
                save_report_entry(op_name, final)
            except Exception:
                pass
            hits = find_flags(final, main_re, extra_re, flag_format)
            if hits:
                st.yellow += sum(1 for h in hits if h.case != "exact")
                exact = [h for h in hits if h.case == "exact"]
                if exact:
                    st.exact += 1
                    for h in exact:
                        print_flag(tuple(labels), h)
                    return final, tuple(labels), st
                else:
                    key = (op_name, final[:64])
                    if key not in shown_yellow:
                        shown_yellow.add(key)
                        for h in hits:
                            print_partial(tuple(labels), h, final)

    return None, None, st
# ----------------- END Insert -----------------


# ---------- Interactive ----------
def interactive_flow(flag_format_cli: Optional[str], key_cli: Optional[bytes]) -> Tuple[str, bytes, Dict[str, Optional[bytes]]]:
    flag_format = flag_format_cli or input("Enter flag format (e.g., picoctf): ").strip()
    ct_in = input("Ciphertext (text or path to file): ").strip()
    if is_file(ct_in):
        with open(ct_in, "rb") as f: ctext=f.read()
    else:
        ctext = ct_in.encode()
    if key_cli is not None:
        key_map = normalize_key_map(key_cli)
    else:
        k = input("Key/passphrase (optional; text or path): ").strip()
        key_bytes = read_value_or_file(k) if k else None
        key_map = normalize_key_map(key_bytes) if key_bytes else {'raw': None, 'text': None, 'digits': None, 'vigenere': None, 'vigenere_from_digits': None}
    return flag_format, ctext, key_map


# ---------- Nicely formatted banner ----------
def cORNG(s: str) -> str:
    """Orange color fallback (256-color)."""
    try:
        # try using colorama-safe codes if available
        return f"\033[38;5;208m{s}\033[0m"
    except Exception:
        return s

# ---------- Nicely formatted banner ----------
def print_banner(width: int = 72):
    """
    Banner exactly as requested (3 lines inside a box):
      CipherXplOiT - Advanced Cipher Solver for CTFs
      Developed by: Shoaib Bin Rashid [ R3D_XplOiT ]
      https://github.com/Shoaib-Bin-Rashid/CipherXploit
    Centered and nicely colored.
    """
    title = "CipherXplOiT - Advanced Cipher Solver for CTFs"
    author = "Developed by: Shoaib Bin Rashid [ R3D_XplOiT ]"
    github = "https://github.com/Shoaib-Bin-Rashid/CipherXploit"

    inner_w = max(width, len(title) + 4, len(author) + 4, len(github) + 4)
    border = "═" * inner_w
    print()
    print(cCYN("╔" + border + "╗"))
    print(cCYN("║ ") + pad_color(cGRN(title), inner_w - 2, 'center') + cCYN(" ║"))
    print(cCYN("║ ") + pad_color(cYEL(author), inner_w - 2, 'center') + cCYN(" ║"))
    print(cCYN("║ ") + pad_color(cBLU(github), inner_w - 2, 'center') + cCYN(" ║"))
    print(cCYN("╚" + border + "╝"))
    print()

# ---------- Phase section printer ----------
def print_phase_section(
    name: str,
    st: 'PhaseStats',
    note: str = None,
    found_flag: Optional[str] = None,
    operation: Optional[str] = None,
    partials: Optional[List[Tuple[Sequence[str], 'Hit', Optional[bytes]]]] = None
):
    """
    Prints a clean, professional phase section:
      - Partial matches (using your print_partial)
      - Optional Flag Found block (using your print_flag)
      - Phase statistics (Ops/Yellow/Exact)
    """
    # Phase title separator (dynamic width)
    title = f" {name} "
    sep_len = max(40, len(title) + 20)
    sep = "─" * sep_len
    print()
    print(cCYN(sep))
    print(cWHT(title.center(sep_len)))
    print(cCYN(sep))

    # ---- Partial matches (if any) ----
    if partials:
        for p in partials:
            try:
                if len(p) == 3:
                    chain, hit, blob = p
                    # hit should be Hit-like
                    if hasattr(hit, "match") and hasattr(hit, "span"):
                        print_partial(chain, hit, blob)
                    else:
                        # fallback formatting
                        print(cWHT("---------------------------------------------"))
                        print(cYEL("Partial match : ") + cBLU(f"[{' -> '.join(chain)}] ") + cWHT(str(hit)))
                        if blob:
                            try:
                                print(cBLU(blob.decode('utf-8', errors='ignore')))
                            except Exception:
                                print(cBLU(str(blob)))
                        print(cWHT("---------------------------------------------"))
                else:
                    print(cWHT("---------------------------------------------"))
                    print(cYEL("Partial match : ") + cWHT(str(p)))
                    print(cWHT("---------------------------------------------"))
            except Exception:
                pass
        print()

    # ---- Flag Found block (if any) ----
    if found_flag:
        try:
            chain_repr = (
                operation.split(" -> ") if isinstance(operation, str)
                else (operation if isinstance(operation, (list, tuple)) else [str(operation or "unknown")])
            )

            class _H:
                def __init__(self, match):
                    self.match = match
                    self.span = (0, len(match))
                    self.case = "exact"

            dummy_hit = _H(found_flag)
            print(cWHT("=" * 35))
            print_flag(chain_repr, dummy_hit)
            print(cWHT("=" * 35))
        except Exception:
            print(cWHT("=" * 35))
            print(cGRN("Flag Found : "), end="")
            print(cORNG(found_flag))
            if operation:
                print(("Operation : ") + cWHT(f"[{operation}]"))
            print(cWHT("=" * 35))
        print()

    # ---- Phase statistics ----
    print(f"{cWHT('Ops:')} {st.ops:<10}  {cYEL('Yellow:')} {st.yellow:<6}  {cGRN('Exact:')} {st.exact:<6}")
    if note:
        print("  " + cMAG(note))
    print()


def print_most_matched(report_might=None):
    """
    Prints top 3 most matched candidates with operations and matched words.
    Always shows top 1; shows 2–3 only if multiple strong matches exist.
    Candidate shown in bold orange.
    """
    if report_might is None:
        try:
            report_might = _report_might
        except NameError:
            report_might = []
    if not report_might:
        return

    # --- Sort & dedupe ---
    seen = {}
    for op, txt, matches in report_might:
        key = strip_ansi(str(txt)).strip()
        if not key:
            continue
        score = (len(matches) if matches else 0, len(key))
        prev = seen.get(key)
        if prev is None or score > prev[0]:
            seen[key] = (score, op, txt, matches)
    items = sorted(seen.values(), key=lambda t: (t[0][0], t[0][1]), reverse=True)

    if not items:
        return

    # --- Header ---
    print()
    print(cMAG("═══════════════════════════════════════════════════════════════════════════════"))
    print(cCYN(">>> Top Matched Candidates"))
    print(cMAG("═══════════════════════════════════════════════════════════════════════════════"))

    # --- Always show top 1 ---
    shown = 0
    strong_matches = sum(1 for _, _, _, m in items if len(m) > 1)

    for idx, (_, op, txt, matches) in enumerate(items, 1):
        op_display = op if isinstance(op, str) else " -> ".join(op)
        txt_str = strip_ansi(str(txt))
        one_line = " ".join(txt_str.splitlines())
        short = one_line if len(one_line) <= 160 else one_line[:157] + "..."
        # Highlight flag-like token inside candidate
        flag_rx = re.compile(r'\b[A-Za-z0-9_\-]*\{[^{}]+\}')
        m = flag_rx.search(short)
        if m:
            pre, token, post = short[:m.start()], m.group(0), short[m.end():]
            short = f"{pre}{token}{post}"
        else:
            short = cYEL(short)

        match_str = ", ".join(matches)
        print(f"{cBLU('[')}{op_display}{cBLU(']')} {cGRN(short)}  {cORNG(f'==> [{match_str}]')}")
        shown += 1

        # stop conditions
        if shown == 1 and strong_matches <= 1:
            break  # only show top 1 if no other strong ones
        if shown >= 3:
            break

    print()



# ---------- URL matches (Top 3) ----------
def print_url_matches(report_all=None):
    """
    Prints top 3 unique possible URL matches with their operations.
    URL shown in bold orange.
    """
    if report_all is None:
        try:
            report_all = _report_all
        except NameError:
            report_all = []

    urls_map = {}
    url_pattern = re.compile(r'(?i)\b(?:https?://|http://|www\.|http)\S+')
    for entry in report_all:
        op = entry[0] if isinstance(entry, (list, tuple)) and len(entry) >= 2 else "?"
        text = entry[1] if isinstance(entry, (list, tuple)) and len(entry) >= 2 else entry
        s = strip_ansi(str(text))
        for u in url_pattern.findall(s):
            urls_map.setdefault(u, set()).add(str(op))

    if not urls_map:
        return

    sorted_urls = sorted(urls_map.items(), key=lambda t: (len(t[1]), len(t[0])), reverse=True)[:3]

    print()
    print(cMAG("═══════════════════════════════════════════════════════════════════════════════"))
    print(cCYN(">>> Top Possible URL Matches"))
    print(cMAG("═══════════════════════════════════════════════════════════════════════════════"))

    for idx, (u, ops) in enumerate(sorted_urls, 1):
        ops_display = ", ".join(sorted(ops))
        print(f"{cBLU(f'[')} {(ops_display)} {cBLU(']')} {cCYN(u)}")
    print()


# ---------- Main ----------
def main():
    ap = argparse.ArgumentParser(
        description="CipherXplOiT — modular cipher solver for CTFs",
        add_help=False
    )
    ap.add_argument("flag_format", nargs="?", help="Flag format (e.g., picoctf) -> builds regex TOKEN\\{.*?\\}")
    ap.add_argument("-c","--ciphertext", help="Ciphertext (raw string or path to file)")
    ap.add_argument("-k","--key", help="Key/passphrase (raw string or path to file)")
    ap.add_argument("-r","--extra-regex", help="Additional regex to highlight (yellow)")
    ap.add_argument("-d","--debug", action="store_true", help="Show operations being checked")
    ap.add_argument("-b","--batch", action="store_true", help="Batch mode: only run single-layer analysis")
    ap.add_argument("-h","--help", action="help", help="Show this help and exit")
    args = ap.parse_args()

    # Banner
    print_banner()

    global _in_phase1
    _report_all.clear(); _report_might.clear(); _layer1_all.clear(); _layer1_might.clear()
    _in_phase1 = True
    try:
        open(REPORT_PATH, "w", encoding="utf-8").close()
        open(LAYER1_REPORT_PATH, "w", encoding="utf-8").close()
    except Exception:
        pass

    key_cli = read_value_or_file(args.key) if args.key else None
    key_map = normalize_key_map(key_cli) if key_cli else {
        'raw': None, 'text': None, 'digits': None, 'vigenere': None, 'vigenere_from_digits': None
    }

    if args.ciphertext is None:
        flag_format, ctext, key_map = interactive_flow(args.flag_format, key_cli)
    else:
        flag_format = args.flag_format or input("Enter flag format (e.g., picoctf): ").strip()
        ctext = read_value_or_file(args.ciphertext)
        if ctext is None:
            print(cYEL("Could not read ciphertext.")); sys.exit(2)

    if not flag_format:
        print(cYEL("Missing flag format (e.g., picoctf).")); sys.exit(2)

    main_re = build_main_regex(flag_format)
    extra_re = compile_extra_regex(args.extra_regex)
    debug_on = args.debug
    batch_mode = args.batch

    # ----- setup CURRENT_FLAG_TOKEN (used by print_partial) -----
    try:
        CURRENT_FLAG_TOKEN = flag_format.split("{", 1)[0].strip()
        if not CURRENT_FLAG_TOKEN:
            CURRENT_FLAG_TOKEN = flag_format.strip()
    except Exception:
        CURRENT_FLAG_TOKEN = flag_format
    _seen_partials.clear()


    # ---------- Phase 1 ----------
    # Print header BEFORE running, so partials/flags printed inside the phase appear under this header
    title = ">>> Phase 1: Single-layer           "
    sep = "═══════════════════════════════════════════════════════════════════════════════"
    print()
    print(cMAG(sep))
    print(cCYN(title))
    print(cMAG(sep))

    win, chain, st1 = run_phase1(ctext, main_re, extra_re, key_map, debug_on, flag_format)

    # Stats line (after the phase printed its partials/flags)
    print(f"Ops: {str(st1.ops):<11} {cYEL('Yellow:')} {str(st1.yellow):<7} {cGRN('Exact:')} {str(st1.exact):<7}")

    if win is not None:
        # Phase 1 already printed flag via print_flag; just wrap up reports
        write_report_file()
        sys.exit(0)

    if batch_mode:
        print(cYEL("Batch mode: Skipping multi-layer analysis."))
        write_all_reports()
        print(cBLU(f"Reports written to {REPORT_PATH} and {LAYER1_REPORT_PATH}"))
        sys.exit(1)

    # ---------- Phase 2 ----------
    _in_phase1 = False
    title = ">>> Phase 2: Dual-layer           "
    sep = "═══════════════════════════════════════════════════════════════════════════════" 
    print()
    print(cMAG(sep))
    print(cCYN(title))
    print(cMAG(sep))

    win, chain, st2 = run_combo_layers(
        ctext, main_re, extra_re, key_map,
        max_depth=2, debug_on=debug_on, phase_name="Phase 2", flag_format=flag_format
    )

    print(f"Ops: {str(st2.ops):<11} {cYEL('Yellow:')} {str(st2.yellow):<7} {cGRN('Exact:')} {str(st2.exact):<7}")

    if win is not None:
        # Phase 2 already printed flag via print_flag
        write_all_reports()
        sys.exit(0)

    # ---------- Phase 3 (curated common combos) ----------
    title = ">>> Phase 3: Common combos           "
    sep = "═══════════════════════════════════════════════════════════════════════════════" 
    print()
    print(cMAG(sep))
    print(cCYN(title))
    print(cMAG(sep))

    win_combo, combo_chain, st_combo = try_common_combos(
        ctext, main_re, extra_re, key_map, debug_on, flag_format, try_limit=10000
    )

    print(f"Ops: {str(st_combo.ops):<11} {cYEL('Yellow:')} {str(st_combo.yellow):<7} {cGRN('Exact:')} {str(st_combo.exact):<7}")

    if win_combo is not None:
        write_all_reports()
        sys.exit(0)

    # Extras after all 3 standard phases
    print_most_matched()
    print_url_matches()

    # ---------- Phase 4 (prompt) ----------
    allow_triple = input(cCYN("Try full triple-layer combos (can be slow)? (y/N): ")).strip().lower().startswith('y')
    if allow_triple:
        win, chain, st3 = run_combo_layers(ctext, main_re, extra_re, key_map, max_depth=3, debug_on=debug_on, phase_name="Phase 4", flag_format=flag_format)
        print_phase_section("Phase 4: Triple-layer", st3)
        if win is not None:
            flag_txt = win.decode('utf-8', errors='ignore') if isinstance(win, (bytes, bytearray)) else str(win)
            m = re.search(r'\b[A-Za-z0-9_\-]*\{[^{}]+\}', flag_txt)
            found_flag = m.group(0) if m else flag_txt
            print_phase_section("Phase 4: Triple-layer (result)", st3, found_flag=found_flag, operation=" -> ".join(chain))
            write_all_reports()
            sys.exit(0)

        # ✅ Only ask for quad-layer if triple was attempted
        allow_quad = input(cCYN("Still nothing. Try full quad-layer combos? (y/N): ")).strip().lower().startswith('y')
        if allow_quad:
            win, chain, st4 = run_combo_layers(ctext, main_re, extra_re, key_map, max_depth=4, debug_on=debug_on, phase_name="Phase 5", flag_format=flag_format)
            print_phase_section("Phase 5: Quad-layer", st4)
            if win is not None:
                flag_txt = win.decode('utf-8', errors='ignore') if isinstance(win, (bytes, bytearray)) else str(win)
                m = re.search(r'\b[A-Za-z0-9_\-]*\{[^{}]+\}', flag_txt)
                found_flag = m.group(0) if m else flag_txt
                print_phase_section("Phase 5: Quad-layer (result)", st4, found_flag=found_flag, operation=" -> ".join(chain))
                write_all_reports()
                sys.exit(0)


    print(cYEL("\nNo exact-case flag found. Review partial matches and reports, or enable deeper layers."))
    write_all_reports()
    print(cBLU(f"Reports written to {REPORT_PATH} and {LAYER1_REPORT_PATH}"))
    sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted."); sys.exit(130)
