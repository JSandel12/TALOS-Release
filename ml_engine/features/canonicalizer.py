"""Comprehensive Pre-Inference Payload Canonicalizer & De-Obfuscator."""

import re
import base64
import urllib.parse
from typing import Dict, Tuple

HOMOGLYPH_REVERSE_MAP = {
    'а': 'a', 'с': 'c', 'е': 'e', 'і': 'i', 'ј': 'j', 'о': 'o',
    'р': 'p', 'ѕ': 's', 'х': 'x', 'у': 'y', 'А': 'A', 'В': 'B',
    'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'Ј': 'J', 'К': 'K',
    'М': 'M', 'О': 'O', 'Р': 'P', 'Ѕ': 'S', 'Т': 'T', 'Х': 'X',
    '᠎': '', '​': '', '‌': '', '‍': '', '﻿': ''
}

HEX_OCT_PATTERN = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{3})|\$'(?:\\x)?([0-9a-fA-F]{2})'")
URL_HEX_PATTERN = re.compile(r"%([0-9a-fA-F]{2})")
BASE64_PIPE_PATTERN = re.compile(r"(?:echo|printf)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?\s*\|\s*(?:base64\s+-(?:d|-decode)|base64\s+-d)\s*\|\s*(?:sh|bash|zsh)")
XXD_HEX_PIPE_PATTERN = re.compile(r"(?:echo|printf)\s+['\"]?([0-9a-fA-F]{6,})['\"]?\s*\|\s*(?:xxd\s+-r\s+-p)\s*\|\s*(?:sh|bash|zsh)")
PYTHON_B64_PATTERN = re.compile(r"b64decode\s*\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)")
PS_ENCODED_PATTERN = re.compile(r"(?:-EncodedCommand|-encodedcommand|-encoded|-enc|-e)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?", re.IGNORECASE)
SQL_COMMENT_PATTERN = re.compile(r"/\*.*?\*/")
SQL_CHAR_PATTERN = re.compile(r"(?:CHAR|CHR)\s*\(\s*(\d+(?:\s*,\s*\d+)*)\s*\)", re.IGNORECASE)
REV_BASH_PATTERN = re.compile(r"rev\s*<<<\s*['\"]([^'\"]+)['\"]\s*\|\s*(?:bash|sh|zsh)")
REV_ECHO_PIPE_PATTERN = re.compile(r"(?:echo|printf)\s+['\"]?([^'\"|]+)['\"]?\s*\|\s*rev\s*\|\s*(?:bash|sh|zsh)")


def normalize_unicode_homoglyphs(text: str) -> Tuple[str, bool]:
    """Replaces Cyrillic, Greek, and zero-width characters with Latin ASCII."""
    mutated = False
    res = []
    for ch in text:
        if ch in HOMOGLYPH_REVERSE_MAP:
            res.append(HOMOGLYPH_REVERSE_MAP[ch])
            mutated = True
        else:
            res.append(ch)
    return "".join(res), mutated


def decode_hex_and_octal(text: str) -> Tuple[str, bool]:
    """Decodes \\x41, \\141, and $'\x41' escape sequences."""
    mutated = False
    def _hex_sub(match):
        nonlocal mutated
        mutated = True
        hex_val = match.group(1) or match.group(3)
        oct_val = match.group(2)
        if hex_val:
            try:
                return chr(int(hex_val, 16))
            except Exception:
                return match.group(0)
        elif oct_val:
            try:
                return chr(int(oct_val, 8))
            except Exception:
                return match.group(0)
        return match.group(0)

    try:
        decoded = HEX_OCT_PATTERN.sub(_hex_sub, text)
        for _ in range(3):
            unescaped = urllib.parse.unquote(decoded)
            if unescaped != decoded:
                mutated = True
                decoded = unescaped
            else:
                break
        return decoded, mutated
    except Exception:
        return text, False


def strip_command_obfuscations(text: str) -> Tuple[str, bool]:
    """Normalizes:."""
    cleaned = text
    mutated = False

    if re.search(r"\$\{IFS\}|\$IFS\$?\d?", cleaned):
        cleaned = re.sub(r"\$\{IFS\}|\$IFS\$?\d?", " ", cleaned)
        mutated = True

    if re.search(r"\$\{[a-zA-Z0-9_]*\}|\$[@*0-9]", cleaned):
        cleaned = re.sub(r"\$\{[a-zA-Z0-9_]*\}|\$[@*0-9]", "", cleaned)
        mutated = True

    if '""' in cleaned or "''" in cleaned:
        cleaned = cleaned.replace('""', '').replace("''", '')
        mutated = True

    win_drive = re.sub(r'([A-Za-z]:)\\([^"\'`;><|&]+)', lambda m: m.group(1) + '/' + m.group(2).replace('\\', '/'), cleaned)
    win_rel = re.sub(r'((\.\.|\.)\\)([^"\'`;><|&]+)', lambda m: m.group(1).replace('\\', '/') + m.group(3).replace('\\', '/'), win_drive)
    win_unc = re.sub(r'(\\\\[a-zA-Z0-9_\.\-]+\\)([^"\'`;><|&]+)', lambda m: m.group(1).replace('\\', '/') + m.group(2).replace('\\', '/'), win_rel)
    if win_unc != cleaned:
        cleaned = win_unc

    cleaned = re.sub(r"\\(['\"`^])", r"\1", cleaned)

    while True:
        n_cleaned = re.sub(r"([a-zA-Z0-9_\-\.\/])['\"`^]([a-zA-Z0-9_\-\.\/])", r"\1\2", cleaned)
        if n_cleaned != cleaned:
            mutated = True
            cleaned = n_cleaned
        else:
            break

    while True:
        n_cleaned = re.sub(r"\\([a-zA-Z0-9_\-\.])", r"\1", cleaned)
        if n_cleaned != cleaned:
            mutated = True
            cleaned = n_cleaned
        else:
            break

    rev_m = REV_BASH_PATTERN.search(cleaned) or REV_ECHO_PIPE_PATTERN.search(cleaned)
    if rev_m:
        mutated = True
        reversed_text = rev_m.group(1)[::-1]
        cleaned = f"{cleaned} [REVERSED: {reversed_text}]"

    return cleaned, mutated


def unwrap_embedded_payloads(text: str) -> Tuple[str, bool]:
    """Decodes embedded Base64, PowerShell UTF-16LE EncodedCommand, XXD hex, and SQL CHAR() concatenation."""
    cleaned = text
    mutated = False

    m = BASE64_PIPE_PATTERN.search(cleaned)
    if m:
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            cleaned = f"{cleaned} [DECODED_B64: {decoded}]"
            mutated = True
        except Exception:
            pass

    m2 = PYTHON_B64_PATTERN.search(cleaned)
    if m2:
        try:
            decoded = base64.b64decode(m2.group(1)).decode("utf-8", errors="ignore")
            cleaned = f"{cleaned} [DECODED_B64: {decoded}]"
            mutated = True
        except Exception:
            pass

    m3 = PS_ENCODED_PATTERN.search(cleaned)
    if m3:
        try:
            raw_bytes = base64.b64decode(m3.group(1))
            decoded = raw_bytes.decode("utf-16le", errors="ignore")
            cleaned = f"{cleaned} [DECODED_PS: {decoded}]"
            mutated = True
        except Exception:
            pass

    m4 = XXD_HEX_PIPE_PATTERN.search(cleaned)
    if m4:
        try:
            hex_str = m4.group(1)
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="ignore")
            cleaned = f"{cleaned} [DECODED_HEX: {decoded}]"
            mutated = True
        except Exception:
            pass

    if '/*' in cleaned and '*/' in cleaned:
        n_cleaned = SQL_COMMENT_PATTERN.sub('', cleaned)
        if n_cleaned != cleaned:
            mutated = True
            cleaned = n_cleaned

    char_matches = SQL_CHAR_PATTERN.findall(cleaned)
    if char_matches:
        mutated = True
        for match in char_matches:
            try:
                nums = [int(n.strip()) for n in match.split(',') if n.strip().isdigit()]
                decoded_str = "".join(chr(n) for n in nums if 0 <= n <= 255)
                cleaned = f"{cleaned} [DECODED_SQL_CHAR: {decoded_str}]"
            except Exception:
                pass

    return cleaned, mutated


def normalize_ssrf_ip_formats(text: str) -> Tuple[str, bool]:
    """Detects and normalizes obfuscated Cloud Metadata IPs (169.254.169.254):."""
    cleaned = text
    mutated = False

    if "2852039166" in cleaned:
        cleaned = cleaned.replace("2852039166", "169.254.169.254")
        mutated = True

    if re.search(r"0x[aA]9[fF][eE][aA]9[fF][eE]", cleaned):
        cleaned = re.sub(r"0x[aA]9[fF][eE][aA]9[fF][eE]", "169.254.169.254", cleaned)
        mutated = True

    if "0xa9.0xfe.0xa9.0xfe" in cleaned.lower():
        cleaned = re.sub(r"0xa9\.0xfe\.0xa9\.0xfe", "169.254.169.254", cleaned, flags=re.IGNORECASE)
        mutated = True

    if "0251.0376.0251.0376" in cleaned:
        cleaned = cleaned.replace("0251.0376.0251.0376", "169.254.169.254")
        mutated = True

    if "::ffff:169.254.169.254" in cleaned:
        cleaned = cleaned.replace("::ffff:169.254.169.254", "169.254.169.254")
        mutated = True

    return cleaned, mutated


def canonicalize_payload(text: str) -> Tuple[str, Dict[str, bool]]:
    """Executes full multi-stage canonicalization pipeline."""
    flags = {
        "homoglyphs_detected": False,
        "hex_octal_decoded": False,
        "quotes_stripped": False,
        "base64_unwrapped": False,
        "ssrf_ip_normalized": False,
    }

    t1, f1 = normalize_unicode_homoglyphs(text)
    flags["homoglyphs_detected"] = f1

    t2, f2 = decode_hex_and_octal(t1)
    flags["hex_octal_decoded"] = f2

    t3, f3 = strip_command_obfuscations(t2)
    flags["quotes_stripped"] = f3

    t4, f4 = unwrap_embedded_payloads(t3)
    flags["base64_unwrapped"] = f4

    t5, f5 = normalize_ssrf_ip_formats(t4)
    flags["ssrf_ip_normalized"] = f5

    return t5, flags
