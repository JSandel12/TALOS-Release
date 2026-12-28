"""Shannon Entropy and Information Density Calculator."""

import math
from collections import Counter
from typing import Dict, Any


def compute_shannon_entropy(text: str) -> float:
    """Computes the Shannon Entropy (in bits per char) of a string."""
    if not text:
        return 0.0
    length = len(text)
    freqs = Counter(text)
    entropy = 0.0
    for count in freqs.values():
        p_x = count / length
        if p_x > 0:
            entropy -= p_x * math.log2(p_x)
    return round(entropy, 4)


def compute_max_window_entropy(text: str, window_size: int = 32) -> float:
    """Computes maximum Shannon entropy over sliding windows of size window_size."""
    if not text or len(text) < window_size:
        return compute_shannon_entropy(text)

    max_entropy = 0.0
    step = max(1, window_size // 2)
    for i in range(0, len(text) - window_size + 1, step):
        window = text[i : i + window_size]
        ent = compute_shannon_entropy(window)
        if ent > max_entropy:
            max_entropy = ent
    return round(max_entropy, 4)


def extract_entropy_features(text: str) -> Dict[str, float]:
    """Extracts a vector of entropy and character distribution metrics."""
    if not text:
        return {
            "shannon_entropy": 0.0,
            "max_window_entropy": 0.0,
            "non_ascii_ratio": 0.0,
            "hex_char_ratio": 0.0,
            "base64_char_ratio": 0.0,
            "symbol_ratio": 0.0,
            "digit_ratio": 0.0,
            "uppercase_ratio": 0.0
        }

    total_len = len(text)
    hex_chars = set("0123456789abcdefABCDEF")
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    symbols = set("!@#$%^&*()_+-=[]{}|;':\",./<>?`~\\")

    non_ascii_count = 0
    hex_count = 0
    b64_count = 0
    symbol_count = 0
    digit_count = 0
    upper_count = 0

    for ch in text:
        if ord(ch) > 127:
            non_ascii_count += 1
        if ch in hex_chars:
            hex_count += 1
        if ch in b64_chars:
            b64_count += 1
        if ch in symbols:
            symbol_count += 1
        if ch.isdigit():
            digit_count += 1
        if ch.isupper():
            upper_count += 1

    return {
        "shannon_entropy": compute_shannon_entropy(text),
        "max_window_entropy": compute_max_window_entropy(text, window_size=32),
        "non_ascii_ratio": round(non_ascii_count / total_len, 4),
        "hex_char_ratio": round(hex_count / total_len, 4),
        "base64_char_ratio": round(b64_count / total_len, 4),
        "symbol_ratio": round(symbol_count / total_len, 4),
        "digit_ratio": round(digit_count / total_len, 4),
        "uppercase_ratio": round(upper_count / total_len, 4)
    }
