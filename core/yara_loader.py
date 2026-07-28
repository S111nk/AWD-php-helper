"""
Parses YARA rule files (.yar / .yara) and extracts string patterns in the
format used by scanner.WEBSHELL_PATTERNS:

    List[Tuple[str, str]]  →  [(regex_pattern, label), ...]

Only `strings:` section entries are extracted:
  - Regex  : $x = /pattern/flags  → used directly (flags mapped to Python inline)
  - Literal: $x = "text"          → re.escape(text)
  - Hex    : $x = { ... }         → skipped (not useful as regex)

YARA condition logic (e.g. "2 of ($enc*)") is intentionally ignored —
any matched string triggers a hit (Plan A trade-off).

This module has NO dependency on other awd_tool modules.
Drop .yar files into core/rules/ and they are picked up automatically.
"""

import re
import os
from typing import List, Tuple

# Public type alias — same shape as scanner.WEBSHELL_PATTERNS
PatternList = List[Tuple[str, str]]

# ---------------------------------------------------------------------------
# Internal compiled helpers
# ---------------------------------------------------------------------------
_RULE_NAME_RE  = re.compile(r'^\s*rule\s+(\w+)', re.IGNORECASE)
_SECTION_RE    = re.compile(r'^\s*(strings|condition|meta)\s*:', re.IGNORECASE)
_STR_REGEX_RE  = re.compile(
    r'^\s*\$(\w+)\s*=\s*/((?:[^/\\]|\\.)+)/([imsi]*)(.*)', re.IGNORECASE
)
_STR_LITERAL_RE = re.compile(
    r'^\s*\$(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)', re.IGNORECASE
)

# YARA flag → Python inline flag (i/nocase handled by scanner's re.IGNORECASE)
_FLAG_MAP = {'s': '(?s)', 'm': '(?m)'}

# Minimum escaped-pattern length to bother adding (avoids trivial 1-char hits)
_MIN_PATTERN_LEN = 4


def _inline_flags(yara_flags: str) -> str:
    return ''.join(_FLAG_MAP[f] for f in yara_flags if f in _FLAG_MAP)


def _is_wide_only(modifier_tail: str) -> bool:
    """True if the string is wide (UTF-16LE) but NOT also ascii — skip for PHP."""
    t = modifier_tail.lower()
    return 'wide' in t and 'ascii' not in t


def _unescape_yara_literal(raw: str) -> str:
    """Convert YARA string escape sequences to Python str."""
    # YARA supports: \\ \" \t \n \r \xNN
    result = []
    i = 0
    while i < len(raw):
        if raw[i] == '\\' and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == '\\':
                result.append('\\')
            elif nxt == '"':
                result.append('"')
            elif nxt == 't':
                result.append('\t')
            elif nxt == 'n':
                result.append('\n')
            elif nxt == 'r':
                result.append('\r')
            elif nxt == 'x' and i + 3 < len(raw):
                try:
                    result.append(chr(int(raw[i+2:i+4], 16)))
                    i += 4
                    continue
                except ValueError:
                    result.append(raw[i])
            else:
                result.append(raw[i])
            i += 2
        else:
            result.append(raw[i])
            i += 1
    return ''.join(result)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_yara_file(path: str) -> PatternList:
    """
    Parse a single YARA rule file and return a PatternList.
    Silently skips unreadable files or invalid patterns.
    """
    patterns: PatternList = []
    current_rule = 'unknown'
    in_strings = False

    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
            lines = fh.readlines()
    except OSError:
        return patterns

    for line in lines:
        # ── rule name ──────────────────────────────────────────────────────
        m = _RULE_NAME_RE.match(line)
        if m:
            current_rule = m.group(1)
            in_strings = False
            continue

        # ── section header ─────────────────────────────────────────────────
        sec = _SECTION_RE.match(line)
        if sec:
            in_strings = sec.group(1).lower() == 'strings'
            continue

        if not in_strings:
            continue

        # ── regex pattern: $x = /pat/flags ────────────────────────────────
        m = _STR_REGEX_RE.match(line)
        if m:
            _, pattern, flags, tail = m.group(1), m.group(2), m.group(3), m.group(4)
            if _is_wide_only(tail):
                continue
            full = _inline_flags(flags) + pattern
            try:
                re.compile(full)
                patterns.append((full, f'yara:{current_rule}'))
            except re.error:
                pass
            continue

        # ── literal string: $x = "text" ───────────────────────────────────
        m = _STR_LITERAL_RE.match(line)
        if m:
            _, raw_literal, tail = m.group(1), m.group(2), m.group(3)
            if _is_wide_only(tail):
                continue
            literal = _unescape_yara_literal(raw_literal)
            escaped = re.escape(literal)
            if len(escaped) >= _MIN_PATTERN_LEN:
                patterns.append((escaped, f'yara:{current_rule}'))
            continue

        # hex patterns ($x = { ... }) are silently skipped

    return patterns


def load_rules_dir(rules_dir: str) -> PatternList:
    """
    Load all .yar / .yara files from *rules_dir* and return a merged PatternList.
    Returns [] if the directory does not exist.
    """
    patterns: PatternList = []
    if not os.path.isdir(rules_dir):
        return patterns
    for fname in sorted(os.listdir(rules_dir)):
        if fname.lower().endswith(('.yar', '.yara')):
            fpath = os.path.join(rules_dir, fname)
            file_patterns = parse_yara_file(fpath)
            patterns.extend(file_patterns)
    return patterns
