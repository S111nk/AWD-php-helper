import re
import math
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional
from .ssh_ops import SSHClient
from .yara_loader import load_rules_dir

# ---------------------------------------------------------------------------
# Regex-based patterns
# ---------------------------------------------------------------------------
WEBSHELL_PATTERNS = [
    (r'eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[', 'eval($_POST/GET)'),
    (r'assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[', 'assert($_POST/GET)'),
    (r'preg_replace\s*\(\s*[\'"].*\/e[\'"]', 'preg_replace /e'),
    (r'call_user_func\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'call_user_func(user_input)'),
    (r'create_function\s*\(.*\$_(POST|GET|REQUEST|COOKIE)', 'create_function(user_input)'),
    (r'base64_decode\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'base64_decode(user_input)'),
    (r'eval\s*\(\s*base64_decode\s*\(', 'eval(base64_decode(...))'),
    (r'eval\s*\(\s*gzinflate\s*\(', 'eval(gzinflate(...))'),
    (r'eval\s*\(\s*str_rot13\s*\(', 'eval(str_rot13(...))'),
    (r'\$\{[\'"]\w+[\'"]\}\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'variable function call'),
    (r'system\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'system(user_input)'),
    (r'passthru\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'passthru(user_input)'),
    (r'shell_exec\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'shell_exec(user_input)'),
    (r'exec\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'exec(user_input)'),
    (r'popen\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)', 'popen(user_input)'),
    (r'proc_open\s*\(.*\$_(POST|GET|REQUEST|COOKIE)', 'proc_open(user_input)'),
    (r'@eval\s*\(', '@eval (error-suppressed)'),
    # hex-encoded string: 2+ consecutive \xNN sequences
    (r'(?:\\x[0-9a-fA-F]{2}){2,}', 'hex-encoded string'),
    # variable-variable function call: $a='system';$a(...)
    (r'\$\w+\s*=\s*[\'"](?:system|exec|passthru|shell_exec|popen|assert|eval)[\'"]', 'variable function assign'),
    # ob_start + eval combo
    (r'ob_start\s*\(.*eval', 'ob_start+eval'),
]

# ---------------------------------------------------------------------------
# Load YARA rules from core/rules/ and merge into WEBSHELL_PATTERNS (Plan A)
# Patterns are deduplicated by regex string to avoid redundant re.search calls.
# ---------------------------------------------------------------------------
_RULES_DIR = os.path.join(os.path.dirname(__file__), 'rules')
_yara_patterns = load_rules_dir(_RULES_DIR)
_existing_regexes = {p for p, _ in WEBSHELL_PATTERNS}
for _pat, _label in _yara_patterns:
    if _pat not in _existing_regexes:
        WEBSHELL_PATTERNS.append((_pat, _label))
        _existing_regexes.add(_pat)
del _yara_patterns, _existing_regexes

# Regex to extract: method (POST/GET/REQUEST) and param name
PARAM_EXTRACTORS = [
    re.compile(r"""\$_(POST|GET|REQUEST|COOKIE)\s*\[\s*['"](\w+)['"]\s*\]"""),
]

HIDDEN_FILE_PATTERN = re.compile(r'/\.[^/]+\.php', re.IGNORECASE)

# PHP-executable extensions beyond .php
PHP_EXTENSIONS = ('*.php', '*.php5', '*.php7', '*.phtml', '*.phar', '*.php3', '*.php4')

# ---------------------------------------------------------------------------
# Heuristic thresholds
# ---------------------------------------------------------------------------
ENTROPY_THRESHOLD = 5.2      # Shannon entropy threshold for a single line
LONG_LINE_THRESHOLD = 500    # characters; obfuscated shells often have very long lines
BASE64_BLOB_MIN = 80         # minimum length of a base64-looking token to flag
BASE64_RE = re.compile(r'[A-Za-z0-9+/]{%d,}={0,2}' % BASE64_BLOB_MIN)


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _heuristic_checks(content: str) -> List[str]:
    """Non-regex heuristic checks. Returns list of hit labels."""
    hits = []

    lines = content.splitlines()

    # 1. Long line check
    for line in lines:
        if len(line) > LONG_LINE_THRESHOLD:
            hits.append(f'long-line({len(line)}chars)')
            break  # one hit is enough

    # 2. High-entropy line (likely obfuscated payload)
    for line in lines:
        stripped = line.strip()
        if len(stripped) > 40:
            ent = _shannon_entropy(stripped)
            if ent > ENTROPY_THRESHOLD:
                hits.append(f'high-entropy({ent:.2f})')
                break

    # 3. Large base64 blob inside PHP string
    if BASE64_RE.search(content):
        hits.append('base64-blob')

    # 4. Suspiciously low token diversity (many repeated chars = encoded payload)
    # Only check files that are not trivially small
    if len(content) > 200:
        unique_ratio = len(set(content)) / len(content)
        if unique_ratio < 0.05:
            hits.append('low-char-diversity')

    return hits


@dataclass
class ScanResult:
    path: str
    matches: List[str] = field(default_factory=list)
    is_hidden: bool = False
    # Extracted webshell info
    method: str = ''       # POST / GET / REQUEST
    param: str = ''        # parameter name (e.g. 'cmd')
    web_path: str = ''     # path relative to web root (e.g. /common/.shell.php)

    @property
    def is_suspicious(self):
        return bool(self.matches) or self.is_hidden


def _shell_escape(path: str) -> str:
    return path.replace("'", "'\\''")


def _extract_param(content: str) -> tuple:
    """Extract (method, param_name) from webshell content. Returns ('', '') if not found."""
    for extractor in PARAM_EXTRACTORS:
        m = extractor.search(content)
        if m:
            return m.group(1), m.group(2)
    return '', ''


def _build_find_cmd(web_root: str) -> str:
    """Build a find command that covers all PHP-executable extensions."""
    esc = _shell_escape(web_root)
    # Build: find 'root' \( -name '*.php' -o -name '*.phtml' ... \) -type f
    name_parts = " -o ".join(f"-name '{ext}'" for ext in PHP_EXTENSIONS)
    return f"find '{esc}' \\( {name_parts} \\) -type f 2>/dev/null"


def scan_remote(ssh: SSHClient, web_root: str, log_fn=None) -> List[ScanResult]:
    """Recursively scan web_root on remote host for webshells."""
    results = []

    def _log(msg):
        if log_fn:
            log_fn(msg)

    out, err = ssh.exec(_build_find_cmd(web_root))
    php_files = [p.strip() for p in out.splitlines() if p.strip()]
    _log(f"找到 {len(php_files)} 个PHP文件")

    # Normalize web_root for relative path calculation
    wr = web_root.rstrip('/')

    for fpath in php_files:
        result = ScanResult(path=fpath)

        if HIDDEN_FILE_PATTERN.search(fpath) or '/.' in fpath:
            result.is_hidden = True

        try:
            content, _ = ssh.exec(f"cat '{_shell_escape(fpath)}' 2>/dev/null")
        except Exception:
            continue

        # Regex patterns
        for pattern, label in WEBSHELL_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                result.matches.append(label)

        # Heuristic checks (non-regex)
        heuristic_hits = _heuristic_checks(content)
        result.matches.extend(heuristic_hits)

        if result.is_suspicious:
            method, param = _extract_param(content)
            result.method = method
            result.param = param
            if fpath.startswith(wr):
                result.web_path = fpath[len(wr):]
            else:
                result.web_path = fpath

            info = f"方法={method} 参数={param}" if param else "未提取到参数"
            _log(f"[!] 可疑: {result.web_path} | {', '.join(result.matches) if result.matches else '隐藏文件'} | {info}")
            results.append(result)

    return results


NEUTRALIZE_MARKER = '/* === NEUTRALIZED by AWD tool === */'


def neutralize_webshell(ssh: SSHClient, path: str) -> bool:
    """Neutralize a webshell by prepending exit(). Skips if already done."""
    try:
        content, _ = ssh.exec(f"cat '{_shell_escape(path)}' 2>/dev/null")
        if NEUTRALIZE_MARKER in content:
            return True
        neutralized = f"<?php exit(); {NEUTRALIZE_MARKER} ?>\n" + content
        ssh.write_remote(path, neutralized.encode())
        return True
    except Exception:
        return False
