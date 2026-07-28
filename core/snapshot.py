import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable
from .ssh_ops import SSHClient


def _shell_escape(path: str) -> str:
    return path.replace("'", "'\\''")


@dataclass
class FileEntry:
    path: str
    md5: str
    size: int


@dataclass
class DiffResult:
    added: List[str] = field(default_factory=list)      # 新增文件
    modified: List[str] = field(default_factory=list)   # 被修改文件
    deleted: List[str] = field(default_factory=list)    # 被删除文件

    @property
    def has_changes(self):
        return bool(self.added or self.modified or self.deleted)


def _remote_md5(ssh: SSHClient, path: str) -> Optional[str]:
    """Use remote md5sum to avoid encoding round-trip issues."""
    out, _ = ssh.exec(f"md5sum '{_shell_escape(path)}' 2>/dev/null")
    parts = out.strip().split()
    if parts and len(parts[0]) == 32:
        return parts[0]
    return None


def take_snapshot(ssh: SSHClient, web_root: str,
                  log_fn: Optional[Callable] = None) -> Dict[str, FileEntry]:
    snapshot: Dict[str, FileEntry] = {}

    def _log(m):
        if log_fn:
            log_fn(m)

    _exts = ('*.php', '*.php5', '*.php7', '*.phtml', '*.phar', '*.php3', '*.php4')
    _name_parts = " -o ".join(f"-name '{e}'" for e in _exts)
    out, _ = ssh.exec(
        f"find '{_shell_escape(web_root)}' \\( {_name_parts} \\) -type f 2>/dev/null"
    )
    php_files = [p.strip() for p in out.splitlines() if p.strip()]
    _log(f"[*] 快照：发现 {len(php_files)} 个 PHP 文件")

    for fpath in php_files:
        try:
            md5 = _remote_md5(ssh, fpath)
            if not md5:
                continue
            # Get file size
            size_out, _ = ssh.exec(f"stat -c%s '{_shell_escape(fpath)}' 2>/dev/null || wc -c < '{_shell_escape(fpath)}'")
            size = int(size_out.strip()) if size_out.strip().isdigit() else 0
            snapshot[fpath] = FileEntry(path=fpath, md5=md5, size=size)
        except Exception:
            continue

    _log(f"[+] 快照完成，共 {len(snapshot)} 个文件")
    return snapshot


def compare_snapshot(ssh: SSHClient, baseline: Dict[str, FileEntry],
                     web_root: str,
                     log_fn: Optional[Callable] = None) -> DiffResult:
    diff = DiffResult()

    def _log(m):
        if log_fn:
            log_fn(m)

    _exts = ('*.php', '*.php5', '*.php7', '*.phtml', '*.phar', '*.php3', '*.php4')
    _name_parts = " -o ".join(f"-name '{e}'" for e in _exts)
    out, _ = ssh.exec(
        f"find '{_shell_escape(web_root)}' \\( {_name_parts} \\) -type f 2>/dev/null"
    )
    current_files = {p.strip() for p in out.splitlines() if p.strip()}

    baseline_files = set(baseline.keys())

    for fpath in current_files - baseline_files:
        diff.added.append(fpath)
        _log(f"[+] 新增文件: {fpath}")

    for fpath in baseline_files - current_files:
        diff.deleted.append(fpath)
        _log(f"[-] 文件消失: {fpath}")

    for fpath in current_files & baseline_files:
        try:
            md5 = _remote_md5(ssh, fpath)
            if md5 and md5 != baseline[fpath].md5:
                diff.modified.append(fpath)
                _log(f"[!] 文件被修改: {fpath}")
        except Exception:
            continue

    if not diff.has_changes:
        _log("[*] 对比完成，无变化")
    else:
        _log(f"\n[*] 对比完成: 新增 {len(diff.added)} | 修改 {len(diff.modified)} | 消失 {len(diff.deleted)}")

    return diff


def save_snapshot(snapshot: Dict[str, FileEntry], save_path: str):
    data = {k: {'path': v.path, 'md5': v.md5, 'size': v.size}
            for k, v in snapshot.items()}
    with open(save_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def load_snapshot(save_path: str) -> Dict[str, FileEntry]:
    with open(save_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    return {k: FileEntry(**v) for k, v in data.items()}
