import re
import socket
import ssl
import concurrent.futures
from dataclasses import dataclass, field
from typing import List, Optional, Callable, Tuple

FLAG_PATTERN = re.compile(r'flag\{[^}]+\}', re.IGNORECASE)


@dataclass
class RawAttackResult:
    ip: str
    port: int
    success: bool
    flags: List[str] = field(default_factory=list)
    status_code: str = ''
    response: str = ''
    error: str = ''


def parse_raw_request(raw: str) -> Tuple[str, str, dict, str]:
    """
    Parse a raw HTTP request (Yakit/Burp format).
    Returns (method, path, headers_dict, body).
    """
    raw = raw.replace('\r\n', '\n').strip()
    parts = raw.split('\n\n', 1)
    header_block = parts[0]
    body = parts[1] if len(parts) > 1 else ''

    lines = header_block.split('\n')
    request_line = lines[0].strip()

    # Parse: GET /path HTTP/1.1
    rl_parts = request_line.split(' ', 2)
    method = rl_parts[0] if len(rl_parts) > 0 else 'GET'
    path = rl_parts[1] if len(rl_parts) > 1 else '/'

    headers = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip()] = v.strip()

    return method, path, headers, body


def build_raw_bytes(method: str, path: str, headers: dict, body: str, host: str, port: int) -> bytes:
    """
    Rebuild raw HTTP request bytes with the target host.
    """
    headers = dict(headers)  # copy
    if port == 80:
        headers['Host'] = host
    else:
        headers['Host'] = f"{host}:{port}"

    if body:
        headers['Content-Length'] = str(len(body.encode()))

    request_line = f"{method} {path} HTTP/1.1"
    header_lines = '\r\n'.join(f"{k}: {v}" for k, v in headers.items())
    raw = f"{request_line}\r\n{header_lines}\r\n\r\n{body}"
    return raw.encode()


def send_raw(ip: str, port: int, raw_bytes: bytes, use_ssl: bool = False,
             timeout: int = 8) -> Tuple[str, str]:
    """
    Send raw bytes over TCP socket, return (status_line, full_response).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        sock.connect((ip, port))
        sock.sendall(raw_bytes)

        response = b''
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 65536:
                    break
            except socket.timeout:
                break

        resp_str = response.decode(errors='replace')
        status_line = resp_str.split('\r\n', 1)[0] if resp_str else ''
        return status_line, resp_str
    except Exception as e:
        return '', str(e)
    finally:
        sock.close()


def attack_single_raw(ip: str, port: int, method: str, path: str,
                      headers: dict, body: str, use_ssl: bool = False,
                      timeout: int = 8) -> RawAttackResult:
    result = RawAttackResult(ip=ip, port=port, success=False)
    try:
        raw_bytes = build_raw_bytes(method, path, headers, body, ip, port)
        status_line, resp = send_raw(ip, port, raw_bytes, use_ssl, timeout)
        result.status_code = status_line
        result.response = resp[:2000]
        flags = FLAG_PATTERN.findall(resp)
        if flags:
            result.success = True
            result.flags = list(set(flags))
    except Exception as e:
        result.error = str(e)
    return result


def batch_attack_raw(
    ips: List[str],
    port: int,
    method: str,
    path: str,
    headers: dict,
    body: str,
    use_ssl: bool = False,
    timeout: int = 8,
    max_workers: int = 20,
    progress_fn: Optional[Callable] = None,
) -> List[RawAttackResult]:
    results = []

    def _attack(ip):
        r = attack_single_raw(ip, port, method, path, headers, body, use_ssl, timeout)
        if progress_fn:
            progress_fn(r)
        return r

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_attack, ip): ip for ip in ips}
        for f in concurrent.futures.as_completed(futures):
            try:
                results.append(f.result())
            except Exception:
                pass

    return results
