from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import requests

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "configs"
OUT.mkdir(exist_ok=True)

PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")
XRAY_BIN = os.getenv("XRAY_BIN", "xray")
TEST_URL = os.getenv("TEST_URL", "https://www.gstatic.com/generate_204")
TEST_TIMEOUT = float(os.getenv("TEST_TIMEOUT", "8"))
FETCH_TIMEOUT = float(os.getenv("FETCH_TIMEOUT", "20"))
MAX_CONFIGS = int(os.getenv("MAX_CONFIGS", "300"))
SOCKS_PORT = int(os.getenv("SOCKS_PORT", "20808"))

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "V2Ray-Auto-Collector/1.0"})


def decode_subscription(text: str) -> str:
    """Decode Base64 subscription if the body is not already readable."""
    text = text.strip().lstrip("\ufeff")
    if any(line.strip().startswith(PROTOCOLS) for line in text.splitlines()):
        return text
    compact = re.sub(r"\s+", "", text)
    if not compact:
        return text
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        if any(s in decoded for s in PROTOCOLS):
            return decoded
    except Exception:
        pass
    return text


def fetch_sources() -> list[str]:
    path = ROOT / "sources.txt"
    if not path.exists():
        return []
    found: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        url = raw.strip()
        if not url or url.startswith("#"):
            continue
        try:
            r = SESSION.get(url, timeout=FETCH_TIMEOUT)
            r.raise_for_status()
            body = decode_subscription(r.text)
            found.extend(
                line.strip() for line in body.splitlines()
                if line.strip().startswith(PROTOCOLS)
            )
            print(f"[FETCH OK] {url}")
        except requests.RequestException as exc:
            print(f"[FETCH ERROR] {url}: {exc}")
    # Stable deduplication
    return list(dict.fromkeys(found))


def parse_vmess(link: str) -> dict[str, Any]:
    payload = link[len("vmess://"):].split("#", 1)[0]
    payload += "=" * (-len(payload) % 4)
    data = json.loads(base64.b64decode(payload).decode("utf-8"))
    address = str(data.get("add", "")).strip()
    port = int(data.get("port", 0))
    user_id = str(data.get("id", "")).strip()
    if not address or not port or not user_id:
        raise ValueError("VMess missing add/port/id")

    net = str(data.get("net", "tcp")).lower()
    security = str(data.get("tls", "")).lower()
    stream: dict[str, Any] = {"network": net}
    if security in ("tls", "reality"):
        stream["security"] = security
        stream[security + "Settings"] = {
            "serverName": data.get("sni") or data.get("host") or address,
            "fingerprint": data.get("fp", "chrome"),
            "allowInsecure": False,
        }
    if net == "ws":
        stream["wsSettings"] = {
            "path": data.get("path") or "/",
            "headers": {"Host": data.get("host", "")},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": data.get("path", ""),
            "multiMode": str(data.get("type", "")).lower() == "multi",
        }
    elif net == "tcp" and data.get("host"):
        stream["tcpSettings"] = {"header": {"type": data.get("type", "none")}}

    return {
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": address, "port": port,
            "users": [{"id": user_id, "alterId": int(data.get("aid", 0)),
                       "security": data.get("scy", "auto")}],
        }]},
        "streamSettings": stream,
    }


def parse_link(link: str) -> tuple[str, dict[str, Any]]:
    if link.startswith("vmess://"):
        return "vmess", parse_vmess(link)

    u = urlsplit(link)
    scheme = u.scheme.lower()
    if scheme not in ("vless", "trojan", "ss"):
        raise ValueError("Unsupported protocol")
    if not u.hostname or not u.port:
        raise ValueError("Missing server address or port")

    address, port = u.hostname, u.port
    query = parse_qs(u.query)
    q = {k: v[0] for k, v in query.items() if v}
    name = unquote(u.fragment) if u.fragment else ""

    if scheme == "ss":
        # SIP002 form: ss://BASE64(method:password)@host:port
        # Also accepts legacy base64(method:password@host:port).
        userinfo = u.username or ""
        if u.password:
            userinfo += ":" + u.password
        decoded = ""
        try:
            decoded = base64.urlsafe_b64decode(
                userinfo + "=" * (-len(userinfo) % 4)
            ).decode()
        except Exception:
            decoded = unquote(userinfo)
        if "@" in decoded and ":" in decoded:
            creds, endpoint = decoded.rsplit("@", 1)
            method, password = creds.split(":", 1)
            if ":" in endpoint:
                host, p = endpoint.rsplit(":", 1)
                address, port = host.strip("[]"), int(p)
        elif ":" in decoded:
            method, password = decoded.split(":", 1)
        else:
            raise ValueError("Invalid Shadowsocks credentials")
        return "shadowsocks", {
            "protocol": "shadowsocks",
            "settings": {"servers": [{
                "address": address, "port": port,
                "method": method, "password": password,
            }]},
        }

    user = unquote(u.username or "")
    if not user:
        raise ValueError("Missing user ID/password")

    net = q.get("type", "tcp").lower()
    security = q.get("security", "none").lower()
    stream: dict[str, Any] = {"network": net}

    if security in ("tls", "reality"):
        settings: dict[str, Any] = {
            "serverName": q.get("sni") or q.get("serverName") or address,
            "fingerprint": q.get("fp", "chrome"),
            "alpn": q.get("alpn", "").split(",") if q.get("alpn") else [],
            "allowInsecure": False,
        }
        if security == "reality":
            settings["publicKey"] = q.get("pbk", "")
            settings["shortId"] = q.get("sid", "")
            settings["spiderX"] = q.get("spx", "")
        stream["security"] = security
        stream[security + "Settings"] = settings

    if net == "ws":
        stream["wsSettings"] = {
            "path": q.get("path", "/"),
            "headers": {"Host": q.get("host", "")},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": q.get("serviceName") or q.get("path", ""),
            "multiMode": q.get("mode", "") == "multi",
        }
    elif net == "tcp" and q.get("headerType", "none") != "none":
        stream["tcpSettings"] = {
            "header": {"type": q.get("headerType", "none")}
        }

    if scheme == "vless":
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": address, "port": port,
                "users": [{
                    "id": user, "encryption": q.get("encryption", "none"),
                    **({"flow": q["flow"]} if q.get("flow") else {}),
                }],
            }]},
            "streamSettings": stream,
        }
    else:
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{
                "address": address, "port": port, "password": user,
            }]},
            "streamSettings": stream,
        }
    return scheme, outbound


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_tunnel(outbound: dict[str, Any]) -> tuple[bool, float | None, str]:
    if not shutil.which(XRAY_BIN) and not Path(XRAY_BIN).is_file():
        return False, None, "Xray binary not found; install Xray Core or set XRAY_BIN"

    port = free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
    }

    with tempfile.TemporaryDirectory(prefix="xray-check-") as tmp:
        cfg = Path(tmp) / "config.json"
        cfg.write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", str(cfg)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.time() + 4
            while time.time() < deadline:
                if proc.poll() is not None:
                    return False, None, "Xray exited during startup"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                return False, None, "Local SOCKS listener did not start"

            start = time.perf_counter()
            try:
                response = requests.get(
                    TEST_URL,
                    proxies={
                        "http": f"socks5h://127.0.0.1:{port}",
                        "https": f"socks5h://127.0.0.1:{port}",
                    },
                    timeout=TEST_TIMEOUT,
                    allow_redirects=False,
                )
                elapsed = (time.perf_counter() - start) * 1000
                if 200 <= response.status_code < 400:
                    return True, round(elapsed, 1), f"HTTP {response.status_code}"
                return False, round(elapsed, 1), f"Unexpected HTTP {response.status_code}"
            except requests.RequestException as exc:
                return False, None, str(exc)[:220]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> None:
    links = fetch_sources()
    print(f"[INFO] Unique configs fetched: {len(links)}")

    results: list[dict[str, Any]] = []
    categories = {
        "vless": [], "vmess": [], "trojan": [], "shadowsocks": []
    }

    for index, link in enumerate(links[:MAX_CONFIGS], start=1):
        try:
            protocol, outbound = parse_link(link)
            ok, latency, message = test_tunnel(outbound)
            row = {
                "protocol": protocol, "config": link,
                "working": ok, "latency_ms": latency, "message": message,
            }
            results.append(row)
            if ok:
                categories[protocol].append((latency or 10**9, link))
            print(f"[{index}/{min(len(links), MAX_CONFIGS)}] "
                  f"{protocol}: {'OK' if ok else 'FAIL'} {latency or ''} {message}")
        except Exception as exc:
            results.append({
                "protocol": "unknown", "config": link,
                "working": False, "latency_ms": None,
                "message": f"Parse/test error: {str(exc)[:180]}",
            })

    for protocol, entries in categories.items():
        entries.sort(key=lambda item: item[0])
        (OUT / f"{protocol}.txt").write_text(
            "\n".join(link for _, link in entries) +
            ("\n" if entries else ""), encoding="utf-8"
        )

    all_working = sorted(
        (r for r in results if r["working"]),
        key=lambda r: r["latency_ms"] if r["latency_ms"] is not None else 10**9,
    )
    (OUT / "all.txt").write_text(
        "\n".join(r["config"] for r in all_working) +
        ("\n" if all_working else ""), encoding="utf-8"
    )
    (OUT / "results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    summary = {
        "fetched": len(links),
        "tested": min(len(links), MAX_CONFIGS),
        "working": len(all_working),
        "failed_or_invalid": len(results) - len(all_working),
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print("[SUMMARY]", json.dumps(summary))


if __name__ == "__main__":
    main()
