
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
OUT.mkdir(parents=True, exist_ok=True)

PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")

XRAY_BIN = os.getenv("XRAY_BIN", "xray")
TEST_URL = os.getenv(
    "TEST_URL",
    "https://www.gstatic.com/generate_204"
)

TEST_TIMEOUT = float(os.getenv("TEST_TIMEOUT", "8"))
FETCH_TIMEOUT = float(os.getenv("FETCH_TIMEOUT", "20"))
MAX_CONFIGS = int(os.getenv("MAX_CONFIGS", "100"))

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "V2Ray-Auto-Collector/1.2"
})


def decode_subscription(text: str) -> str:
    text = text.strip().lstrip("\ufeff")

    if any(
        line.strip().startswith(PROTOCOLS)
        for line in text.splitlines()
    ):
        return text

    compact = re.sub(r"\s+", "", text)

    if not compact:
        return text

    try:
        decoded = base64.b64decode(
            compact + "=" * (-len(compact) % 4),
            validate=True
        ).decode("utf-8")

        if any(s in decoded for s in PROTOCOLS):
            return decoded

    except Exception:
        pass

    return text


def fetch_sources() -> list[str]:
    path = ROOT / "sources.txt"

    if not path.exists():
        return []

    found = []

    for raw in path.read_text(
        encoding="utf-8"
    ).splitlines():

        url = raw.strip()

        if not url or url.startswith("#"):
            continue

        try:
            response = SESSION.get(
                url,
                timeout=FETCH_TIMEOUT
            )

            response.raise_for_status()

            body = decode_subscription(response.text)

            found.extend(
                line.strip()
                for line in body.splitlines()
                if line.strip().startswith(PROTOCOLS)
            )

            print(f"[FETCH OK] {url}")

        except requests.RequestException as exc:
            print(f"[FETCH ERROR] {url}: {exc}")

    return list(dict.fromkeys(found))


def parse_vmess(link: str) -> dict[str, Any]:

    payload = link[len("vmess://"):].split("#", 1)[0]

    data = json.loads(
        base64.b64decode(
            payload + "=" * (-len(payload) % 4)
        ).decode("utf-8")
    )

    address = str(data.get("add", "")).strip()
    port = int(data.get("port", 0))
    user_id = str(data.get("id", "")).strip()

    if not address or not 1 <= port <= 65535 or not user_id:
        raise ValueError("VMess missing or invalid add/port/id")

    net = str(data.get("net", "tcp")).lower()
    tls = str(data.get("tls", "")).lower()

    stream = {
        "network": net
    }

    if tls == "tls":
        stream.update({
            "security": "tls",
            "tlsSettings": {
                "serverName": (
                    data.get("sni")
                    or data.get("host")
                    or address
                ),
                "fingerprint": data.get("fp", "chrome"),
                "allowInsecure": False
            }
        })

    if net == "ws":
        stream["wsSettings"] = {
            "path": data.get("path") or "/",
            "headers": {
                "Host": data.get("host", "")
            }
        }

    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": data.get("path", "")
        }

    elif net == "tcp" and data.get("type") not in (
        None, "", "none"
    ):
        stream["tcpSettings"] = {
            "header": {
                "type": data["type"]
            }
        }

    return {
        "protocol": "vmess",
        "settings": {
            "address": address,
            "port": port,
            "id": user_id,
            "security": data.get("scy", "auto"),
            "alterId": int(data.get("aid", 0))
        },
        "streamSettings": stream
    }


def parse_link(
    link: str
) -> tuple[str, dict[str, Any]]:

    if link.startswith("vmess://"):
        return "vmess", parse_vmess(link)

    u = urlsplit(link)
    scheme = u.scheme.lower()

    if (
        scheme not in ("vless", "trojan", "ss")
        or not u.hostname
        or not u.port
    ):
        raise ValueError(
            "Unsupported protocol or missing host/port"
        )

    address = u.hostname
    port = u.port

    q0 = parse_qs(u.query)

    q = {
        key: values[0]
        for key, values in q0.items()
        if values
    }

    if scheme == "ss":

        userinfo = u.username or ""

        if u.password:
            userinfo += ":" + u.password

        try:
            decoded = base64.urlsafe_b64decode(
                userinfo + "=" * (-len(userinfo) % 4)
            ).decode("utf-8")

        except Exception:
            decoded = unquote(userinfo)

        if "@" in decoded and ":" in decoded:

            credentials, endpoint = decoded.rsplit("@", 1)

            method, password = credentials.split(":", 1)

            if ":" in endpoint:
                host, raw_port = endpoint.rsplit(":", 1)
                address = host.strip("[]")
                port = int(raw_port)

        elif ":" in decoded:
            method, password = decoded.split(":", 1)

        else:
            raise ValueError(
                "Invalid Shadowsocks credentials"
            )

        return "shadowsocks", {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": method,
                    "password": password
                }]
            }
        }

    user = unquote(u.username or "")

    if not user:
        raise ValueError("Missing user ID/password")

    network = q.get("type", "tcp").lower()
    security = q.get("security", "none").lower()

    stream = {
        "network": network
    }

    if security == "tls":

        stream.update({
            "security": "tls",
            "tlsSettings": {
                "serverName": (
                    q.get("sni")
                    or q.get("serverName")
                    or address
                ),
                "fingerprint": q.get("fp", "chrome"),
                "alpn": (
                    q.get("alpn", "").split(",")
                    if q.get("alpn")
                    else []
                ),
                "allowInsecure": False
            }
        })

    elif security == "reality":

        if not q.get("pbk"):
            raise ValueError(
                "Reality link missing pbk public key"
            )

        stream.update({
            "security": "reality",
            "realitySettings": {
                "serverName": (
                    q.get("sni")
                    or q.get("serverName")
                    or address
                ),
                "fingerprint": q.get("fp", "chrome"),
                "publicKey": q["pbk"],
                "shortId": q.get("sid", ""),
                "spiderX": q.get("spx", "")
            }
        })

    elif security not in ("none", ""):
        raise ValueError(
            f"Unsupported security type: {security}"
        )

    if network == "ws":

        stream["wsSettings"] = {
            "path": q.get("path", "/"),
            "headers": {
                "Host": q.get("host", "")
            }
        }

    elif network == "grpc":

        stream["grpcSettings"] = {
            "serviceName": (
                q.get("serviceName")
                or q.get("path", "")
            )
        }

    elif (
        network == "tcp"
        and q.get("headerType", "none") != "none"
    ):

        stream["tcpSettings"] = {
            "header": {
                "type": q["headerType"]
            }
        }

    elif network not in (
        "tcp", "ws", "grpc", "http",
        "httpupgrade", "xhttp"
    ):
        raise ValueError(
            f"Unsupported network type: {network}"
        )

    if scheme == "vless":

        settings = {
            "address": address,
            "port": port,
            "id": user,
            "encryption": q.get("encryption", "none")
        }

        if q.get("flow"):
            settings["flow"] = q["flow"]

        outbound = {
            "protocol": "vless",
            "settings": settings,
            "streamSettings": stream
        }

    else:

        outbound = {
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "password": user
                }]
            },
            "streamSettings": stream
        }

    return scheme, outbound


def free_port() -> int:

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_tunnel(
    outbound: dict[str, Any]
) -> tuple[bool, float | None, str]:

    if (
        not shutil.which(XRAY_BIN)
        and not Path(XRAY_BIN).is_file()
    ):
        return False, None, "Xray binary not found"

    port = free_port()

    config = {
        "log": {
            "loglevel": "warning"
        },
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": False
            }
        }],
        "outbounds": [
            outbound,
            {
                "protocol": "freedom",
                "tag": "direct"
            }
        ]
    }

    with tempfile.TemporaryDirectory(
        prefix="xray-check-"
    ) as tmp:

        cfg = Path(tmp) / "config.json"

        cfg.write_text(
            json.dumps(config, ensure_ascii=False),
            encoding="utf-8"
        )

        try:

            check = subprocess.run(
                [
                    XRAY_BIN,
                    "run",
                    "-test",
                    "-c",
                    str(cfg)
                ],
                capture_output=True,
                text=True,
                timeout=15
            )

        except Exception as exc:

            return (
                False,
                None,
                f"Xray validation error: {exc}"
            )

        if check.returncode:

            detail = (
                check.stderr
                or check.stdout
                or "No Xray diagnostic"
            )

            return (
                False,
                None,
                "Invalid Xray config: " + detail[-600:]
            )

        log_path = Path(tmp) / "xray.log"

        with log_path.open(
            "w+",
            encoding="utf-8"
        ) as log:

            try:

                proc = subprocess.Popen(
                    [
                        XRAY_BIN,
                        "run",
                        "-c",
                        str(cfg)
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    text=True
                )

            except Exception as exc:

                return (
                    False,
                    None,
                    f"Could not start Xray: {exc}"
                )

            try:

                deadline = time.time() + 6
                ready = False

                while time.time() < deadline:

                    if proc.poll() is not None:

                        log.flush()
                        log.seek(0)

                        return (
                            False,
                            None,
                            "Xray startup failed: "
                            + (log.read()[-600:] or "no log")
                        )

                    try:

                        with socket.create_connection(
                            ("127.0.0.1", port),
                            timeout=0.25
                        ):
                            ready = True
                            break

                    except OSError:
                        time.sleep(0.15)

                if not ready:

                    log.flush()
                    log.seek(0)

                    return (
                        False,
                        None,
                        "SOCKS startup timeout: "
                        + (log.read()[-600:] or "no log")
                    )

                start = time.perf_counter()

                try:

                    response = requests.get(
                        TEST_URL,
                        proxies={
                            "http": (
                                f"socks5h://127.0.0.1:{port}"
                            ),
                            "https": (
                                f"socks5h://127.0.0.1:{port}"
                            )
                        },
                        timeout=TEST_TIMEOUT,
                        allow_redirects=False
                    )

                    elapsed = round(
                        (time.perf_counter() - start) * 1000,
                        1
                    )

                    if 200 <= response.status_code < 400:
                        return (
                            True,
                            elapsed,
                            f"HTTP {response.status_code}"
                        )

                    return (
                        False,
                        elapsed,
                        f"Unexpected HTTP {response.status_code}"
                    )

                except requests.RequestException as exc:

                    return (
                        False,
                        None,
                        str(exc)[:300]
                    )

            finally:

                if proc.poll() is None:

                    proc.terminate()

                    try:
                        proc.wait(timeout=3)

                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)


def main() -> None:

    links = fetch_sources()

    print(
        f"[INFO] Unique configs fetched: {len(links)}"
    )

    results = []

    categories = {
        "vless": [],
        "vmess": [],
        "trojan": [],
        "shadowsocks": []
    }

    selected = links[:MAX_CONFIGS]

    for i, link in enumerate(selected, 1):

        try:

            protocol, outbound = parse_link(link)

            ok, latency, message = test_tunnel(outbound)

            results.append({
                "protocol": protocol,
                "config": link,
                "working": ok,
                "latency_ms": latency,
                "message": message
            })

            if ok:
                categories[protocol].append(
                    (latency or 0.0, link)
                )

            print(
                f"[{i}/{len(selected)}] "
                f"{protocol}: "
                f"{'OK' if ok else 'FAIL'} "
                f"{message}"
            )

        except Exception as exc:

            results.append({
                "protocol": "unknown",
                "config": link,
                "working": False,
                "latency_ms": None,
                "message": (
                    f"Parse/test error: {str(exc)[:300]}"
                )
            })

    for protocol, entries in categories.items():

        entries.sort(key=lambda item: item[0])

        (OUT / f"{protocol}.txt").write_text(
            "\n".join(item[1] for item in entries)
            + ("\n" if entries else ""),
            encoding="utf-8"
        )

    good = sorted(
        (
            result
            for result in results
            if result["working"]
        ),
        key=lambda result: (
            result["latency_ms"] or 10**9
        )
    )

    (OUT / "all.txt").write_text(
        "\n".join(
            result["config"]
            for result in good
        ) + ("\n" if good else ""),
        encoding="utf-8"
    )

    (OUT / "results.json").write_text(
        json.dumps(
            results,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    summary = {
        "fetched": len(links),
        "tested": len(selected),
        "working": len(good),
        "failed_or_invalid": len(results) - len(good),
        "updated_at_utc": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime()
        )
    }

    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    print(
        "[SUMMARY]",
        json.dumps(summary)
    )


if __name__ == "__main__":
    main()
