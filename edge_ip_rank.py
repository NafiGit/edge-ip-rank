#!/usr/bin/env python3
"""edge-ip-rank: rank candidate hostnames or IPs by connection setup latency.

What it measures, for each target:
  * the time to open a TCP connection to one resolved address, and
  * the time to complete a TLS handshake on that connection,
repeated for a few rounds, then ranked by the median of (TCP + TLS).
DNS resolution happens once per target and is not included in the timings.

HTTP CONNECT proxy mode (--proxy, or HTTPS_PROXY / https_proxy):
  Where direct egress is blocked, the tool connects to the proxy, asks it to
  CONNECT to the target, and runs the TLS handshake with the target through
  that tunnel. The proxy resolves hostnames, so the tool does not know which
  address was used. "tcp" is then TCP connect to the proxy plus the CONNECT
  round trip, and "tls" is the end-to-end handshake with the target. These
  numbers include the proxy hop and are not comparable with direct numbers.
  --no-proxy forces direct connections. NO_PROXY is not consulted.

What it does NOT do:
  * It does not proxy or forward any user traffic. In proxy mode it only opens
    a CONNECT tunnel to measure the handshake, then closes it immediately.
  * It sends no HTTP request to the target (CONNECT goes to the proxy); it
    closes the connection after the handshake.
  * It does not deploy or change anything at Cloudflare and needs no
    credentials.

The "preferred IP" idea, in plain words:
  The address you connect to and the name you ask for are two separate things.
  A client can open TCP to a chosen Cloudflare edge IP, then name your own
  domain in the TLS SNI field (and later in the HTTP Host header). The edge
  uses that name to decide which site to serve. Some Cloudflare node tools
  use this to pick an edge address that is faster from a particular network.
  Test a candidate IP with your own domain like this:

      python3 edge_ip_rank.py <edge-ip> --sni <your-domain>

  Without --sni, an IP literal is handshaked with no SNI and the certificate
  hostname is not checked (the certificate chain is still verified). Some
  servers, Cloudflare included, may refuse a handshake without SNI.
"""

import argparse
import base64
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import sys
import time
import urllib.parse
from collections import namedtuple
from datetime import datetime, timezone

DEFAULT_HOSTS = ["www.cloudflare.com", "dash.cloudflare.com", "one.one.one.one"]

METHOD_NOTE = (
    "TCP connect and TLS handshake timed separately with time.perf_counter "
    "against one resolved address per target (DNS time excluded, no HTTP "
    "request sent). Medians cover successful rounds only; total is TCP + TLS "
    "per round. Jitter is max total minus min total."
)

NO_SNI_NOTE = (
    "IP literal without --sni: no SNI sent, hostname check off, "
    "certificate chain still verified."
)

PROXY_METHOD_NOTE = (
    "Measured via an HTTP CONNECT proxy, timed with time.perf_counter: TCP time "
    "is TCP connect to the proxy plus the CONNECT round trip; TLS time is the "
    "end-to-end handshake with the target through the tunnel. No HTTP request "
    "is sent to the target. The proxy resolves hostnames, so ip is null. "
    "Medians cover successful rounds only; total is TCP + TLS per round. Jitter "
    "is max total minus min total. Numbers include the proxy hop and are not "
    "comparable with direct runs."
)

MAX_PROXY_HEADER_BYTES = 65536

# label is "host:port" and is the only form of the proxy that may be printed.
Proxy = namedtuple("Proxy", "host port auth label secrets")


def parse_proxy(url):
    """Parse an http:// proxy URL. Error messages never include the URL."""
    if "://" not in url:
        url = "http://" + url
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = 80 if parts.port is None else parts.port
    except ValueError:
        raise argparse.ArgumentTypeError(
            "malformed proxy URL (expected http://host:port, with optional "
            "user:password before the host)"
        ) from None
    if parts.scheme != "http":
        raise argparse.ArgumentTypeError(
            "only http:// proxy URLs are supported (HTTP CONNECT)"
        )
    # A path, query or fragment usually means an unencoded / ? # in the
    # password, which would otherwise put part of it into the host or port.
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise argparse.ArgumentTypeError(
            "malformed proxy URL: unexpected path, query or fragment "
            "(percent-encode / ? # in credentials)"
        )
    if not host or not port or any(c <= " " or c == "\x7f" for c in host):
        raise argparse.ArgumentTypeError(
            "malformed proxy URL: missing or invalid host or port"
        )

    auth = None
    secrets = ()
    if parts.username is not None:
        user = urllib.parse.unquote(parts.username)
        password = urllib.parse.unquote(parts.password or "")
        auth = base64.b64encode(
            "{}:{}".format(user, password).encode("utf-8")
        ).decode("ascii")
        secrets = tuple(s for s in (auth, password, user) if s)

    label = "{}:{}".format("[{}]".format(host) if ":" in host else host, port)
    return Proxy(host, port, auth, label, secrets)


def is_ip_literal(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def resolve(host, port):
    """Return (family, sockaddr), preferring the first IPv4 result."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError("no addresses returned")
    chosen = next((i for i in infos if i[0] == socket.AF_INET), infos[0])
    return chosen[0], chosen[4]


def describe_error(exc):
    if isinstance(exc, socket.gaierror):
        return "DNS failure: {}".format(exc.strerror or exc)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "TLS certificate error: {}".format(exc.verify_message or exc)
    if isinstance(exc, ssl.SSLError):
        return "TLS error: {}".format(exc.reason or exc)
    return "{}: {}".format(type(exc).__name__, exc)


def measure_once(family, sockaddr, context, server_name, timeout):
    """Return (tcp_ms, tls_ms) for one fresh connection."""
    stage = "TCP"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            start = time.perf_counter()
            sock.connect(sockaddr)
            tcp_done = time.perf_counter()

            stage = "TLS"
            with context.wrap_socket(
                sock,
                server_hostname=server_name,
                do_handshake_on_connect=False,
            ) as tls:
                tls_start = time.perf_counter()
                tls.do_handshake()
                tls_done = time.perf_counter()
    except (OSError, ValueError) as exc:
        raise RuntimeError("{} stage, {}".format(stage, describe_error(exc))) from exc
    return (tcp_done - start) * 1000.0, (tls_done - tls_start) * 1000.0


def connect_authority(host, port):
    """Return "host:port" for CONNECT. The target is not resolved here."""
    if is_ip_literal(host):
        name = "[{}]".format(host) if ":" in host else host
    else:
        name = host.encode("idna").decode("ascii")
        if not name or any(c <= " " or c >= "\x7f" for c in name):
            raise ValueError("invalid characters in target name")
    return "{}:{}".format(name, port)


def open_tunnel(sock, authority, proxy):
    """Send CONNECT on a socket already connected to the proxy."""
    lines = [
        "CONNECT {} HTTP/1.1".format(authority),
        "Host: {}".format(authority),
    ]
    if proxy.auth:
        lines.append("Proxy-Authorization: Basic {}".format(proxy.auth))
    sock.sendall("\r\n".join(lines + ["", ""]).encode("ascii"))

    response = b""
    while b"\r\n\r\n" not in response:
        if len(response) > MAX_PROXY_HEADER_BYTES:
            raise OSError("proxy response headers too large")
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("proxy closed the connection during CONNECT")
        response += chunk

    head, _, extra = response.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode("latin-1")
    fields = status.split()
    if len(fields) < 2 or not fields[0].startswith("HTTP/") or fields[1] != "200":
        # The status line is proxy-controlled: strip anything it echoes back.
        for secret in proxy.secrets:
            status = status.replace(secret, "***")
        status = "".join(c if c.isprintable() else "?" for c in status)[:120]
        raise OSError("proxy refused CONNECT: {}".format(status or "empty status"))
    if extra:
        raise OSError("unexpected data after proxy CONNECT response")


def measure_once_via_proxy(family, sockaddr, context, server_name, timeout,
                           authority, proxy):
    """Like measure_once, but through a CONNECT tunnel."""
    stage = "proxy connect"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            start = time.perf_counter()
            sock.connect(sockaddr)
            stage = "proxy CONNECT"
            open_tunnel(sock, authority, proxy)
            tunnel_done = time.perf_counter()

            stage = "TLS"
            with context.wrap_socket(
                sock,
                server_hostname=server_name,
                do_handshake_on_connect=False,
            ) as tls:
                tls_start = time.perf_counter()
                tls.do_handshake()
                tls_done = time.perf_counter()
    except (OSError, ValueError) as exc:
        raise RuntimeError("{} stage, {}".format(stage, describe_error(exc))) from exc
    return (tunnel_done - start) * 1000.0, (tls_done - tls_start) * 1000.0


def measure_host(host, port, rounds, timeout, sni, proxy=None):
    result = {
        "host": host,
        "ip": None,
        "sni": None,
        "successes": 0,
        "rounds": rounds,
        "median_tcp_ms": None,
        "median_tls_ms": None,
        "median_total_ms": None,
        "min_total_ms": None,
        "jitter_ms": None,
        "error": None,
        "note": None,
    }
    try:
        context = ssl.create_default_context()
        server_name = sni or host
        if not sni and is_ip_literal(host):
            server_name = None
            context.check_hostname = False
            result["note"] = NO_SNI_NOTE
        result["sni"] = server_name

        if proxy:
            # Only the proxy is resolved here; it resolves the target itself.
            authority = connect_authority(host, port)
            try:
                family, sockaddr = resolve(proxy.host, proxy.port)
            except (OSError, ValueError) as exc:
                result["error"] = "proxy lookup failed, " + describe_error(exc)
                return result
        else:
            family, sockaddr = resolve(host, port)
            result["ip"] = sockaddr[0]
    except (OSError, ValueError) as exc:
        # ValueError covers names that cannot be IDNA-encoded.
        result["error"] = describe_error(exc)
        return result

    samples = []
    errors = []
    for _ in range(rounds):
        try:
            if proxy:
                sample = measure_once_via_proxy(
                    family, sockaddr, context, server_name, timeout,
                    authority, proxy,
                )
            else:
                sample = measure_once(
                    family, sockaddr, context, server_name, timeout
                )
            samples.append(sample)
        except RuntimeError as exc:
            errors.append(str(exc))

    result["successes"] = len(samples)
    if errors:
        # Keep the message even on partial success so failures stay visible.
        result["error"] = errors[-1]
    if samples:
        totals = [tcp + tls for tcp, tls in samples]
        result["median_tcp_ms"] = round(statistics.median(s[0] for s in samples), 2)
        result["median_tls_ms"] = round(statistics.median(s[1] for s in samples), 2)
        result["median_total_ms"] = round(statistics.median(totals), 2)
        result["min_total_ms"] = round(min(totals), 2)
        result["jitter_ms"] = round(max(totals) - min(totals), 2)
    return result


def rank(results):
    """Sort by median total, ascending. Targets with no success go last."""
    return sorted(
        results,
        key=lambda r: (
            r["median_total_ms"] is None,
            r["median_total_ms"] or 0.0,
        ),
    )


def format_table(results):
    headers = [
        "#", "host", "ip", "ok", "tcp ms", "tls ms",
        "total ms", "min ms", "jitter ms", "error",
    ]

    def number(value):
        return "-" if value is None else "{:.1f}".format(value)

    rows = []
    for position, r in enumerate(results, 1):
        rows.append([
            str(position) if r["successes"] else "-",
            r["host"],
            r["ip"] or "-",
            "{}/{}".format(r["successes"], r["rounds"]),
            number(r["median_tcp_ms"]),
            number(r["median_tls_ms"]),
            number(r["median_total_ms"]),
            number(r["min_total_ms"]),
            number(r["jitter_ms"]),
            r["error"] or "",
        ])

    widths = [max(len(row[i]) for row in [headers] + rows) for i in range(len(headers))]
    left_aligned = {1, 2, 9}

    def line(cells):
        return "  ".join(
            cell.ljust(widths[i]) if i in left_aligned else cell.rjust(widths[i])
            for i, cell in enumerate(cells)
        ).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out.extend(line(row) for row in rows)
    notes = ["  {}: {}".format(r["host"], r["note"]) for r in results if r["note"]]
    if notes:
        out.append("")
        out.append("Notes:")
        out.extend(notes)
    return "\n".join(out)


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def positive_float(text):
    value = float(text)
    if not 0 < value <= 3600:
        raise argparse.ArgumentTypeError("must be above 0 and at most 3600")
    return value


def port_number(text):
    value = int(text)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return value


class RedactingParser(argparse.ArgumentParser):
    """Keeps proxy credentials out of usage errors (e.g. a mistyped flag)."""

    def error(self, message):
        super().error(re.sub(r"://\S*@", "://***@", message))


def parse_args(argv=None):
    parser = RedactingParser(
        description=(
            "Rank hosts or IPs by TCP connect + TLS handshake latency. "
            "Measures only: forwards no user traffic."
        )
    )
    parser.add_argument(
        "hosts", nargs="*",
        help="hostnames or IP addresses (default: {})".format(" ".join(DEFAULT_HOSTS)),
    )
    parser.add_argument("--port", type=port_number, default=443,
                        help="TCP port (default: 443)")
    parser.add_argument("--rounds", type=positive_int, default=3,
                        help="connections per target (default: 3)")
    parser.add_argument("--timeout", type=positive_float, default=5.0,
                        help="socket timeout in seconds (default: 5)")
    parser.add_argument("--sni", metavar="HOST",
                        help="name to send in TLS SNI and verify, for every target")
    parser.add_argument("--json", action="store_true",
                        help="print JSON instead of a table")
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--proxy", metavar="URL", type=parse_proxy,
                       help="measure through this HTTP CONNECT proxy, "
                            "http://[user:pass@]host:port (default: "
                            "HTTPS_PROXY, then https_proxy)")
    route.add_argument("--no-proxy", action="store_true",
                       help="connect directly, ignoring proxy variables")
    args = parser.parse_args(argv)

    if args.proxy is None and not args.no_proxy:
        for name in ("HTTPS_PROXY", "https_proxy"):
            value = os.environ.get(name)
            if value:
                try:
                    args.proxy = parse_proxy(value)
                except argparse.ArgumentTypeError as exc:
                    parser.error("{}: {} (or use --no-proxy)".format(name, exc))
                break
    return args


def main(argv=None):
    args = parse_args(argv)
    hosts = args.hosts or DEFAULT_HOSTS
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")

    try:
        results = rank([
            measure_host(h, args.port, args.rounds, args.timeout, args.sni,
                         args.proxy)
            for h in hosts
        ])
    except KeyboardInterrupt:
        sys.exit(130)

    if args.json:
        print(json.dumps({
            "timestamp": started,
            "port": args.port,
            "rounds": args.rounds,
            "proxy": args.proxy.label if args.proxy else None,
            "method": PROXY_METHOD_NOTE if args.proxy else METHOD_NOTE,
            "results": results,
        }, indent=2))
    else:
        print("edge-ip-rank  {}  port {}  rounds {}".format(
            started, args.port, args.rounds))
        if args.proxy:
            print("via HTTP proxy {} (tcp column = TCP+CONNECT to proxy; "
                  "tls = end-to-end handshake to target)".format(args.proxy.label))
        print(format_table(results))

    sys.exit(0 if any(r["successes"] for r in results) else 1)


if __name__ == "__main__":
    main()
