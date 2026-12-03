"""Where Web Capture connects: always the device IP and the open port, never a DNS answer.

A device's host names (reverse DNS, DHCP, certificate, NetBIOS) are labels. They can carry the
DNS suffix of another site, or a public domain, and resolve to a completely different server:
connecting to ``http://host1.site-b.example:8080/`` would capture that server's pages under this
device. So every request goes to the device IP. A name is only sent as the HTTP ``Host`` header
and TLS SNI, for devices that route by virtual host.

:class:`DevicePin` is the one rule for every request a capture makes (probe, redirect hop, browser
navigation and sub-request): it says whether a URL belongs to the device and rewrites it to the
device IP.
"""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

Resolver = Callable[[str], tuple[str, ...]]

_DEFAULT_PORTS = {"http": 80, "https": 443}
# Redirects and navigations are only ever followed on these schemes.
WEB_SCHEMES = ("http", "https")


@lru_cache(maxsize=512)
def system_resolve(host: str) -> tuple[str, ...]:
    """IPv4/IPv6 addresses of ``host`` from the system resolver (cached; empty when unresolvable)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ()
    return tuple(dict.fromkeys(str(i[4][0]) for i in infos))


def no_resolve(_host: str) -> tuple[str, ...]:
    """Resolver for mock captures and tests: never touches DNS."""
    return ()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def url_host(host: str) -> str:
    """Host as it appears in a URL (IPv6 literals bracketed)."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def build_url(scheme: str, host: str, port: int, path: str = "/") -> str:
    """``scheme://host[:port]/path``; the port is left out when it is the scheme's default."""
    netloc = url_host(host) if _DEFAULT_PORTS.get(scheme) == port else f"{url_host(host)}:{port}"
    return f"{scheme}://{netloc}{path if path.startswith('/') else '/' + path}"


def normalize_name(name: str | None) -> str:
    return (name or "").strip().lower().rstrip(".")


def device_names(ip: str, *names: str | None) -> tuple[str, ...]:
    """The device's host-name labels: normalised, distinct, never the IP or another IP literal."""
    out: list[str] = []
    for raw in names:
        n = normalize_name(raw)
        if n and n != ip and not is_ip(n) and n not in out:
            out.append(n)
    return tuple(out)


def host_of(url: str) -> str:
    try:
        return normalize_name(urlsplit(url).hostname)
    except ValueError:
        return ""


def replace_host(url: str, host: str) -> str:
    """``url`` with its host swapped for ``host``; scheme, port, path and query are kept."""
    u = urlsplit(url)
    netloc = url_host(host) + (f":{u.port}" if u.port else "")
    return urlunsplit((u.scheme, netloc, u.path or "/", u.query, u.fragment))


@dataclass(frozen=True)
class DevicePin:
    """Connection rule for one device: requests go to ``ip``; host names only travel as Host/SNI."""

    ip: str
    names: tuple[str, ...] = ()
    resolve: Resolver = system_resolve

    def owns(self, url: str) -> bool:
        """The URL is this device: its IP, one of its own names, or a name that resolves only to it.

        Any other host (another IP, a name that resolves elsewhere or not at all) is a different
        server: never requested as if it were this device.
        """
        try:
            if urlsplit(url).scheme not in WEB_SCHEMES:
                return False
        except ValueError:
            return False
        host = host_of(url)
        if not host:
            return False
        if host == self.ip or host in self.names:
            return True
        if is_ip(host):
            return False
        addrs = self.resolve(host)
        return bool(addrs) and set(addrs) == {self.ip}

    def connect(self, url: str) -> tuple[str, str | None]:
        """(URL to send, virtual host). The URL always names the device IP; the virtual host is the
        name to put in the Host header / TLS SNI, or None when the URL already used the IP.
        Call only for URLs :meth:`owns` accepts."""
        host = host_of(url)
        if not host or host == self.ip:
            return url, None
        return replace_host(url, self.ip), host

    def host_header(self, url: str) -> str | None:
        """Host header value (name plus any explicit port) for a URL that uses a name, else None."""
        host = host_of(url)
        if not host or host == self.ip:
            return None
        port = urlsplit(url).port
        return f"{host}:{port}" if port else host

    def elsewhere(self) -> dict[str, list[str]]:
        """Own names whose DNS answer does not include this device's IP: {name: addresses}.

        Informational only (a stale record, another site's DNS suffix, a public domain): those
        addresses are never scanned or captured.
        """
        out: dict[str, list[str]] = {}
        for name in self.names:
            addrs = list(self.resolve(name))
            if addrs and self.ip not in addrs:
                out[name] = addrs
        return out
