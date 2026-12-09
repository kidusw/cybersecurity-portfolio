"""Scope file loading and enforcement.

A scope file is the allow list for a run. WebGuard checks the target before
the first request and every redirect hop before it is followed.

Matching rules:

- An IP literal is allowed when it falls inside a listed IP or CIDR.
- A hostname is allowed when it is listed exactly, or matches a wildcard
  entry (``*.example.test`` covers ``a.example.test`` and
  ``a.b.example.test`` but not ``example.test`` itself).
- Any other hostname is resolved, and allowed only if *every* address it
  resolves to is inside a listed IP or CIDR. One address outside the list is
  enough to refuse it, so a name cannot smuggle a request to an unlisted host.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], list[str]]

# Broader networks than these are almost certainly a typo or a mistake
# (0.0.0.0/0 would allow the whole internet).
_MIN_PREFIX = {4: 8, 6: 32}
_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_HOSTNAME = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")


class ScopeError(Exception):
    """The scope file is missing or invalid."""


class OutOfScopeError(Exception):
    """A host is not covered by the scope file."""

    def __init__(self, host: str, reason: str) -> None:
        super().__init__(f"{host} is out of scope: {reason}")
        self.host = host
        self.reason = reason


def system_resolve(host: str) -> list[str]:
    """Every address the system resolver returns for host (IPv4 and IPv6)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]  # drop IPv6 zone ids
        if address not in addresses:
            addresses.append(address)
    return addresses


def normalize_host(host: str) -> str:
    """Lowercase, strip IPv6 brackets and a trailing root dot."""
    host = host.strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


@dataclass(frozen=True)
class Scope:
    name: str
    entries: tuple[str, ...]
    hostnames: frozenset[str]
    wildcard_suffixes: tuple[str, ...]  # ".example.test" for "*.example.test"
    networks: tuple[IPNetwork, ...]

    @classmethod
    def load(cls, path: Path) -> Scope:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise ScopeError(
                f"scope file {path} not found; copy configs/scope.example.yaml and "
                "list only sites you own or have written permission to test"
            ) from None
        except OSError as err:
            raise ScopeError(f"cannot read scope file {path}: {err}") from err
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as err:
            raise ScopeError(f"scope file {path} is not valid YAML: {err}") from err
        return cls.parse(data, source=str(path))

    @classmethod
    def parse(cls, data: Any, source: str = "scope") -> Scope:
        if not isinstance(data, dict):
            raise ScopeError(f"{source}: expected a mapping with an 'allow' list")
        allow = data.get("allow")
        if not isinstance(allow, list) or not allow:
            raise ScopeError(f"{source}: 'allow' must be a non-empty list")
        name = str(data.get("name") or source)

        hostnames: set[str] = set()
        suffixes: list[str] = []
        networks: list[IPNetwork] = []
        for raw in allow:
            if not isinstance(raw, str | int) or isinstance(raw, bool):
                raise ScopeError(f"{source}: entry {raw!r} must be a string")
            entry = normalize_host(str(raw))
            if not entry:
                raise ScopeError(f"{source}: empty entry")
            if "/" in entry or _parse_ip(entry) is not None:
                networks.append(_parse_network(entry, source))
            elif entry.startswith("*."):
                base = entry[2:]
                if "*" in base or not _HOSTNAME.match(base) or "." not in base:
                    raise ScopeError(
                        f"{source}: wildcard {raw!r} must look like *.example.test "
                        "(at least two labels after the *)"
                    )
                suffixes.append("." + base)
            elif _HOSTNAME.match(entry):
                hostnames.add(entry)
            else:
                raise ScopeError(f"{source}: {raw!r} is not a hostname, IP or CIDR")

        return cls(
            name=name,
            entries=tuple(str(e) for e in allow),
            hostnames=frozenset(hostnames),
            wildcard_suffixes=tuple(suffixes),
            networks=tuple(networks),
        )

    def check(self, host: str, resolve: Resolver = system_resolve) -> None:
        """Raise OutOfScopeError unless host is covered. Returns None when allowed."""
        host = normalize_host(host)
        if not host:
            raise OutOfScopeError(host, "empty host")

        ip = _parse_ip(host)
        if ip is not None:
            if not self._ip_allowed(ip):
                raise OutOfScopeError(host, "address is not in any allowed IP or CIDR")
            return

        if host in self.hostnames or any(host.endswith(s) for s in self.wildcard_suffixes):
            return

        addresses = resolve(host)
        if not addresses:
            raise OutOfScopeError(host, "not listed, and it does not resolve")
        outside = [a for a in addresses if not self._address_allowed(a)]
        if outside:
            raise OutOfScopeError(
                host, f"not listed, and it resolves to {', '.join(outside)} outside the scope"
            )

    def _address_allowed(self, address: str) -> bool:
        ip = _parse_ip(address)
        return ip is not None and self._ip_allowed(ip)

    def _ip_allowed(self, ip: IPAddress) -> bool:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip.version == net.version and ip in net for net in self.networks)


def _parse_network(entry: str, source: str) -> IPNetwork:
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        raise ScopeError(f"{source}: {entry!r} is not a valid IP or CIDR") from None
    if network.prefixlen < _MIN_PREFIX[network.version]:
        raise ScopeError(
            f"{source}: {entry!r} is too broad; use /{_MIN_PREFIX[network.version]} "
            "or narrower and list only systems you may test"
        )
    return network
