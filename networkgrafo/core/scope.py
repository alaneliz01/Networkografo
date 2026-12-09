"""Authorized scope: Networkgrafo refuses to touch anything outside it."""

from __future__ import annotations

import ipaddress
import socket
import tomllib
from dataclasses import dataclass
from pathlib import Path
from networkgrafo.core.i18n import tr

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(Exception):
    """The scope file is invalid or a target is outside it."""


@dataclass(frozen=True)
class Scope:
    name: str
    allowed: tuple[Network, ...]
    excluded: tuple[Network, ...] = ()

    def contains(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in self.excluded):
            return False
        return any(addr in net for net in self.allowed)

    def contains_network(self, network: str | Network) -> bool:
        net = ipaddress.ip_network(network, strict=False)
        if any(net.version == ex.version and net.subnet_of(ex) for ex in self.excluded):
            return False
        return any(
            net.version == allowed.version and net.subnet_of(allowed)
            for allowed in self.allowed
        )

    def exclusions_for(self, network: str | Network) -> list[str]:
        """Excluded ranges inside a network, to pass to Nmap's --exclude."""
        net = ipaddress.ip_network(network, strict=False)
        return [str(ex) for ex in self.excluded if net.overlaps(ex)]


def load_scope(path: str | Path) -> Scope:
    path = Path(path)
    if not path.is_file():
        raise ScopeError(tr("Scope file not found: {path}", "No se encontró el archivo de alcance: {path}", path=path))
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ScopeError(f"Invalid scope file {path}: {error}") from error

    allowed = _parse_networks(data.get("allowed", []), "allowed")
    if not allowed:
        raise ScopeError(tr("The scope must list at least one network in 'allowed'.",
                             "El alcance debe tener al menos una red en 'allowed'."))
    excluded = _parse_networks(data.get("excluded", []), "excluded")
    return Scope(name=str(data.get("name", path.stem)), allowed=allowed, excluded=excluded)


def _parse_networks(values: object, key: str) -> tuple[Network, ...]:
    if not isinstance(values, list):
        raise ScopeError(f"'{key}' must be a list of networks, e.g. [\"192.168.56.0/24\"].")
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(str(value), strict=False))
        except ValueError as error:
            raise ScopeError(tr("Invalid network in '{key}': {value}", "Red no válida en '{key}': {value}",
                                 key=key, value=repr(value))) from error
    return tuple(networks)


def resolve_target(target: str) -> str:
    """Return the IP of an IP address or hostname."""
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(target)
    except (socket.gaierror, UnicodeError) as error:
        raise ScopeError(tr("Could not resolve '{t}'.", "No se pudo resolver '{t}'.", t=target)) from error


def check_target(scope: Scope, target: str) -> tuple[str, list[str]]:
    """Validate a target (IP, hostname or CIDR) against the scope.

    Returns what should be scanned (the network, or the resolved IP, so a
    hostname cannot point somewhere else between the check and the scan)
    and the excluded ranges inside it that Nmap must skip.
    """
    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError as error:
            raise ScopeError(f"Invalid network: {target!r}") from error
        if not scope.contains_network(network):
            raise ScopeError(tr("{net} is outside the authorized scope '{name}'.",
                                 "{net} está fuera del alcance autorizado '{name}'.", net=network, name=scope.name))
        return str(network), scope.exclusions_for(network)

    ip = resolve_target(target)
    if not scope.contains(ip):
        shown = target if target == ip else f"{target} ({ip})"
        raise ScopeError(tr("{shown} is outside the authorized scope '{name}'.",
                             "{shown} está fuera del alcance autorizado '{name}'.", shown=shown, name=scope.name))
    return ip, []


def open_target(target: str) -> str:
    """Validate a target without a scope (scope check turned off): a network, or the resolved IP."""
    if "/" in target:
        try:
            return str(ipaddress.ip_network(target, strict=False))
        except ValueError as error:
            raise ScopeError(f"Invalid network: {target!r}") from error
    return resolve_target(target)


def local_network(local_ip: str, prefix: int = 24) -> str:
    """The network this machine is on, assuming the usual /24 when the mask is unknown."""
    return str(ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False))
