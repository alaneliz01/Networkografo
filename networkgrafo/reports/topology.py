"""Network topology as seen from this machine: you -> gateway -> hops -> networks -> hosts.

Built from the context, host discovery and traceroutes. Rendered as a terminal
tree, a Mermaid diagram and a self-contained HTML page (no internet needed).
"""

from __future__ import annotations

import html
import ipaddress
from collections import deque
from dataclasses import asdict, dataclass, field

from rich.tree import Tree

from networkgrafo.recon.context import NetworkContext
from networkgrafo.analysis.roles import ROLES, identify, role_label, service_label, sort_key
from networkgrafo.core.i18n import tr
from networkgrafo.recon.trace import TraceResult

KIND_ICON = {"me": "🖥️", "gateway": "🚪", "internet": "🌐", "hop": "🔀", "silent": "❔", "network": "🖧", "host": "💻"}
KIND_STYLE = {"me": "bold bright_green", "gateway": "bold yellow", "internet": "bold bright_cyan",
              "hop": "cyan", "silent": "dim", "network": "bold bright_cyan", "host": "green"}
KIND_COLOR = {"me": "#00ff9c", "gateway": "#ffd54a", "internet": "#00e5ff", "hop": "#4dd0e1",
              "silent": "#5f6b66", "network": "#00b8d4", "host": "#69f0ae"}
ROLE_COLOR = {"firewall": "#ff5252", "router": "#ffd54a", "switch": "#ffab40", "access-point": "#ffab40",
              "domain-controller": "#e040fb", "server": "#40c4ff", "storage": "#40c4ff", "printer": "#b0bec5",
              "camera": "#b0bec5", "phone": "#b0bec5", "workstation": "#69f0ae", "unknown": "#78909c"}
ROLE_STYLE = {"firewall": "bold red", "router": "bold yellow", "switch": "bold dark_orange",
              "access-point": "dark_orange", "domain-controller": "bold magenta", "server": "bold bright_blue",
              "storage": "bright_blue", "printer": "grey70", "camera": "grey70", "phone": "grey70",
              "workstation": "green", "unknown": "dim"}


@dataclass
class Node:
    id: str
    kind: str
    label: str
    detail: str = ""
    role: str = ""


@dataclass
class Topology:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[tuple[str, str]] = field(default_factory=list)
    root: str = "me"

    def add(self, node: Node) -> str:
        self.nodes.setdefault(node.id, node)
        return node.id

    def link(self, a: str, b: str) -> None:
        if a != b and (a, b) not in self.edges:
            self.edges.append((a, b))

    def children(self, node_id: str) -> list[str]:
        return [b for a, b in self.edges if a == node_id]

    def to_dict(self) -> dict:
        return {"root": self.root, "nodes": [asdict(n) for n in self.nodes.values()], "edges": self.edges}


@dataclass
class NetworkView:
    """One scanned network: its live hosts and, optionally, the route to it."""
    network: str
    hosts: list[dict]
    route: TraceResult | None = None


def build_topology(context: NetworkContext | None, views: list[NetworkView]) -> Topology:
    topo = Topology()
    local_ip = context.local_ip if context else None
    gateway_ip = context.gateway if context else None

    me = topo.add(Node("me", "me", tr("This machine", "Este equipo"), local_ip or ""))
    edge = me
    if gateway_ip:
        edge = topo.add(Node(f"gw-{gateway_ip}", "gateway", tr("Gateway", "Puerta de enlace"), gateway_ip))
        topo.link(me, edge)
    if context:
        public = context.public_ip or tr("public IP not checked", "IP pública sin consultar")
        internet = topo.add(Node("internet", "internet", "Internet", f"{public} · NAT: {context.nat}"))
        topo.link(edge, internet)

    for view in views:
        kind = _network_kind(view.network)
        identified = [(host, identify(host, gateway_ip)) for host in view.hosts if host.get("state", "up") == "up"]
        if kind == "loopback":
            # 127.0.0.1 is this machine itself: its services go on "This machine", not on a segment
            for host, role in identified:
                services = _host_detail(host, role) if role.role != "unknown" or host.get("ports") else ""
                topo.nodes[me].detail = " · ".join(p for p in (local_ip or "", tr("loopback", "loopback"), services) if p)
            continue
        parent = edge
        if kind == "public" and "internet" in topo.nodes:
            parent = "internet"      # an internet host hangs from the internet, not from your LAN
        if view.route:
            skip = {gateway_ip, local_ip, view.route.target}
            if kind == "public":
                skip |= {hop.address for hop in view.route.hops if hop.address and _network_kind(hop.address) != "public"}
            for group in _hop_groups(view.route, skip):
                if group[0].address:
                    hop = group[0]
                    node = Node(f"hop-{hop.address}", "hop", tr("Hop {n}", "Salto {n}", n=hop.ttl), hop.address)
                else:
                    first, last = group[0].ttl, group[-1].ttl
                    name = tr("Hop {n}", "Salto {n}", n=first) if first == last else                         tr("Hops {a}-{b}", "Saltos {a}-{b}", a=first, b=last)
                    node = Node(f"silent-{view.network}-{first}", "silent", name, tr("no answer", "sin respuesta"))
                topo.link(parent, topo.add(node))
                parent = node.id

        is_local = bool(local_ip) and _contains(view.network, local_ip)
        if _single_address(view.network):
            # one IP is a device, not a segment
            address = view.network.split("/")[0]
            if identified:
                host, role = identified[0]
                detail = _host_detail(host, role)
                role_name = role.role
            else:
                detail, role_name = tr("no answer (off or filtered)", "sin respuesta (apagado o filtrado)"), "unknown"
            if kind == "public":
                detail = tr("on the internet", "en internet") + " · " + detail
            topo.add(Node(f"host-{address}", "host", address, detail, role_name))
            topo.link(parent, f"host-{address}")
            continue
        identified.sort(key=lambda pair: (sort_key(pair[1].role), _ip_key(pair[0].get("address", ""))))
        counts: dict[str, int] = {}
        for _, role in identified:
            counts[role.role] = counts.get(role.role, 0) + 1
        summary = " · ".join(f"{n} {role_label(r).lower()}"
                             for r, n in sorted(counts.items(), key=lambda i: sort_key(i[0])))
        segment = tr("your segment", "tu segmento") if is_local else tr("segment", "segmento")
        net_id = topo.add(Node(f"net-{view.network}", "network", view.network,
                               tr("{segment} (probable VLAN) · {summary}", "{segment} (probable VLAN) · {summary}",
                                  segment=segment, summary=summary or tr("no live hosts", "sin equipos vivos"))))
        topo.link(parent, net_id)

        for host, role in identified:
            address = host.get("address", "")
            if address == gateway_ip and f"gw-{gateway_ip}" in topo.nodes:
                gateway = topo.nodes[f"gw-{gateway_ip}"]
                gateway.role = role.role
                gateway.detail = f"{gateway_ip} · {role.label}" + (f" · {host['vendor']}" if host.get("vendor") else "")
                continue
            topo.add(Node(f"host-{address}", "host", address, _host_detail(host, role), role.role))
            if address == local_ip:
                topo.nodes[f"host-{address}"].detail = tr("this machine", "este equipo") + " · " +                     topo.nodes[f"host-{address}"].detail
            topo.link(net_id, f"host-{address}")
    return topo


def _network_kind(network: str) -> str:
    """loopback, public or private."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return "private"
    if net.is_loopback:
        return "loopback"
    return "public" if net.is_global else "private"


def _single_address(network: str) -> bool:
    try:
        return ipaddress.ip_network(network, strict=False).num_addresses == 1
    except ValueError:
        return False


def _hop_groups(route: TraceResult, skip: set) -> list[list]:
    """Hops to draw, with consecutive silent hops merged into one group."""
    groups: list[list] = []
    for hop in route.hops:
        if hop.address in skip:
            continue
        if not hop.address and groups and not groups[-1][0].address:
            groups[-1].append(hop)
        else:
            groups.append([hop])
    return groups


def _host_detail(host: dict, role) -> str:
    names = host.get("hostnames") or []
    parts = [role.label]
    if role.services and role.role in ("server", "domain-controller", "storage"):
        parts[0] += f" ({', '.join(service_label(s) for s in role.services)})"
    parts += [names[0] if names else "", host.get("vendor", ""), host.get("os", "")]
    return " · ".join(part for part in parts if part)


def _ip_key(address: str) -> int:
    try:
        return int(ipaddress.ip_address(address))
    except ValueError:
        return 0


# --- Renderers ----------------------------------------------------------------


def render_tree(topo: Topology) -> Tree:
    def label(node: Node) -> str:
        detail = f" [dim]{node.detail}[/]" if node.detail else ""
        icon = ROLES[node.role][0] if node.kind == "host" and node.role else KIND_ICON[node.kind]
        style = ROLE_STYLE[node.role] if node.kind == "host" and node.role else KIND_STYLE[node.kind]
        return f"{icon} [{style}]{node.label}[/]{detail}"

    root = Tree(label(topo.nodes[topo.root]))
    seen = {topo.root}

    def walk(node_id: str, branch: Tree) -> None:
        for child in topo.children(node_id):
            if child in seen:
                continue
            seen.add(child)
            walk(child, branch.add(label(topo.nodes[child])))

    walk(topo.root, root)
    return root


def render_mermaid(topo: Topology) -> str:
    ids = {node_id: f"n{index}" for index, node_id in enumerate(topo.nodes)}
    lines = ["flowchart TD"]
    for node_id, node in topo.nodes.items():
        text = node.label + (f"<br/>{node.detail}" if node.detail else "")
        text = text.replace('"', "'")
        css = node.role.replace("-", "_") if node.kind == "host" and node.role else node.kind
        lines.append(f'    {ids[node_id]}["{text}"]:::{css}')
    for a, b in topo.edges:
        lines.append(f"    {ids[a]} --- {ids[b]}")
    for kind, color in {**KIND_COLOR, **{r.replace("-", "_"): c for r, c in ROLE_COLOR.items()}}.items():
        lines.append(f"    classDef {kind} fill:#0b1410,stroke:{color},color:{color}")
    return "\n".join(lines) + "\n"


def layout(topo: Topology) -> dict[str, tuple[int, int]]:
    """Layered layout: depth from the root gives the row, order of discovery gives the column."""
    depth = {topo.root: 0}
    order = [topo.root]
    queue = deque([topo.root])
    while queue:
        current = queue.popleft()
        for child in topo.children(current):
            if child not in depth:
                depth[child] = depth[current] + 1
                order.append(child)
                queue.append(child)
    layers: dict[int, list[str]] = {}
    for node_id in order:
        layers.setdefault(depth[node_id], []).append(node_id)
    widest = max(len(row) for row in layers.values())
    width = max(widest * 170, 680)
    positions = {}
    for level, row in layers.items():
        step = width / (len(row) + 1)
        for index, node_id in enumerate(row):
            positions[node_id] = (int(step * (index + 1)), 90 + level * 130)
    return positions


def render_html(topo: Topology, title: str = "Networkgrafo map") -> str:
    positions = layout(topo)
    width = max(x for x, _ in positions.values()) + 170
    height = max(y for _, y in positions.values()) + 110
    lines, nodes = [], []
    for a, b in topo.edges:
        if a in positions and b in positions:
            (x1, y1), (x2, y2) = positions[a], positions[b]
            lines.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" />')
    for node_id, (x, y) in positions.items():
        node = topo.nodes[node_id]
        is_host = node.kind == "host" and node.role
        color = ROLE_COLOR[node.role] if is_host else KIND_COLOR[node.kind]
        icon = ROLES[node.role][0] if is_host else KIND_ICON[node.kind]
        tip = html.escape(f"{node.label} {node.detail}".strip())
        nodes.append(
            f'<g class="node"><title>{tip}</title>'
            f'<circle cx="{x}" cy="{y}" r="22" stroke="{color}" />'
            f'<text x="{x}" y="{y + 6}" class="icon">{icon}</text>'
            f'<text x="{x}" y="{y + 42}" fill="{color}" class="label">{html.escape(node.label)}</text>'
            f'<text x="{x}" y="{y + 58}" class="detail">{html.escape(node.detail[:40])}</text></g>'
        )
    legend = "".join(
        f'<span style="color:{ROLE_COLOR[role]}">{icon} {html.escape(label)}</span>'
        for role, (icon, _, label) in ((r, (v[0], v[1], role_label(r))) for r, v in ROLES.items())
    )
    subtitle = tr("Logical view from this machine. Hover a node for details.",
                  "Vista lógica desde este equipo. Pasa el mouse sobre un nodo para ver detalles.")
    footer = tr("Generated by Networkgrafo · authorized targets only",
                "Generado por Networkgrafo · solo objetivos autorizados")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ margin: 0; background: #050a07; color: #b9f6ca; font-family: Consolas, "Fira Code", monospace; }}
  header {{ padding: 18px 28px; border-bottom: 1px solid #0f3d24; }}
  h1 {{ margin: 0; font-size: 22px; color: #00ff9c; letter-spacing: 4px; }}
  .sub {{ color: #4caf7a; font-size: 13px; margin-top: 4px; }}
  .legend {{ display: flex; gap: 16px; font-size: 13px; margin-top: 10px; flex-wrap: wrap; }}
  .wrap {{ overflow: auto; padding: 10px; }}
  svg {{ background: radial-gradient(circle at 50% 0%, #0b1f14 0%, #050a07 70%); border: 1px solid #0f3d24; border-radius: 8px; }}
  line {{ stroke: #1de9b6; stroke-opacity: .35; stroke-width: 1.5; }}
  circle {{ fill: #07130d; stroke-width: 2; }}
  .node:hover circle {{ fill: #0e2a1c; stroke-width: 3; }}
  .icon {{ font-size: 18px; text-anchor: middle; }}
  .label {{ font-size: 13px; text-anchor: middle; font-weight: bold; }}
  .detail {{ font-size: 11px; text-anchor: middle; fill: #6b8f7b; }}
  footer {{ padding: 10px 28px; color: #3e6b52; font-size: 12px; }}
</style>
</head>
<body>
<header>
  <h1>N W G // {html.escape(title)}</h1>
  <div class="sub">{html.escape(subtitle)}</div>
  <div class="legend">{legend}</div>
</header>
<div class="wrap">
<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg">
{chr(10).join(lines)}
{chr(10).join(nodes)}
</svg>
</div>
<footer>{html.escape(footer)}</footer>
</body>
</html>
"""


def _contains(network: str, address: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False
