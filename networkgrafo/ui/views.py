"""The GUI's map tabs, drawn inside the window (no web browser).

- TopologyView: the network map from `nwg map` (map-*.json) as a tree of devices, colored by role.
- GeoView: the world map from `nwg geo` (geo-*.json) on dark map tiles (Esri World Dark Gray,
  free, cached in ~/.networkgrafo/tiles), with a plain world grid when there is no internet.

Both: drag to move, mouse wheel to zoom, click a device or a point to see its details.
The layout and map math are plain functions so they can be tested without a window.
"""

from __future__ import annotations

import io
import json
import math
import queue
import threading
import tkinter as tk
import urllib.request
from pathlib import Path

from networkgrafo.core.i18n import tr
from networkgrafo.reports.topology import KIND_COLOR, ROLE_COLOR

BG, PANEL, CARD, FG, DIM, ACCENT, CYAN, RED, YELLOW = (
    "#07110b", "#0d1a12", "#10241a", "#d7ffe6", "#6f8f7c", "#00ff9c", "#00e5ff", "#ff4d4d", "#ffd166")
CANVAS_BG = "#050b07"
MONO, TEXT = "Consolas", "Segoe UI"

# --- History: the saved results the tabs can load ----------------------------------


def stamp(path: Path) -> str:
    """When a result was saved, in local time ("09/12 10:10"), from its file name (...-20261209T161014Z)."""
    from datetime import datetime, timezone
    try:
        when = datetime.strptime(path.stem.rsplit("-", 1)[-1], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        when = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    return when.astimezone().strftime("%d/%m %H:%M")


def _short(items: list[str], limit: int = 2) -> str:
    return ", ".join(items[:limit]) + (f" +{len(items) - limit}" if len(items) > limit else "")


def describe_topology(path: Path) -> str:
    """One line for the history list: when, what was mapped and how many devices."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return f"{stamp(path)} · ?"
    nodes = data.get("nodes", [])
    targets = data.get("targets") or [n["label"] for n in nodes if n.get("kind") == "network"] or \
        [n["label"] for n in nodes if n.get("kind") == "host"]
    hosts = sum(1 for n in nodes if n.get("kind") == "host")
    return f"{stamp(path)} · {_short(targets) or '-'} · " + tr("{n} devices", "{n} equipos", n=hosts)


def describe_geo(path: Path) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return f"{stamp(path)} · ?"
    places = [p.get("label") or p.get("ip", "") for p in data.get("places", [])]
    me = data.get("me") or {}
    where = f" ({me['city']})" if me.get("city") else ""
    route = tr(" · route to {t}", " · ruta a {t}", t=data.get("route_target", "")) if data.get("route") else ""
    return f"{stamp(path)} · {_short(places) or tr('you', 'tú')}{where}{route}"


def history(folder: Path, pattern: str, describe, limit: int = 30) -> list[tuple[str, Path]]:
    """[(label, file)], newest first."""
    if not folder.is_dir():
        return []
    files = sorted(folder.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    return [(describe(path), path) for path in files]


# --- Topology ----------------------------------------------------------------------

NODE_W, NODE_H, GAP_X, LEVEL_H, ROW_H, GRID_COLS = 176, 46, 18, 92, 66, 4
KIND_TAG = {"me": "TÚ", "gateway": "GW", "internet": "WAN", "hop": "HOP", "silent": "?", "network": "NET"}
ROLE_TAG = {"firewall": "FW", "router": "RT", "switch": "SW", "access-point": "AP", "domain-controller": "DC",
            "server": "SV", "storage": "NAS", "printer": "PR", "camera": "CAM", "phone": "TEL",
            "workstation": "PC", "unknown": "?"}


def node_color(node: dict) -> str:
    if node.get("role"):
        return ROLE_COLOR.get(node["role"], ROLE_COLOR["unknown"])
    return KIND_COLOR.get(node.get("kind", ""), DIM)


def node_tag(node: dict) -> str:
    if node.get("kind") == "host" or (node.get("kind") == "gateway" and node.get("role")):
        return ROLE_TAG.get(node.get("role") or "unknown", "?")
    return KIND_TAG.get(node.get("kind", ""), "?")


def layout_topology(topo: dict) -> tuple[dict[str, tuple[float, float]], list[tuple[str, list[list[str]]]]]:
    """Node centers, top-down from the root, and the host grids under each network.

    Hosts of a network are placed in a grid (GRID_COLS per row) so a /24 does not become one
    endless row. Returns ({id: (x, y)}, [(network id, rows of host ids)]).
    """
    nodes = {n["id"]: n for n in topo.get("nodes", [])}
    children: dict[str, list[str]] = {}
    for a, b in topo.get("edges", []):
        if a in nodes and b in nodes:
            children.setdefault(a, []).append(b)
    root = topo.get("root", "me")
    if root not in nodes:
        root = next(iter(nodes), "")
    positions: dict[str, tuple[float, float]] = {}
    grids: list[tuple[str, list[list[str]]]] = []

    def hosts_of(node_id: str) -> list[str]:
        if nodes[node_id].get("kind") != "network":
            return []
        return [c for c in children.get(node_id, []) if nodes[c].get("kind") == "host" and not children.get(c)]

    total_cache: dict[str, float] = {}

    def size(node_id: str, visiting: frozenset = frozenset()) -> float:
        if node_id in total_cache:
            return total_cache[node_id]
        if node_id in visiting:
            return NODE_W
        hosts = hosts_of(node_id)
        others = [c for c in children.get(node_id, []) if c not in hosts]
        own = min(len(hosts), GRID_COLS) * (NODE_W + GAP_X) - GAP_X if hosts else NODE_W
        below = sum(size(c, visiting | {node_id}) + GAP_X for c in others) - GAP_X if others else 0
        total_cache[node_id] = max(NODE_W, own, below)
        return total_cache[node_id]

    def place(node_id: str, left: float, y: float) -> None:
        if node_id in positions:
            return
        span = size(node_id)
        positions[node_id] = (left + span / 2, y)
        hosts = hosts_of(node_id)
        others = [c for c in children.get(node_id, []) if c not in hosts and c not in positions]
        next_y = y + LEVEL_H
        if hosts:
            cols = min(len(hosts), GRID_COLS)
            grid_w = cols * (NODE_W + GAP_X) - GAP_X
            start = left + (span - grid_w) / 2
            rows = [hosts[i:i + GRID_COLS] for i in range(0, len(hosts), GRID_COLS)]
            for r, row in enumerate(rows):
                for c, host in enumerate(row):
                    positions[host] = (start + c * (NODE_W + GAP_X) + NODE_W / 2, next_y + r * ROW_H)
            grids.append((node_id, rows))
            next_y += len(rows) * ROW_H + LEVEL_H - ROW_H
        if others:
            below = sum(size(c) + GAP_X for c in others) - GAP_X
            cursor = left + (span - below) / 2
            for child in others:
                place(child, cursor, next_y)
                cursor += size(child) + GAP_X

    if root:
        place(root, 0, NODE_H)
    return positions, grids


class TopologyView:
    """The network map tab."""

    def __init__(self, parent: tk.Widget) -> None:
        self.canvas = tk.Canvas(parent, bg=CANVAS_BG, highlightthickness=1, highlightbackground="#123d28")
        self.topo: dict | None = None
        self.ports: dict[str, list[str]] = {}
        self.zoom = 1.0
        self.card: list[int] = []
        self.canvas.bind("<ButtonPress-1>", self._press)
        self.canvas.bind("<B1-Motion>", lambda e: self.canvas.scan_dragto(e.x, e.y, gain=1))
        self.canvas.bind("<ButtonRelease-1>", self._release)
        self.canvas.bind("<MouseWheel>", lambda e: self.zoom_by(1.15 if e.delta > 0 else 1 / 1.15))
        self.canvas.bind("<Button-4>", lambda e: self.zoom_by(1.15))
        self.canvas.bind("<Button-5>", lambda e: self.zoom_by(1 / 1.15))
        self.canvas.bind("<Configure>", lambda e: self.fit() if self.topo and not self.card else None)
        self._pressed = (0, 0)

    def load(self, map_file: Path | None, scan_files: list[Path] = ()) -> bool:
        self.topo = None
        if map_file and map_file.is_file():
            try:
                self.topo = json.loads(map_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.topo = None
        self.ports = {}
        for path in scan_files:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for host in data.get("hosts", []) if isinstance(data, dict) else []:
                opened = [f"{p['port']} {p.get('service') or ''}".strip() for p in host.get("ports", [])
                          if p.get("state") == "open"]
                if host.get("address"):
                    self.ports[host["address"]] = opened
        self.fit()
        return self.topo is not None

    def fit(self) -> None:
        if not self.topo:
            self._empty()
            return
        positions, _ = layout_topology(self.topo)
        if not positions:
            self._empty()
            return
        width = max(x for x, _ in positions.values()) + NODE_W
        height = max(y for _, y in positions.values()) + NODE_H * 2
        view_w, view_h = max(self.canvas.winfo_width(), 200), max(self.canvas.winfo_height(), 200)
        # readable first: if the whole network does not fit, show the top of it around the root
        self.zoom = max(0.7, min(1.1, view_w / width, view_h / height))
        self.draw()
        root_x = positions.get(self.topo.get("root", "me"), (width / 2, 0))[0] * self.zoom
        self._scroll_to(root_x - view_w / 2 if width * self.zoom > view_w else (width * self.zoom - view_w) / 2, -20)

    def _scroll_to(self, left: float, top: float) -> None:
        """Show the canvas from (left, top), in drawing coordinates."""
        self.canvas.configure(scrollregion=(min(left, 0) - 2000, min(top, 0) - 2000, 20000, 20000))
        x0, y0, x1, y1 = (float(v) for v in str(self.canvas.cget("scrollregion")).split())
        self.canvas.xview_moveto((left - x0) / (x1 - x0))
        self.canvas.yview_moveto((top - y0) / (y1 - y0))

    def zoom_by(self, factor: float) -> None:
        if self.topo:
            left, top = self.canvas.canvasx(0), self.canvas.canvasy(0)
            middle_x, middle_y = left + self.canvas.winfo_width() / 2, top + self.canvas.winfo_height() / 2
            zoom = max(0.3, min(2.5, self.zoom * factor))
            factor, self.zoom = zoom / self.zoom, zoom
            self.draw()
            self._scroll_to(middle_x * factor - self.canvas.winfo_width() / 2,
                            middle_y * factor - self.canvas.winfo_height() / 2)

    def draw(self) -> None:
        c, z = self.canvas, self.zoom
        c.delete("all")
        self.card = []
        nodes = {n["id"]: n for n in self.topo.get("nodes", [])}
        positions, grids = layout_topology(self.topo)
        grid_hosts = {h for _, rows in grids for row in rows for h in row}

        for net_id, rows in grids:
            xs = [positions[h][0] for row in rows for h in row]
            top = positions[rows[0][0]][1] - NODE_H / 2 - 30
            bottom = positions[rows[-1][0]][1] + NODE_H / 2 + 12
            c.create_rectangle((min(xs) - NODE_W / 2 - 10) * z, top * z, (max(xs) + NODE_W / 2 + 10) * z, bottom * z,
                               outline="#1f5a1f", dash=(4, 4))
            nx, ny = positions[net_id]
            bus_y = top + 14
            c.create_line(nx * z, (ny + NODE_H / 2) * z, nx * z, bus_y * z, fill="#2f7a4a", width=2)
            for r, row in enumerate(rows):
                row_y = positions[row[0]][1] - NODE_H / 2 - 8
                if r:
                    c.create_line(nx * z, (bus_y) * z, nx * z, row_y * z, fill="#2f7a4a", width=2)
                left, right = min(positions[h][0] for h in row), max(positions[h][0] for h in row)
                c.create_line(min(left, nx) * z, row_y * z, max(right, nx) * z, row_y * z, fill="#2f7a4a", width=2)
                for h in row:
                    hx, hy = positions[h]
                    c.create_line(hx * z, row_y * z, hx * z, (hy - NODE_H / 2) * z, fill="#2f7a4a", width=2)
        for a, b in self.topo.get("edges", []):
            if b in grid_hosts or a not in positions or b not in positions:
                continue
            (x1, y1), (x2, y2) = positions[a], positions[b]
            mid = (y1 + NODE_H / 2 + y2 - NODE_H / 2) / 2
            c.create_line(x1 * z, (y1 + NODE_H / 2) * z, x1 * z, mid * z, x2 * z, mid * z, x2 * z,
                          (y2 - NODE_H / 2) * z, fill="#2f7a4a", width=2)

        big = max(7, round(10 * z))
        small = max(7, round(8 * z))
        for node_id, (x, y) in positions.items():
            node = nodes[node_id]
            color = node_color(node)
            tag = f"node:{node_id}"
            x0, y0, x1, y1 = (x - NODE_W / 2) * z, (y - NODE_H / 2) * z, (x + NODE_W / 2) * z, (y + NODE_H / 2) * z
            width = 3 if node.get("kind") == "me" or "este equipo" in node.get("detail", "") or \
                "this machine" in node.get("detail", "") else 2
            c.create_rectangle(x0, y0, x1, y1, fill=CARD, outline=color, width=width, tags=tag)
            r = 13 * z
            cx = x0 + 6 * z + r
            c.create_oval(cx - r, y * z - r, cx + r, y * z + r, fill=color, outline="", tags=tag)
            c.create_text(cx, y * z, text=node_tag(node), fill=BG, font=(MONO, max(6, round(7 * z)), "bold"), tags=tag)
            text_x = cx + r + 6 * z
            chars = max(6, int((x1 - text_x) / (small * 0.75)))
            c.create_text(text_x, y * z - (8 * z if z >= 0.6 else 0), text=_cut(node.get("label", ""), chars), fill=FG, anchor="w",
                          font=(TEXT, big, "bold"), tags=tag)
            if z >= 0.6:
                c.create_text(text_x, y * z + 9 * z, text=_cut(node.get("detail", ""), chars), fill=DIM, anchor="w",
                              font=(MONO, small), tags=tag)

    def _press(self, event: tk.Event) -> None:
        self._pressed = (event.x, event.y)
        self.canvas.scan_mark(event.x, event.y)

    def _release(self, event: tk.Event) -> None:
        if abs(event.x - self._pressed[0]) > 4 or abs(event.y - self._pressed[1]) > 4 or not self.topo:
            return
        for item in self.canvas.find_overlapping(self.canvas.canvasx(event.x), self.canvas.canvasy(event.y),
                                                 self.canvas.canvasx(event.x), self.canvas.canvasy(event.y)):
            for tag in self.canvas.gettags(item):
                if tag.startswith("node:"):
                    self._show_card(tag[5:], self.canvas.canvasx(event.x), self.canvas.canvasy(event.y))
                    return
        self._hide_card()

    def _show_card(self, node_id: str, x: float, y: float) -> None:
        self._hide_card()
        node = next((n for n in self.topo.get("nodes", []) if n["id"] == node_id), None)
        if not node:
            return
        lines = [node.get("label", "")] + [part for part in node.get("detail", "").split(" · ") if part]
        address = node.get("label", "") if node.get("kind") == "host" else node.get("detail", "").split(" · ")[0]
        ports = self.ports.get(address)
        if ports:
            lines.append(tr("Open: ", "Abiertos: ") + ", ".join(ports[:8]) + (" ..." if len(ports) > 8 else ""))
        _card(self.canvas, x + 14, y + 14, lines, node_color(node), self.card)

    def _hide_card(self) -> None:
        for item in self.card:
            self.canvas.delete(item)
        self.card = []

    def _empty(self) -> None:
        self.canvas.delete("all")
        self.card = []
        self.canvas.create_text(max(self.canvas.winfo_width(), 400) / 2, max(self.canvas.winfo_height(), 300) / 2,
                                text=tr("The topology shows up here when you run 'Full network map'.\n"
                                        "Or pick an earlier one in History.",
                                        "Aquí aparece la topología cuando ejecutas 'Mapa completo de la red'.\n"
                                        "O elige una anterior en Historial."),
                                fill=DIM, font=(TEXT, 12), justify="center")

    def export_png(self, path: Path) -> bool:
        """Save what the tab shows as a PNG (needs Pillow)."""
        try:
            from PIL import ImageGrab
        except ImportError:
            return False
        self.canvas.update()
        x, y = self.canvas.winfo_rootx(), self.canvas.winfo_rooty()
        ImageGrab.grab(bbox=(x, y, x + self.canvas.winfo_width(), y + self.canvas.winfo_height()),
                       all_screens=True).save(path)
        return True


def _cut(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:max(1, limit - 1)] + "…"


def _card(canvas: tk.Canvas, x: float, y: float, lines: list[str], color: str, items: list[int]) -> None:
    font = (MONO, 9)
    texts = [canvas.create_text(x + 10, y + 8 + i * 17, text=line, fill=FG if i else color, anchor="nw",
                                font=(MONO, 9, "bold") if i == 0 else font) for i, line in enumerate(lines)]
    x0, y0, x1, y1 = canvas.bbox(*texts)
    view_right = canvas.canvasx(canvas.winfo_width()) - 6
    view_bottom = canvas.canvasy(canvas.winfo_height()) - 6
    dx = min(0, view_right - (x1 + 10))
    dy = min(0, view_bottom - (y1 + 8))
    for item in texts:
        canvas.move(item, dx, dy)
    box = canvas.create_rectangle(x0 - 10 + dx, y0 - 8 + dy, x1 + 10 + dx, y1 + 8 + dy, fill=PANEL, outline=color)
    canvas.tag_raise(box)
    for item in texts:
        canvas.tag_raise(item)
    items.extend([box, *texts])


# --- World map ----------------------------------------------------------------------

TILE_URL = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}"
TILE_DIR = Path.home() / ".networkgrafo" / "tiles"
TILE, MIN_ZOOM, MAX_ZOOM = 256, 1, 10
GEO_COLORS = {"me": ACCENT, "exit": "#b388ff", "target": CYAN, "hop": YELLOW}


def world_px(lat: float, lon: float, zoom: int) -> tuple[float, float]:
    """Web Mercator: a latitude/longitude to pixels of the whole world at a zoom level."""
    size = TILE * 2 ** zoom
    lat = max(-85.0, min(85.0, lat))
    s = math.sin(math.radians(lat))
    return (lon + 180) / 360 * size, (0.5 - math.log((1 + s) / (1 - s)) / (4 * math.pi)) * size


def unwrap(points: list[dict], base_lon: float) -> list[dict]:
    """Shift longitudes by 360 so every point is on the short side of the world from base_lon."""
    result = []
    for point in points:
        lon = point["lon"]
        while lon - base_lon > 180:
            lon -= 360
        while base_lon - lon > 180:
            lon += 360
        result.append({**point, "lon": lon})
    return result


def fit_zoom(points: list[tuple[float, float]], width: int, height: int, padding: int = 70) -> int:
    """The closest zoom where every (lat, lon) fits the view."""
    if len(points) < 2:
        return 5
    for zoom in range(MAX_ZOOM, MIN_ZOOM - 1, -1):
        pixels = [world_px(lat, lon, zoom) for lat, lon in points]
        xs, ys = [p[0] for p in pixels], [p[1] for p in pixels]
        if max(xs) - min(xs) <= width - 2 * padding and max(ys) - min(ys) <= height - 2 * padding:
            return min(zoom, 8)
    return MIN_ZOOM


def tint(image):
    """Esri's dark gray tile, recolored to Networkgrafo green."""
    from PIL import ImageOps
    gray = ImageOps.grayscale(image).point(lambda v: max(0, min(255, (v - 22) * 4)))
    return ImageOps.colorize(gray, black="#040b07", mid="#0f3322", white="#3dd68c")


class GeoView:
    """The world map tab."""

    def __init__(self, parent: tk.Widget) -> None:
        self.canvas = tk.Canvas(parent, bg=CANVAS_BG, highlightthickness=1, highlightbackground="#123d28")
        self.points: list[dict] = []
        self.zoom, self.center = 2, (512.0, 512.0)
        self.images: dict[tuple[int, int, int], object] = {}
        self.wanted: set[tuple[int, int, int]] = set()
        self.loaded: queue.Queue = queue.Queue()
        self.card: list[int] = []
        self.offline = False
        self._fetching: set[tuple[int, int, int]] = set()
        self._drag = (0, 0)
        self._start = (0, 0)
        self._moved = False
        self.canvas.bind("<ButtonPress-1>", self._press)
        self.canvas.bind("<B1-Motion>", self._motion)
        self.canvas.bind("<ButtonRelease-1>", self._release)
        self.canvas.bind("<MouseWheel>", lambda e: self.zoom_by(1 if e.delta > 0 else -1))
        self.canvas.bind("<Button-4>", lambda e: self.zoom_by(1))
        self.canvas.bind("<Button-5>", lambda e: self.zoom_by(-1))
        self.canvas.bind("<Configure>", lambda e: self.draw())
        self.canvas.after(150, self._poll)

    def load(self, geo_file: Path | None) -> bool:
        self.points = []
        if geo_file and geo_file.is_file():
            try:
                data = json.loads(geo_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            everyone = ([data["me"]] if data.get("me") else []) + ([data["exit"]] if data.get("exit") else []) +                 data.get("places", []) + data.get("route", [])
            located = [p for p in everyone if p.get("found") and p.get("lat") is not None and p.get("lon") is not None]
            if located:
                self.points = unwrap(located, located[0]["lon"])
        self.fit()
        return bool(self.points)

    def fit(self) -> None:
        width, height = max(self.canvas.winfo_width(), 300), max(self.canvas.winfo_height(), 300)
        if not self.points:
            self.zoom, self.center = 1, (TILE, TILE)
            self.draw()
            return
        coords = [(p["lat"], p["lon"]) for p in self.points]
        self.zoom = fit_zoom(coords, width, height)
        pixels = [world_px(lat, lon, self.zoom) for lat, lon in coords]
        xs, ys = [p[0] for p in pixels], [p[1] for p in pixels]
        self.center = ((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2)
        self.draw()

    def zoom_by(self, step: int) -> None:
        zoom = max(MIN_ZOOM, min(MAX_ZOOM, self.zoom + step))
        if zoom != self.zoom:
            factor = 2 ** (zoom - self.zoom)
            self.center = (self.center[0] * factor, self.center[1] * factor)
            self.zoom = zoom
            self.draw()

    # drawing

    def _origin(self) -> tuple[float, float]:
        return self.center[0] - self.canvas.winfo_width() / 2, self.center[1] - self.canvas.winfo_height() / 2

    def draw(self) -> None:
        c = self.canvas
        c.delete("all")
        self.card = []
        width, height = c.winfo_width(), c.winfo_height()
        if width < 10:
            return
        if not self.points:
            # nothing to show until 'Where is it?' runs or you pick one from the history
            c.create_text(width / 2, height / 2,
                          text=tr("The world map shows up here when you run 'Where is it?'.\n"
                                  "Or pick an earlier one in History.",
                                  "Aquí aparece el mapa mundial cuando ejecutas '¿Dónde está?'.\n"
                                  "O elige uno anterior en Historial."),
                          fill=DIM, font=(TEXT, 12), justify="center")
            return
        ox, oy = self._origin()
        n = 2 ** self.zoom
        world = TILE * n
        self._grid(ox, oy, width, height, world)
        self.wanted = set()
        for tx in range(math.floor(ox / TILE), math.floor((ox + width) / TILE) + 1):
            for ty in range(max(0, math.floor(oy / TILE)), min(n, math.floor((oy + height) / TILE) + 1)):
                key = (self.zoom, tx % n, ty)
                self.wanted.add(key)
                if key in self.images:
                    c.create_image(tx * TILE - ox, ty * TILE - oy, image=self.images[key], anchor="nw",
                                   tags=("map", f"tile:{tx}:{ty}"))
                else:
                    self._fetch(key)
        self._markers(ox, oy)
        self._overlay(width, height)

    def _grid(self, ox: float, oy: float, width: int, height: int, world: float) -> None:
        for lon in range(-540, 541, 30):
            x = (lon + 180) / 360 * world - ox
            if 0 <= x <= width:
                self.canvas.create_line(x, 0, x, height, fill="#143014", tags="map")
        for lat in range(-60, 61, 30):
            _, y = world_px(lat, 0, self.zoom)
            if 0 <= y - oy <= height:
                self.canvas.create_line(0, y - oy, width, y - oy, fill="#1f5a1f" if lat == 0 else "#143014",
                                        tags="map")

    def _markers(self, ox: float, oy: float) -> None:
        c = self.canvas
        if not self.points:
            return
        pixels = [world_px(p["lat"], p["lon"], self.zoom) for p in self.points]
        me = next((px for p, px in zip(self.points, pixels) if p.get("role") == "me"), None)
        route = [px for p, px in zip(self.points, pixels) if p.get("role") == "hop"]
        if me:
            for p, (x, y) in zip(self.points, pixels):
                if p.get("role") == "exit":
                    c.create_line(me[0] - ox, me[1] - oy, x - ox, y - oy, fill=GEO_COLORS["exit"], width=2,
                                  dash=(2, 6), tags="map")
                if p.get("role") == "target":
                    c.create_line(me[0] - ox, me[1] - oy, x - ox, y - oy, fill=CYAN, width=1, tags="map")
            if route:
                line = [me] + route
                flat = [v for x, y in line for v in (x - ox, y - oy)]
                c.create_line(*flat, fill=YELLOW, width=2, dash=(6, 5), tags="map")
        for index, (p, (x, y)) in enumerate(zip(self.points, pixels)):
            role = p.get("role", "target")
            color = GEO_COLORS.get(role, CYAN)
            tag = ("map", f"point:{index}")
            r = 8 if role == "me" else 6
            if role == "me":
                c.create_oval(x - ox - 16, y - oy - 16, x - ox + 16, y - oy + 16, outline=color, tags=tag)
            c.create_oval(x - ox - r, y - oy - r, x - ox + r, y - oy + r, fill=color, outline=BG, width=2, tags=tag)

    def _overlay(self, width: int, height: int) -> None:
        c = self.canvas
        names = [("me", tr("You", "Tú")), ("exit", tr("Internet exit", "Salida a internet")),
                 ("target", tr("Target", "Objetivo")), ("hop", tr("Hop", "Salto"))]
        if not any(p.get("role") == "exit" for p in self.points):
            names.pop(1)
        left, top, x = 12, height - 36, 12
        box = c.create_rectangle(left, top, left + 10, top + 24, fill=PANEL, outline="#123d28")
        for key, name in names:
            c.create_oval(x + 4, top + 7, x + 14, top + 17, fill=GEO_COLORS[key], outline="")
            label = c.create_text(x + 20, top + 12, text=name, fill=FG, anchor="w", font=(TEXT, 9))
            x = c.bbox(label)[2] + 14
        c.coords(box, left, top, x, top + 24)
        credit = tr("no internet: world grid", "sin internet: retícula") if self.offline else "Tiles © Esri"
        c.create_text(width - 8, height - 8, text=credit, fill=DIM, anchor="se", font=(TEXT, 8))

    # tiles

    def _fetch(self, key: tuple[int, int, int]) -> None:
        if key in self._fetching:
            return
        self._fetching.add(key)
        threading.Thread(target=self._download, args=(key,), daemon=True).start()

    def _download(self, key: tuple[int, int, int]) -> None:
        zoom, x, y = key
        path = TILE_DIR / str(zoom) / str(x) / f"{y}.png"
        try:
            from PIL import Image
            if path.is_file():
                image = Image.open(path)
                image.load()
            else:
                request = urllib.request.Request(TILE_URL.format(z=zoom, x=x, y=y),
                                                 headers={"User-Agent": "networkgrafo"})
                with urllib.request.urlopen(request, timeout=15) as response:
                    image = tint(Image.open(io.BytesIO(response.read())).convert("RGB"))
                path.parent.mkdir(parents=True, exist_ok=True)
                image.save(path)
            self.loaded.put((key, image))
        except Exception:  # no internet, no Pillow or a broken tile: the grid stays
            self.loaded.put((key, None))

    def _poll(self) -> None:
        changed = False
        try:
            while True:
                key, image = self.loaded.get_nowait()
                self._fetching.discard(key)
                if image is None:
                    self.offline = True
                    continue
                from PIL import ImageTk
                self.images[key] = ImageTk.PhotoImage(image)
                self.offline = False
                changed = changed or key in self.wanted
        except queue.Empty:
            pass
        except tk.TclError:
            return
        if changed and not self._moved:
            self.draw()
        try:
            self.canvas.after(150, self._poll)
        except tk.TclError:
            pass

    # mouse

    def _press(self, event: tk.Event) -> None:
        self._drag, self._moved = (event.x, event.y), False
        self._start = (event.x, event.y)

    def _motion(self, event: tk.Event) -> None:
        dx, dy = event.x - self._drag[0], event.y - self._drag[1]
        if abs(event.x - self._start[0]) + abs(event.y - self._start[1]) > 4:
            self._moved = True
        self.canvas.move("map", dx, dy)
        self._drag = (event.x, event.y)
        self.center = (self.center[0] - dx, self.center[1] - dy)

    def _release(self, event: tk.Event) -> None:
        if self._moved:
            self._moved = False
            self.draw()
            return
        for item in self.canvas.find_overlapping(event.x - 2, event.y - 2, event.x + 2, event.y + 2):
            for tag in self.canvas.gettags(item):
                if tag.startswith("point:"):
                    self._show_card(int(tag[6:]), event.x, event.y)
                    return
        for item in self.card:
            self.canvas.delete(item)
        self.card = []

    def _show_card(self, index: int, x: float, y: float) -> None:
        for item in self.card:
            self.canvas.delete(item)
        self.card = []
        p = self.points[index]
        role = {"me": tr("You", "Tú"), "exit": tr("Internet exit", "Salida a internet"),
                "target": tr("Target", "Objetivo"), "hop": tr("Hop", "Salto")}.get(
            p.get("role", ""), "")
        where = ", ".join(part for part in (p.get("city"), p.get("region"), p.get("country")) if part)
        lines = [f"{role} · {p.get('ip', '')}"]
        if p.get("label"):
            lines.append(p["label"])
        lines += [where or "?", " · ".join(part for part in (p.get("isp") or p.get("org"), p.get("asn")) if part)]
        source = p.get("source", "")
        if source == "settings":
            lines.append(tr("your saved location", "tu ubicación guardada"))
        elif source.startswith("device:"):
            lines.append(tr("device location ±{a}", "ubicación del equipo ±{a}", a=source[7:]))
        elif p.get("sources", 0) > 1:
            lines.append(tr("{a}/{s} databases agree", "{a}/{s} bases coinciden", a=p.get("agree"), s=p["sources"]))
            lines += [tr("others: {o}", "otras: {o}", o=o) for o in p.get("others", [])[:2]]
        if p.get("role") == "exit":
            lines.append(tr("your traffic leaves to the internet here", "aquí sale tu tráfico a internet"))
        me = next((q for q in self.points if q.get("role") == "me"), None)
        if me and p is not me:
            from networkgrafo.recon.geo import Place, distance_km
            km = distance_km(Place("", lat=me["lat"], lon=me["lon"]), Place("", lat=p["lat"], lon=p["lon"]))
            if km is not None:
                lines.append(tr("{km:,.0f} km from you", "a {km:,.0f} km de ti", km=km))
        if p.get("anycast"):
            lines.append(tr("! anycast: answered in {ms:g} ms", "! anycast: respondió en {ms:g} ms",
                            ms=p.get("rtt_ms") or 0))
        _card(self.canvas, x + 12, y + 12, [line for line in lines if line], GEO_COLORS.get(p.get("role"), CYAN),
              self.card)
