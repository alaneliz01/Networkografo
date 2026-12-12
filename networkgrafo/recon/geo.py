"""Where is this IP? Approximate location of public IPs, and the map that shows them.

- Free, no key: four location databases are asked at once (ipwho.is, ip-api.com, ipinfo.io,
  ipapi.co) and they vote: the answer is the city most of them agree on, with how many agree.
- Where *you* are: your saved location (nwg settings --my-location), else the device location
  (Windows, if allowed), else your public IP. Your public IP is where your traffic *leaves* to the
  internet: in an office or with a VPN that can be another city, so it is shown apart.
- Only public IPs: private addresses (192.168.x.x, 10.x.x.x...) are not on the internet,
  so they are "where you are".
- Passive: the service already has the data, nothing is sent to the target.
- Approximate: it is where the provider registered the IP (usually the city of the ISP or the
  datacenter), not a street address. Big services (Google, Cloudflare) answer from many places.
"""

from __future__ import annotations

import html
import json
import platform
import re
import socket
import subprocess
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from networkgrafo.core.i18n import tr
from networkgrafo.recon.shodan import is_public

IPWHO_URL = "https://ipwho.is/{ip}"
IPAPI_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query"
IPINFO_URL = "https://ipinfo.io/{ip}json"
IPAPICO_URL = "https://ipapi.co/{ip}json/"
NOMINATIM_URL = "https://nominatim.openstreetmap.org/search?{query}"
USER_AGENT = "networkgrafo"
SAME_PLACE_KM = 100     # two answers this close count as the same city


class GeoError(Exception):
    """The location services cannot be reached or the IP cannot be located."""


@dataclass
class Place:
    ip: str
    role: str = "target"           # me, target or hop
    found: bool = False
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    isp: str = ""
    org: str = ""
    asn: str = ""
    source: str = ""
    label: str = ""                # hostname the user typed, or "hop 5"
    rtt_ms: float | None = None    # for route hops: how fast it answered
    anycast: bool = False          # answered faster than light could reach its registered place
    agree: int = 0                 # how many location databases agree on this place
    sources: int = 0               # how many answered
    others: list[str] = field(default_factory=list)   # what the ones that disagree say

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def where(self) -> str:
        return ", ".join(part for part in (self.city, self.region, self.country) if part) or "?"

    @property
    def flag(self) -> str:
        code = self.country_code.upper()
        if len(code) != 2 or not code.isalpha():
            return ""
        return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in code)


@dataclass
class GeoMap:
    me: Place | None
    places: list[Place] = field(default_factory=list)
    route: list[Place] = field(default_factory=list)
    route_target: str = ""
    exit: Place | None = None      # where your public IP is, when it is far from you

    def to_dict(self) -> dict:
        return {"me": self.me.to_dict() if self.me else None, "exit": self.exit.to_dict() if self.exit else None,
                "places": [p.to_dict() for p in self.places], "route": [p.to_dict() for p in self.route],
                "route_target": self.route_target}

    def located(self) -> list[Place]:
        everyone = ([self.me] if self.me else []) + ([self.exit] if self.exit else []) + self.places + self.route
        return [p for p in everyone if p.found and p.lat is not None and p.lon is not None]


def resolve(target: str) -> str:
    """An IP from an IP or a hostname (one DNS question, nothing sent to the target)."""
    try:
        return socket.gethostbyname(target)
    except (socket.gaierror, UnicodeError) as error:
        raise GeoError(tr("Could not resolve {t}.", "No se pudo resolver {t}.", t=target)) from error


def _get(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def _from_ipwho(data: dict, ip: str) -> Place | None:
    if not data.get("success"):
        return None
    connection = data.get("connection") or {}
    return Place(ip=data.get("ip") or ip, found=True, country=data.get("country", ""),
                 country_code=data.get("country_code", ""), region=data.get("region", ""), city=data.get("city", ""),
                 lat=data.get("latitude"), lon=data.get("longitude"), isp=connection.get("isp", ""),
                 org=connection.get("org", ""), asn=f"AS{connection['asn']}" if connection.get("asn") else "",
                 source="ipwho.is")


def _from_ipapi(data: dict, ip: str) -> Place | None:
    if data.get("status") != "success":
        return None
    return Place(ip=data.get("query") or ip, found=True, country=data.get("country", ""),
                 country_code=data.get("countryCode", ""), region=data.get("regionName", ""),
                 city=data.get("city", ""), lat=data.get("lat"), lon=data.get("lon"), isp=data.get("isp", ""),
                 org=data.get("org", ""), asn=(data.get("as") or "").split(" ")[0], source="ip-api.com")


def _from_ipinfo(data: dict, ip: str) -> Place | None:
    if not data.get("loc") or data.get("bogon"):
        return None
    lat, _, lon = data["loc"].partition(",")
    org = data.get("org", "")
    asn, _, name = org.partition(" ") if org.startswith("AS") else ("", "", org)
    return Place(ip=data.get("ip") or ip, found=True, country=data.get("country", ""),
                 country_code=data.get("country", ""), region=data.get("region", ""), city=data.get("city", ""),
                 lat=float(lat), lon=float(lon), isp=name, org=name, asn=asn, source="ipinfo.io")


def _from_ipapico(data: dict, ip: str) -> Place | None:
    if data.get("error") or data.get("latitude") is None:
        return None
    return Place(ip=data.get("ip") or ip, found=True, country=data.get("country_name", ""),
                 country_code=data.get("country_code", ""), region=data.get("region", ""), city=data.get("city", ""),
                 lat=data.get("latitude"), lon=data.get("longitude"), isp=data.get("org", ""), org=data.get("org", ""),
                 asn=data.get("asn", ""), source="ipapi.co")


PROVIDERS = (
    (lambda ip: IPWHO_URL.format(ip=ip), _from_ipwho),
    (lambda ip: IPAPI_URL.format(ip=ip), _from_ipapi),
    (lambda ip: IPINFO_URL.format(ip=f"{ip}/" if ip else ""), _from_ipinfo),
    (lambda ip: IPAPICO_URL.format(ip=f"{ip}/" if ip else ""), _from_ipapico),
)


def _ask(provider, ip: str, timeout: float) -> Place | None | Exception:
    url, parse = provider
    try:
        return parse(_get(url(ip), timeout), ip)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError, KeyError) as error:
        return error


def vote(answers: list[Place]) -> Place:
    """The place most databases agree on (within SAME_PLACE_KM), with agree/sources/others filled in."""
    groups = [[b for b in answers if (distance_km(a, b) or 0) <= SAME_PLACE_KM] for a in answers]
    best = max(groups, key=len)          # ties: the first provider wins
    winner = Place(**{**best[0].to_dict()})
    for other in best[1:]:              # fill gaps (city, ISP...) from those that agree
        for name in ("city", "region", "country", "country_code", "isp", "org", "asn"):
            if not getattr(winner, name):
                setattr(winner, name, getattr(other, name))
    winner.agree, winner.sources = len(best), len(answers)
    winner.others = sorted({p.where for p in answers if p not in best})
    winner.source = ", ".join(p.source for p in best)
    return winner


def locate(ip: str = "", role: str = "target", timeout: float = 10) -> Place:
    """Where an IP is, voted by several databases. With no IP, where your public IP is."""
    if ip and not is_public(ip):
        return Place(ip=ip, role=role)
    with ThreadPoolExecutor(len(PROVIDERS)) as pool:
        results = list(pool.map(lambda provider: _ask(provider, ip, timeout), PROVIDERS))
    answers = [r for r in results if isinstance(r, Place) and r.lat is not None and r.lon is not None]
    if not answers:
        if all(isinstance(r, Exception) for r in results):
            raise GeoError(tr("Could not reach the location services. Check your internet connection or proxy.",
                              "No se pudo conectar con los servicios de ubicación. Revisa tu internet o tu proxy."))
        return Place(ip=ip, role=role)
    place = vote(answers)
    place.role = role
    if not place.ip and ip:
        place.ip = ip
    return place


def device_location(timeout: int = 8) -> tuple[float, float, float] | None:
    """(lat, lon, accuracy in m) from the operating system (Windows location service), if it is allowed."""
    if platform.system() != "Windows":
        return None
    script = (
        "Add-Type -AssemblyName System.Device;"
        "$w = New-Object System.Device.Location.GeoCoordinateWatcher;"
        f"[void]$w.TryStart($false, [TimeSpan]::FromSeconds({timeout}));"
        "$l = $w.Position.Location;"
        "if ($w.Permission -eq 'Granted' -and -not $l.IsUnknown) {"
        "  '{0},{1},{2}' -f $l.Latitude.ToString([cultureinfo]::InvariantCulture),"
        "  $l.Longitude.ToString([cultureinfo]::InvariantCulture), [int]$l.HorizontalAccuracy };"
        "$w.Stop()")
    try:
        output = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                                capture_output=True, text=True, timeout=timeout + 10,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.strip()
        lat, lon, accuracy = (float(v) for v in output.splitlines()[-1].split(","))
        return lat, lon, accuracy
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None


COORDINATES = re.compile(r"^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$")


def geocode(query: str, timeout: float = 15) -> dict:
    """A place name (or "lat,lon") to {name, city, region, country, country_code, lat, lon}.

    Names are looked up once in OpenStreetMap (Nominatim); coordinates are not sent anywhere.
    """
    match = COORDINATES.match(query)
    if match:
        lat, lon = float(match.group(1)), float(match.group(2))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise GeoError(tr("Those are not valid coordinates.", "Esas no son coordenadas válidas."))
        name = f"{lat:.2f}, {lon:.2f}"
        return {"name": name, "city": name, "region": "", "country": "", "country_code": "", "lat": lat, "lon": lon}
    url = NOMINATIM_URL.format(query=urllib.parse.urlencode({"q": query, "format": "jsonv2", "limit": 1,
                                                             "addressdetails": 1}))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Language": "es,en"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            results = json.load(response)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
        raise GeoError(tr("Could not look up that place. Try coordinates: 20.67,-103.35",
                          "No se pudo buscar ese lugar. Prueba con coordenadas: 20.67,-103.35")) from error
    if not results:
        raise GeoError(tr("Place not found: {q}", "No encontré ese lugar: {q}", q=query))
    found = results[0]
    address = found.get("address", {})
    city = (address.get("city") or address.get("town") or address.get("village") or address.get("municipality")
            or found.get("name", ""))
    return {"name": query.strip(), "city": city, "region": address.get("state", ""),
            "country": address.get("country", ""), "country_code": (address.get("country_code") or "").upper(),
            "lat": float(found["lat"]), "lon": float(found["lon"])}


def place_from_saved(saved: dict, ip: str, source: str) -> Place:
    return Place(ip=ip, role="me", found=True, country=saved.get("country", ""),
                 country_code=saved.get("country_code", ""), region=saved.get("region", ""),
                 city=saved.get("city") or saved.get("name", ""), lat=saved["lat"], lon=saved["lon"], source=source)


def latest_route(output_dir: Path) -> tuple[str, list[dict]] | None:
    """(target, hops) of the most recent saved trace, if there is one."""
    if not output_dir.is_dir():
        return None
    for path in sorted(output_dir.glob("trace-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("hops"), list):
            return str(data.get("target", "")), data["hops"]
    return None


def distance_km(a: Place, b: Place) -> float | None:
    """Straight-line distance (great circle) between two located places."""
    from math import asin, cos, radians, sin, sqrt
    if None in (a.lat, a.lon, b.lat, b.lon):
        return None
    lat1, lon1, lat2, lon2 = map(radians, (a.lat, a.lon, b.lat, b.lon))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(h))


FIBER_KM_PER_MS = 100   # light in fiber ~200 km/ms, and a round trip goes there and back


def impossible_distance(me: Place, hop: Place, rtt_ms: float | None) -> float | None:
    """The km a reply could not have traveled in rtt_ms, or None if it is plausible.

    If a hop answers faster than light could reach its registered location, the IP is anycast
    (or a CDN): the server that answered is much closer than its registry says.
    """
    km = distance_km(me, hop)
    if km is None or rtt_ms is None or rtt_ms <= 0:
        return None
    reachable = rtt_ms * FIBER_KM_PER_MS
    return km if km > reachable * 1.5 and km - reachable > 500 else None


COLORS = {"me": "#39ff14", "exit": "#b388ff", "target": "#00e5ff", "hop": "#ffd166"}


def render_html(geo: GeoMap, title: str) -> str:
    """A dark world map (Leaflet + OpenStreetMap/CARTO tiles) with you, your targets and the route."""
    points = []
    for place in geo.located():
        points.append({"lat": place.lat, "lon": place.lon, "role": place.role, "color": COLORS[place.role],
                       "ip": place.ip, "label": place.label, "where": place.where, "flag": place.flag,
                       "isp": place.isp or place.org, "asn": place.asn,
                       "note": tr("anycast/CDN: the server that answered is closer than this",
                                  "anycast/CDN: el servidor que respondió está más cerca") if place.anycast else ""})
    route = [[p.lat, p.lon] for p in ([geo.me] if geo.me else []) + geo.route
             if p.found and p.lat is not None and p.lon is not None]
    names = {"me": tr("You", "Tú"), "exit": tr("Your internet exit", "Tu salida a internet"),
             "target": tr("Target", "Objetivo"), "hop": tr("Hop", "Salto")}
    rows = "".join(
        f"<tr><td><span class='dot' style='background:{COLORS[p.role]}'></span>{html.escape(names[p.role])}</td>"
        f"<td>{html.escape(p.ip)}{' (' + html.escape(p.label) + ')' if p.label else ''}</td>"
        f"<td>{p.flag} {html.escape(p.where) if p.found else html.escape(tr('private / unknown', 'privada / desconocida'))}</td>"
        f"<td>{html.escape(p.isp or p.org or '-')}</td><td>{html.escape(p.asn or '-')}</td></tr>"
        for p in ([geo.me] if geo.me else []) + ([geo.exit] if geo.exit else []) + geo.places + geo.route)
    head = (tr("Role", "Rol"), "IP", tr("Location", "Ubicación"), tr("Provider", "Proveedor"), "ASN")
    header = "".join(f"<th>{h}</th>" for h in head)
    note = tr("Approximate location: where the provider registered each IP (city of the ISP or datacenter), "
              "not a street address.",
              "Ubicación aproximada: donde el proveedor registró cada IP (ciudad del ISP o del centro de datos), "
              "no una dirección exacta.")
    legend = "".join(f"<span><span class='dot' style='background:{COLORS[k]}'></span>{names[k]}</span>"
                     for k in ("me", "exit", "target", "hop") if k != "exit" or geo.exit)
    data = json.dumps({"points": points, "route": route, "names": names})
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
 body {{ margin:0; background:#0a0f0a; color:#c8facc; font-family:Consolas,monospace; }}
 header {{ padding:14px 20px; border-bottom:1px solid #1f3b1f; display:flex; justify-content:space-between;
          align-items:center; flex-wrap:wrap; gap:10px; }}
 h1 {{ margin:0; font-size:20px; color:#39ff14; letter-spacing:2px; }}
 .legend span {{ margin-left:14px; }}
 .dot {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:6px; }}
 #map {{ height:62vh; border-bottom:1px solid #1f3b1f; }}
 table {{ width:100%; border-collapse:collapse; font-size:14px; }}
 th, td {{ padding:8px 14px; border-bottom:1px solid #1f3b1f; text-align:left; }}
 th {{ color:#39ff14; }}
 p {{ padding:0 20px; color:#7a9a7a; font-size:13px; }}
 .leaflet-popup-content-wrapper, .leaflet-popup-tip {{ background:#0f1a0f; color:#c8facc; }}
 .pulse {{ animation:pulse 1.6s infinite; }}
 @keyframes pulse {{ 0% {{ stroke-opacity:.9 }} 70% {{ stroke-opacity:.1 }} 100% {{ stroke-opacity:.9 }} }}
</style></head><body>
<header><h1>🌍 {html.escape(title)}</h1><div class="legend">{legend}</div></header>
<div id="map"></div>
<table><tr>{header}</tr>{rows}</table>
<p>{html.escape(note)}</p>
<script>
const DATA = {data};
function offlineMap() {{
  // No internet (isolated lab): a plain world grid with the same points and route.
  const W = 1000, H = 500, x = lon => (lon + 180) / 360 * W, y = lat => (90 - lat) / 180 * H;
  let svg = `<svg viewBox="0 0 ${{W}} ${{H}}" style="width:100%;height:100%;background:#050a05">`;
  for (let lon = -180; lon <= 180; lon += 30) svg += `<line x1="${{x(lon)}}" y1="0" x2="${{x(lon)}}" y2="${{H}}" stroke="#143014"/>`;
  for (let lat = -60; lat <= 60; lat += 30) svg += `<line x1="0" y1="${{y(lat)}}" x2="${{W}}" y2="${{y(lat)}}" stroke="${{lat ? '#143014' : '#1f5a1f'}}"/>`;
  if (DATA.route.length > 1) svg += `<polyline fill="none" stroke="#ffd166" stroke-dasharray="6 6" points="${{DATA.route.map(p => x(p[1]) + ',' + y(p[0])).join(' ')}}"/>`;
  const me = DATA.points.find(p => p.role === 'me');
  DATA.points.forEach(p => {{
    if (me && p.role === 'target') svg += `<line x1="${{x(me.lon)}}" y1="${{y(me.lat)}}" x2="${{x(p.lon)}}" y2="${{y(p.lat)}}" stroke="#00e5ff" stroke-opacity=".5"/>`;
  }});
  DATA.points.forEach(p => {{
    svg += `<circle cx="${{x(p.lon)}}" cy="${{y(p.lat)}}" r="${{p.role === 'me' ? 7 : 5}}" fill="${{p.color}}"><title>${{p.ip}} · ${{p.where}}</title></circle>`;
    svg += `<text x="${{x(p.lon) + 9}}" y="${{y(p.lat) + 4}}" fill="${{p.color}}" font-size="12" font-family="Consolas">${{p.ip}}</text>`;
  }});
  document.getElementById('map').innerHTML = svg + '</svg>';
}}
if (typeof L === 'undefined') offlineMap(); else {{
const map = L.map('map', {{worldCopyJump:true}}).setView([20, 0], 2);
L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{{z}}/{{y}}/{{x}}', {{
  attribution: 'Tiles &copy; Esri &mdash; Esri, HERE, Garmin, &copy; OpenStreetMap', maxZoom: 16 }}).addTo(map);
const bounds = [];
DATA.points.forEach(p => {{
  const radius = p.role === 'me' ? 11 : (p.role === 'hop' ? 6 : 9);
  const marker = L.circleMarker([p.lat, p.lon], {{radius, color:p.color, fillColor:p.color, fillOpacity:.75,
    weight:2, className: p.role === 'me' ? 'pulse' : ''}}).addTo(map);
  marker.bindPopup(`<b>${{DATA.names[p.role]}}</b><br>${{p.ip}}${{p.label ? ' (' + p.label + ')' : ''}}<br>` +
    `${{p.flag}} ${{p.where}}<br>${{p.isp || ''}} ${{p.asn || ''}}` +
    (p.note ? `<br><span style="color:#ffd166">⚠ ${{p.note}}</span>` : ''));
  bounds.push([p.lat, p.lon]);
}});
if (DATA.route.length > 1) L.polyline(DATA.route, {{color:'#ffd166', weight:2, dashArray:'6 6'}}).addTo(map);
const me = DATA.points.find(p => p.role === 'me');
const exit = DATA.points.find(p => p.role === 'exit');
if (me && exit) L.polyline([[me.lat, me.lon], [exit.lat, exit.lon]], {{color:'#b388ff', weight:2, dashArray:'2 6'}}).addTo(map);
if (me) DATA.points.filter(p => p.role === 'target').forEach(p =>
  L.polyline([[me.lat, me.lon], [p.lat, p.lon]], {{color:'#00e5ff', weight:1, opacity:.5}}).addTo(map));
if (bounds.length > 1) map.fitBounds(bounds, {{padding:[40, 40], maxZoom:8}});
else if (bounds.length === 1) map.setView(bounds[0], 6);
}}
</script></body></html>
"""
