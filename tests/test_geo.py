import json
import random
import urllib.error

import pytest

from networkgrafo.recon import geo
from networkgrafo.ui.gui import build_command, summarize

IPWHO = {"ip": "8.8.8.8", "success": True, "country": "United States", "country_code": "US", "region": "California",
         "city": "San Jose", "latitude": 37.34, "longitude": -121.89,
         "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"}}
IPAPI = {"status": "success", "country": "Mexico", "countryCode": "MX", "regionName": "Ciudad de Mexico",
         "city": "Mexico City", "lat": 19.43, "lon": -99.13, "isp": "Uninet", "org": "Uninet", "as": "AS8151 Uninet",
         "query": "201.0.0.1"}


IPINFO = {"ip": "201.0.0.1", "city": "Ciudad Acuna", "region": "Coahuila", "country": "MX",
          "loc": "29.3232,-100.9522", "org": "AS8151 Uninet"}
IPAPICO = {"ip": "201.0.0.1", "city": "Mexico City", "region": "Mexico City", "country_name": "Mexico",
           "country_code": "MX", "latitude": 19.42, "longitude": -99.12, "org": "Uninet", "asn": "AS8151"}


def fake_providers(answers):
    def fake_get(url, timeout):
        for key, value in answers.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                return value
        raise urllib.error.URLError("unknown")
    return fake_get


def test_locate_with_ipwho(monkeypatch):
    calls = []

    def fake_get(url, timeout):
        calls.append(url)
        if "ipwho.is" in url:
            return IPWHO
        raise urllib.error.URLError("down")

    monkeypatch.setattr(geo, "_get", fake_get)
    place = geo.locate("8.8.8.8")
    assert "https://ipwho.is/8.8.8.8" in calls and len(calls) == 4      # every database is asked
    assert place.found and place.source == "ipwho.is"
    assert place.where == "San Jose, California, United States"
    assert place.asn == "AS15169" and place.flag == "🇺🇸"
    assert (place.agree, place.sources) == (1, 1)


def test_databases_vote(monkeypatch):
    monkeypatch.setattr(geo, "_get", fake_providers({"ipwho.is": urllib.error.URLError("blocked"),
                                                     "ip-api.com": IPAPI, "ipinfo.io": IPINFO, "ipapi.co": IPAPICO}))
    place = geo.locate(role="me")
    assert place.role == "me" and place.city == "Mexico City"
    assert (place.agree, place.sources) == (2, 3)
    assert place.others == ["Ciudad Acuna, Coahuila, MX"]
    assert place.ip == "201.0.0.1" and place.asn == "AS8151"


def test_geocode_coordinates_are_not_sent(monkeypatch):
    monkeypatch.setattr(geo.urllib.request, "urlopen", lambda *a, **k: pytest.fail("must stay offline"))
    found = geo.geocode("25.6866, -100.3161")
    assert (found["lat"], found["lon"]) == (25.6866, -100.3161)
    with pytest.raises(geo.GeoError):
        geo.geocode("95,10")


def test_geocode_a_city(monkeypatch):
    class Answer:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self):
            return json.dumps([{"lat": "25.6802", "lon": "-100.3152", "name": "Monterrey",
                                "address": {"city": "Monterrey", "state": "Nuevo León", "country": "México",
                                            "country_code": "mx"}}]).encode()
    seen = []
    monkeypatch.setattr(geo.urllib.request, "urlopen", lambda request, timeout: seen.append(request.full_url) or Answer())
    found = geo.geocode("Monterrey, Nuevo Leon")
    assert "nominatim.openstreetmap.org" in seen[0]
    assert found["city"] == "Monterrey" and found["region"] == "Nuevo León" and found["country_code"] == "MX"


def test_saved_location_wins(monkeypatch, tmp_path):
    from networkgrafo.core import settings
    from networkgrafo.ui import cli
    file = tmp_path / "settings.json"
    settings.save({"my_location": {"name": "Monterrey", "city": "Monterrey", "region": "Nuevo León",
                                   "country": "México", "country_code": "MX", "lat": 25.68, "lon": -100.31}}, file)
    original = settings.load
    monkeypatch.setattr(settings, "load", lambda path=file: original(path))
    monkeypatch.setattr(cli, "locate", lambda ip="", role="target": geo.Place(
        "201.0.0.1", role, True, "Mexico", "MX", "Mexico City", "Mexico City", 19.42, -99.13, "Uninet",
        agree=3, sources=4))
    me, exit_place = cli._where_am_i()
    assert me.city == "Monterrey" and me.source == "settings" and me.ip == "201.0.0.1"
    assert exit_place.city == "Mexico City" and exit_place.role == "exit"   # 700 km away: shown apart


def test_no_internet_is_an_error(monkeypatch):
    def fake_get(url, timeout):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(geo, "_get", fake_get)
    with pytest.raises(geo.GeoError):
        geo.locate("8.8.8.8")


def test_private_ips_are_not_looked_up(monkeypatch):
    monkeypatch.setattr(geo, "_get", lambda url, timeout: pytest.fail("must not ask the internet"))
    assert geo.locate("192.168.1.10").found is False


def test_distance_and_anycast():
    mexico = geo.Place("201.0.0.1", "me", True, lat=19.43, lon=-99.13)
    brisbane = geo.Place("1.1.1.1", "hop", True, lat=-27.47, lon=153.02)
    monterrey = geo.Place("189.0.0.1", "hop", True, lat=25.67, lon=-100.31)
    assert 12000 < geo.distance_km(mexico, brisbane) < 14000
    assert geo.impossible_distance(mexico, brisbane, 19) is not None     # faster than light: anycast
    assert geo.impossible_distance(mexico, brisbane, 180) is None
    assert geo.impossible_distance(mexico, monterrey, 12) is None        # 700 km in 12 ms is fine


def test_latest_route_and_map(tmp_path):
    (tmp_path / "trace-1.json").write_text(json.dumps({"target": "1.1.1.1", "hops": [
        {"ttl": 1, "address": "10.0.0.1", "rtt_ms": 1, "kind": "private"},
        {"ttl": 7, "address": "1.1.1.1", "rtt_ms": 19, "kind": "public"}]}), encoding="utf-8")
    target, hops = geo.latest_route(tmp_path)
    assert target == "1.1.1.1" and len(hops) == 2

    me = geo.Place("201.0.0.1", "me", True, "Mexico", "MX", city="Mexico City", lat=19.43, lon=-99.13)
    hop = geo.Place("1.1.1.1", "hop", True, "Australia", "AU", city="Brisbane", lat=-27.47, lon=153.02,
                    label="hop 7", anycast=True)
    page = geo.render_html(geo.GeoMap(me, [geo.Place("192.168.1.5")], [hop], "1.1.1.1"), "Where <is> it")
    assert "leaflet" in page and "Where &lt;is&gt; it" in page
    assert "Mexico City" in page and "Brisbane" in page and "anycast" in page
    assert '"route": [[19.43, -99.13], [-27.47, 153.02]]' in page


def test_gui_geo_command_and_tux():
    assert build_command("geo", "", "off", "es", False, False, None)[-1:] == ["geo"]
    assert build_command("geo", "8.8.8.8, scanme.nmap.org", "off", "es", False, False, None)[-3:] == \
        ["geo", "8.8.8.8", "scanme.nmap.org"]
    mood, message = summarize({"geo": {"city": "Mexico City", "country": "Mexico"}}, 0, "es", random.Random(1))
    assert mood == "happy" and "Mexico City" in message
