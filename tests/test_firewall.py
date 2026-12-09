from networkografo.recon.firewall import assess
from networkografo.recon.trace import TraceHop, build_result


def port(number, state, reason="", ttl=None, reason_ip=""):
    return {"port": number, "state": state, "reason": reason, "reason_ttl": ttl, "reason_ip": reason_ip}


def test_no_firewall_when_closed_ports_reset():
    host = {"ports": [port(22, "open", "syn-ack", 64), port(23, "closed", "conn-refused", 64)]}
    report = assess("10.0.0.5", host)
    assert report.verdict == "none"


def test_some_ports_dropped_is_likely():
    host = {"ports": [port(22, "open", "syn-ack", 64)],
            "extraports": [{"state": "filtered", "count": 20, "reasons": {"no-responses": 20}}]}
    report = assess("10.0.0.5", host)
    assert report.verdict == "likely"
    assert report.states == {"open": 1, "filtered": 20}


def test_reject_from_another_device_is_strong_and_located():
    host = {"ports": [port(23, "filtered", "admin-prohibited", 254, "10.0.0.1"), port(22, "open", "syn-ack", 63)]}
    report = assess("10.0.0.5", host)
    assert report.verdict == "strong"
    assert report.location == "at 10.0.0.1"


def test_different_ttls_mean_another_device_answers():
    host = {"ports": [port(22, "open", "syn-ack", 64), port(23, "closed", "reset", 255)]}
    report = assess("10.0.0.5", host)
    assert report.verdict == "likely"
    assert any("different TTLs" in s.text for s in report.signals)


def test_all_ack_dropped_is_strong():
    host = {"ports": [port(80, "open", "syn-ack", 50)],
            "extraports": [{"state": "filtered", "count": 22, "reasons": {}}]}
    ack = {"extraports": [{"state": "filtered", "count": 23, "reasons": {}}]}
    assert assess("10.0.0.5", host, ack).verdict == "strong"


def test_route_stop_gives_location():
    route = build_result("10.0.9.9", "system", [TraceHop(1, "10.0.0.1", 1.0), TraceHop(2, None)])
    report = assess("10.0.9.9", None, None, route)
    assert report.location.startswith("between 10.0.0.1 (hop 1)")


def test_outbound_firewall_warning_for_internet_targets():
    route = build_result("45.33.32.156", "nmap", [TraceHop(1, "10.39.4.1", 5.0), TraceHop(19, "45.33.32.156", 86.0)])
    host = {"ports": [port(80, "open", "syn-ack", 50)],
            "extraports": [{"state": "filtered", "count": 20, "reasons": {}}]}
    report = assess("45.33.32.156", host, None, route)
    assert any("outbound firewall" in s.text for s in report.signals)
