from networkografo.recon.context import NetworkContext
from networkografo.analysis.roles import identify
from networkografo.reports.topology import NetworkView, build_topology, render_html, render_mermaid
from networkografo.recon.trace import TraceHop, build_result


def host(address, vendor="", os="", os_type="", ports=(), names=()):
    return {"address": address, "state": "up", "vendor": vendor, "os": os, "os_type": os_type,
            "hostnames": list(names), "ports": [{"port": p, "state": "open"} for p in ports]}


def test_roles():
    assert identify(host("1.1.1.1", vendor="Fortinet")).role == "firewall"
    assert identify(host("1.1.1.2", vendor="Cisco Systems", ports=[22, 161])).role == "switch"
    assert identify(host("1.1.1.3", ports=[88, 389, 445])).role == "domain-controller"
    assert identify(host("1.1.1.4", ports=[9100])).role == "printer"
    assert identify(host("1.1.1.5", ports=[554])).role == "camera"
    assert identify(host("1.1.1.6", os="Microsoft Windows 11", ports=[445])).role == "workstation"
    assert identify(host("1.1.1.7", os="Linux 5.x", ports=[22, 80, 3306])).role == "server"
    assert identify(host("1.1.1.8", os_type="firewall", os="pfSense")).role == "firewall"
    assert identify(host("1.1.1.9")).role == "unknown"


def test_gateway_becomes_router():
    role = identify(host("192.168.1.1", ports=[53, 80]), gateway="192.168.1.1")
    assert role.role in ("router", "server")
    assert "default gateway of this network" in role.evidence


CTX = NetworkContext("kali", "Linux", "192.168.1.50", "192.168.1.1", ["192.168.1.1"], "203.0.113.25", "nat", [])


def test_topology_groups_and_hops():
    lan = [host("192.168.1.1", vendor="Fortinet"), host("192.168.1.10", ports=[88, 389, 445], names=["dc01"])]
    route = build_result("10.10.20.5", "system", [
        TraceHop(1, "192.168.1.1", 1.0), TraceHop(2, "10.0.0.1", 2.0),
        TraceHop(3, None), TraceHop(4, None), TraceHop(5, "10.10.20.5", 3.0)])
    remote = [host("10.10.20.5", vendor="Hikvision")]
    topo = build_topology(CTX, [NetworkView("192.168.1.0/24", lan), NetworkView("10.10.20.0/24", remote, route)])

    assert topo.nodes["gw-192.168.1.1"].role == "firewall"
    assert "silent-10.10.20.0/24-3" in topo.nodes
    assert topo.nodes["silent-10.10.20.0/24-3"].label == "Hops 3-4"
    assert topo.nodes["host-192.168.1.10"].role == "domain-controller"
    assert ("hop-10.0.0.1", "silent-10.10.20.0/24-3") in topo.edges


def test_renderers():
    topo = build_topology(CTX, [NetworkView("192.168.1.0/24", [host("192.168.1.10", ports=[9100])])])
    assert "flowchart TD" in render_mermaid(topo)
    page = render_html(topo)
    assert page.startswith("<!DOCTYPE html>") and "192.168.1.10" in page and "<svg" in page
