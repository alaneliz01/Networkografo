from networkografo.recon.trace import TraceHop, build_result, parse_trace_output

TRACERT_ES = """
Traza a la dirección 45.33.32.156 sobre un máximo de 20 saltos:

  1     5 ms     4 ms     5 ms  10.39.4.1
  2    14 ms    13 ms    15 ms  192.168.123.25
  3     *        *        *     Tiempo de espera agotado para esta solicitud.
  4    <1 ms    86 ms    85 ms  45.33.32.156

Traza completa.
"""

TRACEROUTE_LINUX = """traceroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets
 1  192.168.1.1  0.512 ms  0.480 ms  0.470 ms
 2  100.64.0.1  8.1 ms  8.0 ms  7.9 ms
 3  * * *
 4  1.1.1.1  12.3 ms  12.1 ms  12.0 ms
"""


def test_parse_windows_tracert_in_spanish():
    hops = parse_trace_output(TRACERT_ES)
    assert [h.ttl for h in hops] == [1, 2, 3, 4]
    assert hops[0].address == "10.39.4.1" and hops[0].rtt_ms == 5
    assert hops[2].address is None
    assert hops[3].rtt_ms == 1  # "<1 ms"


def test_parse_linux_traceroute():
    hops = parse_trace_output(TRACEROUTE_LINUX)
    assert [h.address for h in hops] == ["192.168.1.1", "100.64.0.1", None, "1.1.1.1"]


def test_double_nat_note():
    result = build_result("45.33.32.156", "system", parse_trace_output(TRACERT_ES))
    assert result.reached
    assert any("double NAT" in note for note in result.notes)
    assert any("do not answer" in note for note in result.notes)


def test_cgnat_note():
    result = build_result("1.1.1.1", "system", parse_trace_output(TRACEROUTE_LINUX))
    assert [h.kind for h in result.hops] == ["private", "cgnat", "silent", "public"]
    assert any("CGNAT" in note for note in result.notes)


def test_route_that_stops_points_to_a_firewall():
    hops = [TraceHop(1, "10.0.0.1", 1.0), TraceHop(2, "10.0.1.1", 2.0), TraceHop(3, None), TraceHop(4, None)]
    result = build_result("10.0.9.9", "system", hops)
    assert not result.reached
    assert any("stops after hop 2 (10.0.1.1)" in note for note in result.notes)
