from pathlib import Path

from networkgrafo.core.nmap import parse_nmap_xml
from networkgrafo.analysis.rules import analyze_scan, findings_markdown

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_ports.xml"


def scan_with(*ports):
    return {"hosts": [{"address": "10.0.0.5", "ports": [
        {"port": p, "protocol": "tcp", "state": "open", "service": s, "product": prod, "version": ver}
        for p, s, prod, ver in ports
    ]}]}


def test_vsftpd_backdoor_is_critical_and_first():
    findings = analyze_scan(parse_nmap_xml(FIXTURE.read_text(encoding="utf-8")).to_dict())
    assert findings[0].rule == "vsftpd-backdoor"
    assert findings[0].severity == "critical"
    assert {f.rule for f in findings} >= {"vsftpd-backdoor", "ftp", "ssh"}


def test_telnet_is_high():
    (finding,) = analyze_scan(scan_with((23, "telnet", "", "")))
    assert finding.severity == "high"


def test_rule_matches_by_service_name_on_unusual_port():
    (finding,) = analyze_scan(scan_with((2222, "telnet", "", "")))
    assert finding.rule == "telnet"


def test_unknown_port_is_info():
    (finding,) = analyze_scan(scan_with((31337, "unknown", "", "")))
    assert finding.rule == "unclassified"
    assert finding.severity == "info"


def test_closed_ports_are_ignored():
    scan = scan_with((23, "telnet", "", ""))
    scan["hosts"][0]["ports"][0]["state"] = "filtered"
    assert analyze_scan(scan) == []


def test_sorted_by_severity():
    findings = analyze_scan(scan_with((22, "ssh", "", ""), (3306, "mysql", "", ""), (80, "http", "", "")))
    assert [f.severity for f in findings] == ["high", "low", "info"]


def test_markdown():
    text = findings_markdown(analyze_scan(scan_with((23, "telnet", "", ""))))
    assert "[HIGH] Telnet exposed" in text
    assert "10.0.0.5 port 23/tcp" in text
