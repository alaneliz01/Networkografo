import json
import os
import time
from pathlib import Path

from networkografo.core.nmap import parse_nmap_xml
from networkografo.core.output import clean_history, history
from networkografo.recon.vulns import compare, previous_scan, vulns_from_scan

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_vulners.xml"


def scan():
    return parse_nmap_xml(FIXTURE.read_text(encoding="utf-8")).to_dict()


def test_vulners_output_is_read_worst_first():
    vulns = vulns_from_scan(scan())
    assert [v.id for v in vulns] == ["CVE-2011-2523", "EDB-ID:40888", "CVE-2015-5600", "CVE-2010-4478"]
    top = vulns[0]
    assert (top.severity, top.exploit, top.software, top.port) == ("critical", True, "vsftpd 2.3.4", 21)
    assert vulns[2].severity == "high" and vulns[3].severity == "medium"


def test_compare_with_history():
    before = scan()
    now = scan()
    # since last time: the SSH CVE-2010-4478 was fixed, port 3389 opened
    now["hosts"][0]["ports"][0]["scripts"]["vulners"]["data"]["cpe:/a:openbsd:openssh:4.7p1"].pop()
    now["hosts"][0]["ports"].append({"port": 3389, "protocol": "tcp", "state": "open", "scripts": {}})
    changes = compare(now, before, "vulns-old.json")
    assert [v.id for v in changes.fixed_vulns] == ["CVE-2010-4478"]
    assert changes.new_vulns == []
    assert changes.new_ports == [("192.168.56.101", 3389)]
    assert compare(now, None).previous is None


def test_previous_scan_finds_the_same_host(tmp_path):
    old = tmp_path / "vulns-1.json"
    old.write_text(json.dumps(scan()), encoding="utf-8")
    other = tmp_path / "vulns-2.json"
    other.write_text(json.dumps({"hosts": [{"address": "10.0.0.9", "ports": []}]}), encoding="utf-8")
    found = previous_scan(tmp_path, {"192.168.56.101"})
    assert found and found[0] == old


def test_clean_keeps_the_audit_log_and_respects_age(tmp_path):
    for name in ("ports-1.json", "map-1.html", "audit-log.jsonl"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    old_time = time.time() - 40 * 86400
    os.utime(tmp_path / "ports-1.json", (old_time, old_time))

    assert [p.name for p in history(tmp_path)] == ["map-1.html", "ports-1.json"]
    assert [p.name for p in history(tmp_path, older_than_days=30)] == ["ports-1.json"]
    assert "audit-log.jsonl" in [p.name for p in history(tmp_path, include_log=True)]

    clean_history(history(tmp_path))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["audit-log.jsonl"]
