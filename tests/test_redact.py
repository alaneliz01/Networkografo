from networkografo.analysis.redact import Redactor

SCAN = {
    "command": "nmap -sV 192.168.56.0/24",
    "hosts": [
        {
            "address": "192.168.56.101",
            "mac": "08:00:27:aa:bb:cc",
            "vendor": "Oracle VirtualBox virtual NIC",
            "hostnames": ["metasploitable.lab"],
            "ports": [{"port": 21, "service": "ftp", "product": "vsftpd", "version": "2.3.4"}],
        },
        {"address": "192.168.56.102", "mac": "", "vendor": "", "hostnames": [], "ports": []},
    ],
}


def test_no_real_values_left():
    redactor = Redactor.for_scan(SCAN)
    text = str(redactor.redact(SCAN))
    for secret in ("192.168.56", "08:00:27", "metasploitable"):
        assert secret.lower() not in text.lower()
    # services and versions stay, so the analysis still makes sense
    assert "vsftpd" in text and "2.3.4" in text


def test_same_value_same_token():
    redactor = Redactor.for_scan(SCAN)
    safe = redactor.redact(SCAN)
    assert safe["hosts"][0]["address"] == "IP_2"  # IP_1 is the network in the command
    assert redactor.redact("192.168.56.101") == "IP_2"
    assert safe["hosts"][1]["address"] == "IP_3"


def test_restore_round_trip():
    redactor = Redactor.for_scan(SCAN)
    safe = redactor.redact(SCAN)
    answer = f"Patch {safe['hosts'][0]['hostnames'][0]} ({safe['hosts'][0]['address']}) first."
    assert redactor.restore(answer) == "Patch metasploitable.lab (192.168.56.101) first."


def test_restore_does_not_confuse_ip_1_and_ip_10():
    redactor = Redactor()
    for number in range(1, 11):
        redactor.redact(f"10.0.0.{number}")
    assert redactor.restore("IP_10 and IP_1") == "10.0.0.10 and 10.0.0.1"


def test_unknown_tokens_are_left_alone():
    assert Redactor().restore("HOST_99 stays") == "HOST_99 stays"
