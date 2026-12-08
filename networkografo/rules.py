"""Built-in rules: a local knowledge base of risky services. Always available, no AI needed."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    why: str
    fix: str
    ports: tuple[int, ...] = ()
    services: tuple[str, ...] = ()
    product: str = ""  # regex on "product version", case-insensitive

    def matches(self, port: dict) -> bool:
        if self.product:
            text = f"{port.get('product', '')} {port.get('version', '')}"
            return re.search(self.product, text, re.IGNORECASE) is not None
        return port.get("port") in self.ports or port.get("service", "") in self.services


@dataclass
class Finding:
    rule: str
    severity: str
    host: str
    port: int
    protocol: str
    service: str
    title: str
    why: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


RULES: tuple[Rule, ...] = (
    # Known backdoors and remote code execution (classic lab targets)
    Rule("vsftpd-backdoor", "critical", "vsftpd 2.3.4 backdoor (CVE-2011-2523)",
         "This release shipped with a backdoor that opens a root shell on port 6200.",
         "Replace vsftpd 2.3.4 with a current version from a trusted source.",
         product=r"vsftpd\s+2\.3\.4"),
    Rule("unrealircd-backdoor", "critical", "UnrealIRCd 3.2.8.1 backdoor (CVE-2010-2075)",
         "This release contains a backdoor that runs commands sent by anyone who connects.",
         "Remove it or update UnrealIRCd, and check the host for compromise.",
         product=r"unreal\s*ircd.*3\.2\.8\.1"),
    Rule("samba-usermap", "critical", "Samba 3.0.20 to 3.0.25 username map script (CVE-2007-2447)",
         "A crafted username runs commands on the server without authentication.",
         "Update Samba to a supported version.",
         product=r"samba.*3\.0\.(2[0-5])\b"),
    Rule("distcc", "critical", "distccd exposed (CVE-2004-2687)",
         "distcc runs compile jobs from the network and can be abused to execute commands.",
         "Disable distccd or restrict it to trusted build hosts with --allow.",
         ports=(3632,), services=("distccd",)),
    Rule("bindshell", "critical", "Shell listening on the network",
         "A port answers with a command shell: anyone who connects controls the host.",
         "Investigate as a compromise: find and remove the listener.",
         ports=(1524,), services=("bindshell", "ingreslock")),
    Rule("r-services", "critical", "Legacy r-services (rexec, rlogin, rsh)",
         "They authenticate by trust or send credentials in clear text.",
         "Disable them and use SSH.",
         ports=(512, 513, 514), services=("exec", "login", "shell")),
    # Clear-text and remote administration
    Rule("telnet", "high", "Telnet exposed",
         "Telnet sends usernames, passwords and sessions in clear text.",
         "Disable Telnet and use SSH.",
         ports=(23,), services=("telnet",)),
    Rule("ftp", "high", "FTP without encryption",
         "FTP sends credentials and files in clear text; anonymous login is common.",
         "Use SFTP or FTPS and disable anonymous access. Next: check with nmap --script ftp-anon.",
         ports=(21,), services=("ftp",)),
    Rule("rdp", "high", "Remote Desktop (RDP) exposed",
         "A frequent target for password guessing and RDP vulnerabilities such as BlueKeep.",
         "Allow RDP only through a VPN or gateway, require NLA and MFA, keep it patched.",
         ports=(3389,), services=("ms-wbt-server",)),
    Rule("vnc", "high", "VNC exposed",
         "VNC often uses weak or no passwords and gives full control of the desktop.",
         "Restrict it to a VPN or tunnel over SSH, and set a strong password.",
         ports=(5900, 5901), services=("vnc",)),
    Rule("smb", "high", "SMB file sharing exposed",
         "SMB has had wormable flaws (EternalBlue, MS17-010) and leaks shares and users.",
         "Block it from untrusted networks, disable SMBv1 and require signing. "
         "Next: nmap --script smb-protocols,smb-security-mode.",
         ports=(445, 139), services=("microsoft-ds", "netbios-ssn")),
    Rule("snmp", "high", "SNMP exposed",
         "Default communities such as 'public' reveal the whole device configuration.",
         "Use SNMPv3 with authentication, or restrict SNMP to the management network.",
         ports=(161,), services=("snmp",)),
    Rule("nfs", "high", "NFS exposed",
         "Badly configured exports let anyone mount and read or write files.",
         "Restrict exports to specific hosts and use root_squash. Next: showmount -e <host>.",
         ports=(2049,), services=("nfs",)),
    Rule("database", "high", "Database reachable from the network",
         "Databases should not be reachable from user networks; several ship without authentication.",
         "Bind it to localhost or the app network only, require authentication and TLS.",
         ports=(1433, 1521, 3306, 5432, 5984, 6379, 9200, 11211, 27017),
         services=("ms-sql-s", "oracle-tns", "mysql", "postgresql", "couchdb", "redis",
                   "elasticsearch", "memcache", "mongodb", "mongod")),
    Rule("tomcat-manager", "medium", "Java or admin web panel",
         "Panels such as Tomcat Manager are targets for default credentials and file upload.",
         "Remove the panel from production or restrict it to administrators. Next: check default credentials.",
         product=r"tomcat|jboss|weblogic|jenkins"),
    # Information exposure and weaker services
    Rule("rpc", "medium", "RPC services exposed",
         "rpcbind and MS-RPC reveal the services the host runs.",
         "Block them at the firewall for untrusted networks.",
         ports=(111, 135), services=("rpcbind", "msrpc")),
    Rule("smtp", "medium", "Mail server (SMTP)",
         "Can be an open relay or reveal valid users with VRFY/EXPN.",
         "Disable relay for unauthenticated users and VRFY/EXPN. Next: nmap --script smtp-open-relay.",
         ports=(25,), services=("smtp",)),
    Rule("ldap", "medium", "LDAP without encryption",
         "Directory queries and binds travel in clear text and may allow anonymous reads.",
         "Use LDAPS or StartTLS and disable anonymous binds.",
         ports=(389,), services=("ldap",)),
    Rule("winrm", "medium", "WinRM remote management",
         "Gives remote PowerShell to anyone with valid credentials.",
         "Restrict it to administration hosts and use HTTPS (5986).",
         ports=(5985, 5986), services=("wsman",)),
    Rule("http-cleartext", "low", "Web service without TLS",
         "Traffic, cookies and logins on this port travel unencrypted.",
         "Serve it over HTTPS and redirect HTTP to HTTPS. Next: enumerate with a browser and Burp.",
         ports=(80, 8080, 8000, 8008), services=("http", "http-proxy")),
    Rule("dns", "low", "DNS server",
         "May allow zone transfers that list every host in the domain.",
         "Allow zone transfers only to secondary servers. Next: dig axfr <domain> @<host>.",
         ports=(53,), services=("domain",)),
    Rule("ssh", "info", "SSH exposed",
         "Expected on servers; risky only with password logins or old versions.",
         "Use key-based logins, disable root login and keep OpenSSH updated.",
         ports=(22,), services=("ssh",)),
)


def analyze_scan(scan: dict) -> list[Finding]:
    """Apply the rules to a scan result (ScanResult.to_dict()). Sorted by severity."""
    findings: list[Finding] = []
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            matched = [rule for rule in RULES if rule.matches(port)]
            if not matched:
                matched = [Rule("unclassified", "info", "Open port without a rule",
                                "Networkografo has no rule for this service yet.",
                                "Identify the service and decide if it must be reachable.")]
            for rule in matched:
                findings.append(Finding(
                    rule=rule.id, severity=rule.severity, host=host.get("address", ""),
                    port=port.get("port", 0), protocol=port.get("protocol", ""),
                    service=port.get("service", ""), title=rule.title, why=rule.why, fix=rule.fix,
                ))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.host, f.port))


def findings_markdown(findings: list[Finding]) -> str:
    if not findings:
        return "## Findings (built-in rules)\n\nNo open ports to analyze.\n"
    lines = ["## Findings (built-in rules)", ""]
    for finding in findings:
        lines += [
            f"### [{finding.severity.upper()}] {finding.title}",
            f"- **Where:** {finding.host} {finding.port}/{finding.protocol} ({finding.service or 'unknown'})",
            f"- **Why it matters:** {finding.why}",
            f"- **Fix:** {finding.fix}",
            "",
        ]
    return "\n".join(lines)
