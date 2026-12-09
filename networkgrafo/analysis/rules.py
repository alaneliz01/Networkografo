"""Built-in rules: a local knowledge base of risky services. Always available, no AI needed."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from networkgrafo.core.i18n import lang, severity, tr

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


# Spanish text for each rule: id -> (title, why it matters, fix)
SPANISH = {
    "vsftpd-backdoor": ("Puerta trasera de vsftpd 2.3.4 (CVE-2011-2523)",
                        "Esta versión salió con una puerta trasera que abre una consola de root en el puerto 6200.",
                        "Reemplaza vsftpd 2.3.4 por una versión actual de una fuente confiable."),
    "unrealircd-backdoor": ("Puerta trasera de UnrealIRCd 3.2.8.1 (CVE-2010-2075)",
                            "Esta versión trae una puerta trasera que ejecuta comandos de cualquiera que se conecte.",
                            "Quítalo o actualiza UnrealIRCd, y revisa si el equipo fue comprometido."),
    "samba-usermap": ("Samba 3.0.20 a 3.0.25: username map script (CVE-2007-2447)",
                      "Un nombre de usuario manipulado ejecuta comandos en el servidor sin autenticarse.",
                      "Actualiza Samba a una versión con soporte."),
    "distcc": ("distccd expuesto (CVE-2004-2687)",
               "distcc ejecuta compilaciones desde la red y se puede abusar para correr comandos.",
               "Desactiva distccd o limítalo a equipos de compilación confiables con --allow."),
    "bindshell": ("Consola escuchando en la red",
                  "Un puerto responde con una consola de comandos: quien se conecte controla el equipo.",
                  "Trátalo como un compromiso: encuentra y elimina ese proceso."),
    "r-services": ("Servicios r antiguos (rexec, rlogin, rsh)",
                   "Autentican por confianza o mandan credenciales sin cifrar.",
                   "Desactívalos y usa SSH."),
    "telnet": ("Telnet expuesto", "Telnet manda usuarios, contraseñas y sesiones sin cifrar.",
               "Desactiva Telnet y usa SSH."),
    "ftp": ("FTP sin cifrado", "FTP manda credenciales y archivos sin cifrar; es común el acceso anónimo.",
            "Usa SFTP o FTPS y desactiva el acceso anónimo. Siguiente: revisa con nmap --script ftp-anon."),
    "rdp": ("Escritorio remoto (RDP) expuesto",
            "Blanco frecuente de adivinación de contraseñas y de fallas como BlueKeep.",
            "Permite RDP solo por VPN o gateway, exige NLA y MFA, y mantenlo parchado."),
    "vnc": ("VNC expuesto", "VNC suele tener contraseñas débiles o ninguna y da control total del escritorio.",
            "Limítalo a una VPN o túnel SSH y ponle una contraseña fuerte."),
    "smb": ("Archivos compartidos SMB expuestos",
            "SMB ha tenido fallas tipo gusano (EternalBlue, MS17-010) y revela carpetas y usuarios.",
            "Bloquéalo desde redes no confiables, desactiva SMBv1 y exige firma. "
            "Siguiente: nmap --script smb-protocols,smb-security-mode."),
    "snmp": ("SNMP expuesto", "Comunidades por defecto como 'public' revelan toda la configuración del equipo.",
             "Usa SNMPv3 con autenticación o limita SNMP a la red de administración."),
    "nfs": ("NFS expuesto", "Exportaciones mal configuradas dejan a cualquiera montar, leer o escribir archivos.",
            "Limita las exportaciones a equipos específicos y usa root_squash. Siguiente: showmount -e <equipo>."),
    "database": ("Base de datos alcanzable desde la red",
                 "Las bases de datos no deberían verse desde redes de usuarios; varias vienen sin autenticación.",
                 "Que escuche solo en localhost o en la red de la aplicación, con autenticación y TLS."),
    "tomcat-manager": ("Panel web de administración o Java",
                       "Paneles como Tomcat Manager son blanco de credenciales por defecto y subida de archivos.",
                       "Quita el panel de producción o limítalo a administradores. Siguiente: prueba credenciales "
                       "por defecto."),
    "rpc": ("Servicios RPC expuestos", "rpcbind y MS-RPC revelan qué servicios corre el equipo.",
            "Bloquéalos en el firewall para redes no confiables."),
    "smtp": ("Servidor de correo (SMTP)", "Puede ser un relay abierto o revelar usuarios válidos con VRFY/EXPN.",
             "Desactiva el relay sin autenticación y VRFY/EXPN. Siguiente: nmap --script smtp-open-relay."),
    "ldap": ("LDAP sin cifrado", "Las consultas y logins del directorio viajan sin cifrar y quizá permita lectura "
                                 "anónima.", "Usa LDAPS o StartTLS y desactiva el acceso anónimo."),
    "winrm": ("Administración remota WinRM", "Da PowerShell remoto a cualquiera con credenciales válidas.",
              "Limítalo a equipos de administración y usa HTTPS (5986)."),
    "http-cleartext": ("Servicio web sin TLS", "El tráfico, las cookies y los logins en este puerto viajan sin cifrar.",
                       "Sírvelo por HTTPS y redirige HTTP a HTTPS. Siguiente: revísalo con un navegador y Burp."),
    "dns": ("Servidor DNS", "Podría permitir transferencias de zona que listan todos los equipos del dominio.",
            "Permite transferencias de zona solo a servidores secundarios. Siguiente: dig axfr <dominio> @<equipo>."),
    "ssh": ("SSH expuesto", "Normal en servidores; es riesgoso solo con contraseñas o versiones viejas.",
            "Usa llaves en vez de contraseñas, desactiva el login de root y mantén OpenSSH actualizado."),
    "unclassified": ("Puerto abierto sin regla", "Networkgrafo todavía no tiene una regla para este servicio.",
                     "Identifica el servicio y decide si debe estar accesible."),
}


def _texts(rule: Rule) -> tuple[str, str, str]:
    if lang() == "es" and rule.id in SPANISH:
        return SPANISH[rule.id]
    return rule.title, rule.why, rule.fix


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
                                "Networkgrafo has no rule for this service yet.",
                                "Identify the service and decide if it must be reachable.")]
            for rule in matched:
                title, why, fix = _texts(rule)
                findings.append(Finding(
                    rule=rule.id, severity=rule.severity, host=host.get("address", ""),
                    port=port.get("port", 0), protocol=port.get("protocol", ""),
                    service=port.get("service", ""), title=title, why=why, fix=fix,
                ))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.host, f.port))


def findings_markdown(findings: list[Finding]) -> str:
    heading = tr("## Findings (built-in rules)", "## Hallazgos (reglas propias)")
    if not findings:
        return heading + "\n\n" + tr("No open ports to analyze.", "No hay puertos abiertos que analizar.") + "\n"
    lines = [heading, ""]
    for finding in findings:
        lines += [
            f"### [{severity(finding.severity)}] {finding.title}",
            tr("- **Where:** {host} port {port}/{protocol} ({service})",
               "- **Dónde:** {host} puerto {port}/{protocol} ({service})", host=finding.host, port=finding.port,
               protocol=finding.protocol, service=finding.service or tr("unknown", "desconocido")),
            tr("- **Why it matters:** {why}", "- **Por qué importa:** {why}", why=finding.why),
            tr("- **Fix:** {fix}", "- **Cómo corregirlo:** {fix}", fix=finding.fix),
            "",
        ]
    return "\n".join(lines)
