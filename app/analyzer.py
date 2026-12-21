"""Rule engine that turns raw ASUS router log lines into findings."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable

SEVERITIES = ["critical", "high", "medium", "low", "info"]
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})"
MAC = r"(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})"


def is_public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip.strip("[]")).is_global
    except ValueError:
        return False


@dataclass
class Rule:
    id: str
    title: str
    category: str          # security | connectivity | stability | wifi | network | storage | other
    severity: str
    pattern: str
    description: str
    recommendation: str
    key: str | None = None             # regex group used to split findings (e.g. "ip")
    min_count: int = 1                 # don't report below this many hits
    escalate_at: int | None = None     # bump severity one level at this many hits
    public_ip_severity: str | None = None  # severity if the "ip" group is a public address
    regex: re.Pattern = field(init=False)

    def __post_init__(self):
        self.regex = re.compile(self.pattern, re.IGNORECASE)


RULES: list[Rule] = [
    # ---------------- Security ----------------
    Rule("ssh_bad_password", "Failed SSH logins", "security", "medium",
         r"dropbear.*Bad password attempt for '(?P<user>[^']*)' from " + IP,
         "Someone entered a wrong password for SSH on the router.",
         "If you don't recognise the source, disable SSH (Administration → System) or restrict it to LAN only, and use key-based login.",
         key="ip", escalate_at=10, public_ip_severity="critical"),
    Rule("ssh_bad_user", "SSH login with unknown username", "security", "medium",
         r"dropbear.*Login attempt for nonexistent user(?: '(?P<user>[^']*)')? from " + IP,
         "Attempts to log in over SSH with usernames that don't exist — typical of automated scanners.",
         "Disable SSH from WAN. If the source is on your LAN, check that device for malware.",
         key="ip", escalate_at=5, public_ip_severity="critical"),
    Rule("ssh_login_ok_wan", "Successful SSH login", "security", "info",
         r"dropbear.*(?:Password|Pubkey) auth succeeded for '(?P<user>[^']*)' from " + IP,
         "An SSH session was opened from a public IP address.",
         "Confirm this was you. If not: change the router admin password immediately, disable SSH from WAN and check for firmware tampering.",
         key="ip", min_count=10**9, public_ip_severity="critical"),
    Rule("web_login_fail", "Failed router web-UI logins", "security", "medium",
         r"(?:\[LOGIN\]\[\w+\]\[\w+\]\s+(?:Fail\w*|Error)\s+\(" + IP + r"\)"
         r"|Detect abnormal logins? at (?P<n>\d+) times?\. The newest one was from " + IP.replace("ip", "ip2") + r")",
         "Wrong admin password entered on the router's web interface.",
         "If the source is not you, make sure 'Enable Web Access from WAN' is off, and change the admin password.",
         key="ip", escalate_at=5, public_ip_severity="critical"),
    Rule("web_login_lock", "Router web-UI login lockout", "security", "high",
         r"(?:login lock|lock(?:ed)? (?:the )?login|too many (?:login|failed) attempts)",
         "The router locked out logins after repeated failures — possible brute-force attempt.",
         "Check the failed-login findings for the source IP and disable remote (WAN) web access."),
    Rule("web_login_ok_wan", "Router web-UI login from the internet", "security", "high",
         r"\[LOGIN\]\[\w+\]\[\w+\]\s+Success\w*\s+\(" + IP + r"\)",
         "Somebody logged into the router admin page.",
         "Only reported for public IP addresses. If this wasn't you, change the admin password and disable WAN web access.",
         key="ip", min_count=10**9, public_ip_severity="high"),
    Rule("port_scan", "Blocked inbound connections (firewall drops)", "security", "low",
         r"kernel:.*DROP\b.*?IN=(?P<iface>\S*).*?SRC=(?P<ip>\S+).*?PROTO=(?P<proto>\S+)(?:.*?DPT=(?P<dpt>\d+))?",
         "The firewall dropped packets from this address. Many different ports from one address means it scanned you.",
         "Usually harmless internet background noise — the firewall is doing its job. Investigate only if the source is on your LAN.",
         key="ip", min_count=5, escalate_at=100),
    Rule("syn_flood", "Possible SYN flood", "security", "high",
         r"Possible SYN flooding on port (?P<port>\d+)",
         "The kernel saw a burst of half-open TCP connections, which can indicate a DoS attempt.",
         "Check which service listens on that port; close any port-forwards you don't need.",
         key="port"),
    Rule("conntrack_full", "Connection-tracking table full", "network", "high",
         r"nf_conntrack: (?:nf_conntrack: )?table full, dropping packet",
         "The router ran out of space to track connections and is dropping traffic.",
         "Often caused by P2P/torrent clients or an infected device opening thousands of connections. Find the heavy client in Traffic Analyzer."),
    Rule("upnp_mapping", "Port opened via UPnP", "security", "low",
         r"miniupnpd.*?(?:redirecting port (?P<port>\d+) to (?P<ip>[\d.]+):(?P<iport>\d+)(?: protocol (?P<proto>\w+))?"
         r"|AddPortMapping[^\n]*?(?P<port2>\d+)\D+(?P<ip2>\d+\.\d+\.\d+\.\d+))",
         "A device on your LAN asked the router to open a port to the internet automatically (UPnP).",
         "Fine for game consoles and known apps. Unknown devices opening ports are a red flag — consider disabling UPnP.",
         key="ip"),
    Rule("vpn_auth_fail", "VPN authentication / TLS failures", "security", "medium",
         r"(?:ovpn|openvpn|wireguard|wgs?\d*|ipsec|pptp|l2tp).*?(?:AUTH_FAILED|TLS Error|TLS handshake failed|auth(?:entication)? fail\w*|bad (?:packet|password))",
         "VPN clients failed to authenticate with the router's VPN server.",
         "If these come from unknown public IPs your VPN port is being probed — keep strong credentials/certificates.",
         escalate_at=20),
    Rule("aiprotection", "AiProtection blocked a threat", "security", "high",
         r"(?:BWDPI|AiProtection|TrendMicro|wrs|dpi).*?(?:malicious|infected|intrusion|block(?:ed)?|threat|botnet)",
         "AiProtection / Trend Micro flagged malicious traffic or a compromised device.",
         "Open AiProtection → Network Protection on the router to see which client was involved, and scan that device."),
    Rule("new_service_listen", "Service other login failures", "security", "low",
         r"(?:vsftpd|smbd|samba|ftp).*?(?:FAIL LOGIN|authentication (?:for user .*? )?failed|login failed)",
         "Failed logins on the router's USB file-sharing services (FTP/Samba).",
         "Disable FTP access from WAN and use strong passwords for USB sharing.",
         escalate_at=10),

    # ---------------- Connectivity ----------------
    Rule("wan_down", "Internet (WAN) disconnects", "connectivity", "medium",
         r"WAN(?:\(\d\))?[ _]Connection:\s*(?P<reason>WAN was disconnected|Ethernet link down|link down|ISP's DHCP did not function properly|.*?(?:disconnect|down|fail)\w*)",
         "The router lost its internet connection.",
         "Several drops a day point at the modem/ONT, cabling or the ISP. Note the times and contact your ISP if it keeps happening.",
         escalate_at=5),
    Rule("pppd_fail", "PPPoE connection problems", "connectivity", "high",
         r"pppd.*?(?P<reason>authentication failed|PAP authentication failed|CHAP authentication failed|LCP terminated|No response to \d+ echo-requests|Connection terminated|Timeout waiting for PADO)",
         "The PPPoE session with your ISP failed or dropped.",
         "Check PPPoE username/password and the modem link. Repeated echo timeouts usually mean line problems at the ISP.",
         key="reason"),
    Rule("dhcp_client_deconfig", "WAN lost its DHCP lease", "connectivity", "low",
         r"dhcp client: (?:deconfig|lease lost|bound .*? expired)",
         "The router's WAN DHCP lease was dropped.",
         "Occasional renewals are normal; frequent ones go together with WAN disconnects.",
         min_count=3, escalate_at=10),
    Rule("dns_rebind", "Possible DNS rebind attacks", "security", "medium",
         r"dnsmasq.*?possible DNS-rebind attack detected:?\s*(?P<domain>[^\s,]+)?",
         "The router refused DNS answers that pointed a public website name at a private or blank address (like 192.168.x.x or 0.0.0.0).",
         "If you use an ad-blocking DNS service (Control D, NextDNS, AdGuard, Pi-hole), choose it under Settings → Router → DNS filtering service: "
         "its blocked domains cause these entries. Otherwise check which device looked up the listed domains."),
    Rule("dns_problems", "DNS forwarding problems", "network", "medium",
         r"dnsmasq.*?(?P<reason>Maximum number of concurrent DNS queries reached|failed to send packet|no servers found|nameserver [\d.]+ refused|reducing DNS packet size)",
         "dnsmasq had trouble resolving names — browsing can feel slow or fail.",
         "Try other upstream DNS servers (WAN → DNS) and check for a device flooding DNS queries.",
         key="reason"),
    Rule("ntp_fail", "Time sync (NTP) problems", "stability", "low",
         r"(?:ntp.*?(?:fail|cannot|unable)|time disparity of \d+ minutes|NTP update failed)",
         "The router could not set its clock. Wrong time breaks HTTPS, VPN certificates and schedules.",
         "Check the NTP server under Administration → System and that the router has internet at boot.",
         min_count=3),

    # ---------------- LAN / DHCP ----------------
    Rule("dhcp_pool", "DHCP pool exhausted / NAKs", "network", "medium",
         r"dnsmasq-dhcp.*?(?P<reason>no address available|DHCPNAK)",
         "The router could not hand out an IP address, or rejected a request.",
         "Enlarge the DHCP pool (LAN → DHCP Server) or shorten the lease time. Bursts of NAKs can mean a second DHCP server on the network.",
         key="reason", escalate_at=20),
    Rule("ip_conflict", "IP / ARP conflict", "network", "medium",
         r"(?:arp.*?(?:conflict|duplicate)|duplicate address|IP conflict|address already in use)",
         "Two devices appear to be using the same IP address.",
         "Check for static IPs inside the DHCP range or a rogue DHCP server."),
    Rule("link_flap", "Ethernet port link flapping", "network", "low",
         r"(?:(?P<port>eth\d+|port\s*\d+|LAN\s*\d+|Port\s*\d+).*?[Ll]ink (?:is )?(?:down|DOWN)|[Ll]ink (?:down|DOWN) on (?P<port2>\S+))",
         "A wired port repeatedly lost link.",
         "Reseat or replace the cable on that port; check the device's NIC and power-saving settings.",
         key="port", min_count=4, escalate_at=20),

    # ---------------- Wi-Fi ----------------
    Rule("wifi_deauth", "Wi-Fi client disconnect storms", "wifi", "low",
         r"wlceventd.*?(?P<iface>wl\d(?:\.\d)?|eth\d+): (?:Deauth_ind|Disassoc|Deauth)\s+" + MAC,
         "A wireless client keeps getting disconnected.",
         "Usually weak signal, roaming between AiMesh nodes or aggressive power-saving. Hundreds per hour from one MAC can indicate a deauthentication attack.",
         key="mac", min_count=15, escalate_at=100),
    Rule("wifi_auth_fail", "Wi-Fi authentication failures", "wifi", "medium",
         r"(?:wlceventd|hostapd|eapd).*?(?:auth(?:entication)? fail\w*|4-way handshake (?:fail|timeout)|MIC failure|wrong (?:key|password))",
         "A device failed the Wi-Fi password/handshake.",
         "A device with an old password, or someone guessing your Wi-Fi password. Check unknown MACs.",
         min_count=3, escalate_at=30),

    # ---------------- Stability ----------------
    Rule("reboot", "Router restarted", "stability", "info",
         r"(?:syslogd started|klogd started|kernel: Linux version|start_kernel)",
         "The router (or its logging service) restarted.",
         "Unexpected reboots can mean power problems, overheating or a firmware bug. Update firmware and check the power supply.",
         min_count=1, escalate_at=2),
    Rule("oom", "Out of memory", "stability", "critical",
         r"(?:Out of memory|oom-killer|invoked oom|Killed process (?P<pid>\d+) \((?P<proc>[^)]+)\))",
         "The router ran out of RAM and killed processes.",
         "Reboot the router, disable unused features (Traffic Analyzer, AiProtection, USB apps) and update firmware."),
    Rule("crash", "Software crash / kernel error", "stability", "high",
         r"(?:segfault|Kernel panic|Oops:|Unable to handle kernel|Call Trace|\bBUG:|kernel BUG|soft lockup|hung_task)",
         "A process or the kernel crashed.",
         "Update to the latest firmware. Repeated crashes of the same process suggest a firmware bug or failing hardware."),
    Rule("watchdog", "Watchdog restarted a service", "stability", "medium",
         r"(?:watchdog.*?(?:restart|reset|reboot)\w*\s*(?P<svc>\S+)?|(?P<svc2>\w+) is (?:dead|not running|hung)|(?P<svc3>\w+) (?:died|crashed|exited unexpectedly))",
         "A router service stopped responding and was restarted automatically.",
         "Occasional restarts are OK. Frequent ones for the same service suggest a firmware issue — update firmware or factory reset.",
         escalate_at=5),
    Rule("service_restarts", "Frequent service restarts", "stability", "info",
         r"rc_service:.*?notify_rc (?P<svc>(?:re)?start_\w+)",
         "The router restarted internal services (triggered by settings changes, AiMesh or watchdogs).",
         "Only worth a look if a service restarts dozens of times a day.",
         key="svc", min_count=20, escalate_at=60),
    Rule("thermal", "Temperature warning", "stability", "medium",
         r"(?:over[- ]?temperature|temperature (?:too )?high|thermal (?:throttl|shutdown|trip)|overheat)",
         "The router reported high temperature.",
         "Improve ventilation and keep it off carpets / out of enclosed cabinets."),

    # ---------------- Storage ----------------
    Rule("storage_error", "USB storage errors", "storage", "medium",
         r"(?:EXT[234]-fs error|FAT-fs.*?error|I/O error|Buffer I/O error|usb \S+: device descriptor read.*?error|blk_update_request: I/O error|jffs2?:.*?(?:error|corrupt))",
         "Errors reading/writing the USB drive or the router's internal JFFS flash.",
         "Back up data on the USB drive and check/replace it. JFFS errors: format JFFS on next boot (Administration → System)."),
]

# Words that indicate trouble in lines no rule recognised.
_CATCHALL = re.compile(r"\b(error|errors|fail(?:ed|ure)?|critical|panic|denied|refused|timeout|timed out|unreachable)\b", re.I)
# Common, noisy, harmless lines that contain those words.
_CATCHALL_IGNORE = re.compile(
    r"(?:wlc_phy_cal_init_acphy|WLC_SCB_|acsd|roamast|bsd:|hour_monitor|Fail to start UI telnet|"
    r"amas_|cfg_server|kernel: \S+: (?:Not supported|probe)|disk_monitor|avahi)", re.I)


@dataclass
class Finding:
    rule: str
    title: str
    category: str
    severity: str
    key: str
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    description: str = ""
    recommendation: str = ""
    samples: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def as_dict(self):
        d = self.__dict__.copy()
        d["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        d["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        d["id"] = f"{self.rule}:{self.key}"
        for k, v in list(d["details"].items()):
            if isinstance(v, set):
                d["details"][k] = sorted(v, key=lambda x: (len(str(x)), str(x)))[:50]
        return d


def _bump(sev: str, levels: int = 1) -> str:
    return SEVERITIES[max(0, _SEV_RANK[sev] - levels)]


def _first(m: re.Match, *names: str) -> str | None:
    gd = m.groupdict()
    for n in names:
        for cand in (n, n + "2", n + "3"):
            if gd.get(cand):
                return gd[cand]
    return None


Row = tuple  # (ts: datetime, program: str, message: str)


# Ad-blocking DNS services answer blocked domains with 0.0.0.0, which the router's DNS rebind
# protection rejects and logs as "possible DNS-rebind attack". Settings → DNS filtering service.
DNS_FILTERS = {"controld": "Control D", "nextdns": "NextDNS", "adguard": "AdGuard DNS",
               "pihole": "Pi-hole / AdGuard Home", "other": "your ad-blocking DNS"}


def _as_filter_block(f: "Finding", dns_filter: str):
    name = DNS_FILTERS.get(dns_filter, DNS_FILTERS["other"])
    f.rule = "dns_filter_blocked"
    f.title = f"Domains blocked by {name}"
    f.category = "network"
    f.severity = "info"
    f.details["filter"] = name
    f.description = (f"{name} blocked these domains (ads, trackers or anything on your block lists) by answering 0.0.0.0. "
                     "The router's DNS rebind protection then rejects that answer and logs it as a 'possible DNS-rebind attack'. "
                     "This is your filter working, not an attack.")
    f.recommendation = ("Nothing to do. To stop these log lines, set the block response to NXDOMAIN in your filter "
                        "(Control D: Profile → Settings → Blocked Query Response). Don't turn off the router's rebind protection.")


def analyze(rows: Iterable[Row], *, learning_mode: bool = False, dns_filter: str = "") -> list[dict]:
    """rows: iterable of (ts, program, message). Returns findings sorted by severity.
    dns_filter: the ad-blocking DNS service in use (a DNS_FILTERS key), or "" for none."""
    findings: dict[tuple[str, str], Finding] = {}
    rule_hit_public: dict[tuple[str, str], bool] = {}
    other: dict[str, Finding] = {}

    for ts, program, message in rows:
        matched = False
        for rule in RULES:
            m = rule.regex.search(message)
            if not m:
                continue
            matched = True
            key_val = (_first(m, rule.key) if rule.key else None) or "-"
            ip = _first(m, "ip")
            fk = (rule.id, key_val)
            f = findings.get(fk)
            # One boot logs several start-up lines; count them as one restart.
            if rule.id == "reboot" and f and f.last_seen and abs((ts - f.last_seen).total_seconds()) < 300:
                break
            if not f:
                f = findings[fk] = Finding(rule.id, rule.title, rule.category, rule.severity, key_val,
                                           description=rule.description, recommendation=rule.recommendation)
            f.count += 1
            f.first_seen = ts if not f.first_seen or ts < f.first_seen else f.first_seen
            f.last_seen = ts if not f.last_seen or ts > f.last_seen else f.last_seen
            if len(f.samples) < 5:
                f.samples.append(f"{ts:%b %d %H:%M:%S} {message}")
            if rule.public_ip_severity and is_public(ip):
                rule_hit_public[fk] = True
            for g in ("user", "dpt", "proto", "iface", "reason", "proc", "svc", "port", "domain"):
                v = _first(m, g)
                if v and g != rule.key:
                    f.details.setdefault(g + "s", set()).add(v)
            break  # one rule per line
        if not matched and _CATCHALL.search(message) and not _CATCHALL_IGNORE.search(message):
            prog = program or "unknown"
            f = other.get(prog)
            if not f:
                f = other[prog] = Finding("other_errors", f"Other errors from '{prog}'", "other", "info", prog,
                                          description="Lines mentioning errors/failures that no specific rule recognises.",
                                          recommendation="Review the samples; most are harmless, but repeated messages can hint at a problem.")
            f.count += 1
            f.first_seen = f.first_seen or ts
            f.last_seen = ts
            if len(f.samples) < 5:
                f.samples.append(f"{ts:%b %d %H:%M:%S} {message}")

    rules = {r.id: r for r in RULES}
    out: list[Finding] = []
    for fk, f in findings.items():
        rule = rules[f.rule]
        public = rule_hit_public.get(fk, False)
        if public:
            f.severity = rule.public_ip_severity
            f.details["source"] = "internet (public IP)"
            f.title += " — from the internet"
        elif f.count < rule.min_count:
            continue
        if rule.escalate_at and f.count >= rule.escalate_at:
            f.severity = _bump(f.severity)
        # A single host hitting many different ports = a scan.
        if f.rule == "port_scan":
            ports = f.details.get("dpts", set())
            if len(ports) >= 10:
                f.title = "Port scan detected"
                f.severity = _bump(f.severity) if is_public(f.key) else "high"
                f.details["distinct_ports"] = len(ports)
            if not is_public(f.key):
                f.description += " NOTE: the source is a LAN/private address."
        if f.rule == "reboot" and f.count == 1:
            f.title = "Router restarted once"
        if f.rule == "dns_rebind" and dns_filter:
            _as_filter_block(f, dns_filter)
        out.append(f)
    out.extend(f for f in other.values() if f.count >= 3)
    out.sort(key=lambda f: (_SEV_RANK[f.severity], -f.count))
    return [f.as_dict() for f in out]


DHCPACK = re.compile(r"dnsmasq-dhcp.*?DHCPACK\(\S+\)\s+(?P<ip>[\d.]+)\s+" + MAC + r"(?:\s+(?P<name>\S+))?", re.I)


def extract_devices(rows: Iterable[Row]):
    """Yield (ts, mac, ip, hostname) from DHCP acknowledgements."""
    for ts, _p, msg in rows:
        m = DHCPACK.search(msg)
        if m:
            yield ts, m["mac"].lower(), m["ip"], m["name"] or ""
