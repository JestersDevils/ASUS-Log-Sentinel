"""Plain-English explanations for findings, used in email alerts.

Every rule has fixed background text (what it means, why it matters, what
to do). `explain()` adds the specifics of one finding: who was involved
(public vs. local address, which of your devices), which ports or
usernames, how often and over what time span, and why it got its rating.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime

from .analyzer import RULES

_RULES = {r.id: r for r in RULES}

# Well-known ports seen in scans and port forwards.
PORT_NAMES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP mail", 53: "DNS", 80: "HTTP (web)",
    110: "POP3 mail", 123: "NTP time", 135: "Windows RPC", 137: "NetBIOS", 139: "NetBIOS/SMB",
    143: "IMAP mail", 161: "SNMP", 443: "HTTPS (web)", 445: "SMB file sharing", 465: "SMTPS mail",
    500: "IPsec VPN", 554: "RTSP cameras", 587: "mail submission", 993: "IMAPS mail", 995: "POP3S mail",
    1194: "OpenVPN", 1433: "MS SQL", 1723: "PPTP VPN", 1900: "UPnP/SSDP", 3074: "Xbox Live",
    3306: "MySQL", 3389: "Windows Remote Desktop", 3478: "STUN/VoIP", 4500: "IPsec NAT-T", 5060: "SIP VoIP",
    5432: "PostgreSQL", 5900: "VNC remote desktop", 6881: "BitTorrent", 7547: "TR-069 ISP management",
    8000: "alt. web", 8080: "alt. web / proxy", 8443: "alt. HTTPS (router admin)", 8888: "alt. web",
    9100: "printer", 32400: "Plex", 51413: "Transmission (torrent)", 51820: "WireGuard VPN",
}

TEXT: dict[str, dict] = {
    "ssh_bad_password": {
        "what": "Someone tried to log in to your router's SSH service (a command-line remote control used by admins) and got the password wrong.",
        "risk": "SSH gives full control of the router. Repeated guesses are a brute-force attack: if one succeeds, the attacker can read your traffic, change DNS to send you to fake sites, or use the router to attack others.",
        "steps": ["Open the router's web page → Administration → System.",
                  "If you don't use SSH, set 'Enable SSH' to No. Otherwise set it to 'LAN only' so it can't be reached from the internet.",
                  "Make sure the router admin password is long and unique.",
                  "If the source is a device on your own network, check that device for malware."]},
    "ssh_bad_user": {
        "what": "Someone tried to log in to the router over SSH with a username that doesn't exist (for example 'root', 'pi' or 'ubnt').",
        "risk": "Guessing common usernames is the signature of automated scanning bots. It means the SSH service is visible to them and being probed.",
        "steps": ["Administration → System: set 'Enable SSH' to 'LAN only', or turn it off.",
                  "If the source is on your network, find that device (Network Map → Clients) and check it."]},
    "ssh_login_ok_wan": {
        "what": "Somebody logged in to your router's SSH command line from an address on the internet, and the login succeeded.",
        "risk": "Unless this was you while away from home, someone else has full administrative control of your router.",
        "steps": ["If this wasn't you: change the router admin password now (Administration → System).",
                  "Set 'Enable SSH' to 'LAN only' or No, and remove any SSH keys you don't recognise (Administration → System → Authorized Keys).",
                  "Check WAN → DNS and LAN → DHCP Server DNS settings haven't been changed to unknown servers.",
                  "Update the firmware, and consider a factory reset if anything looks altered."]},
    "web_login_fail": {
        "what": "Someone entered a wrong username or password on the router's admin web page.",
        "risk": "A few typos are normal. Repeated failures, or any from the internet, mean someone is trying to get into the router's settings.",
        "steps": ["If it wasn't you, check Administration → System → 'Enable Web Access from WAN' is set to No.",
                  "Change the admin password if you think it may have leaked.",
                  "If the source is a device on your network, find out what it is (Network Map → Clients)."]},
    "web_login_lock": {
        "what": "The router temporarily locked its admin login page after too many wrong passwords.",
        "risk": "The lockout is a safety feature kicking in. Something or someone made many failed attempts.",
        "steps": ["See the failed-login issues in this report for the source address.",
                  "Turn off web access from the internet (Administration → System) unless you need it."]},
    "web_login_ok_wan": {
        "what": "Someone logged in to the router's admin web page from an address on the internet.",
        "risk": "If this wasn't you, someone outside has access to every router setting.",
        "steps": ["If it wasn't you: change the admin password and turn off 'Enable Web Access from WAN'.",
                  "Review port forwarding, DNS and VPN settings for changes you didn't make."]},
    "port_scan": {
        "what": "The router's firewall blocked incoming connection attempts from this address.",
        "risk": "Every internet connection gets scanned constantly by bots looking for open doors. The firewall dropping these is normal and means it's working. It only becomes interesting if the source is inside your own network, which can mean an infected device.",
        "steps": ["Nothing to do for internet sources: the firewall stopped them.",
                  "Make sure you have no port forwards you don't need (WAN → Virtual Server / Port Forwarding).",
                  "If the source is a local (192.168.x.x / 10.x.x.x) address, find that device and check it for malware."]},
    "syn_flood": {
        "what": "The router saw a burst of half-open connection attempts to one port, which is the pattern of a SYN-flood denial-of-service attack.",
        "risk": "A flood can slow down or knock out your internet connection or the service on that port.",
        "steps": ["Check which device or port forward uses that port, and close it if not needed.",
                  "Keep Firewall → General → 'Enable DoS protection' on.",
                  "If it continues, contact your ISP."]},
    "conntrack_full": {
        "what": "The router's table of active connections filled up, so it started dropping new connections.",
        "risk": "Web pages fail to load, calls drop and games disconnect while the table is full. It's usually caused by torrent clients, or by a device infected with malware that opens thousands of connections.",
        "steps": ["Open Adaptive QoS → Bandwidth Monitor or Traffic Analyzer to find the device using the most connections.",
                  "Limit connections in torrent apps, or pause them to confirm.",
                  "Scan the busiest device for malware if it shouldn't be that active."]},
    "upnp_mapping": {
        "what": "A device on your network asked the router to open a port to the internet automatically, using UPnP.",
        "risk": "Game consoles, video calls and media servers do this legitimately. But malware can use the same mechanism to expose a device to the internet without you knowing.",
        "steps": ["Check you recognise the device and the app listed.",
                  "If you don't use anything that needs it, turn UPnP off (WAN → Internet Connection → Enable UPnP = No)."]},
    "vpn_auth_fail": {
        "what": "A client failed to connect to the VPN server on your router, with a wrong password or certificate, or a failed encryption handshake.",
        "risk": "Occasional failures are usually your own devices with old settings. Many failures from unknown addresses mean your VPN port is being probed.",
        "steps": ["Check your own VPN clients have the current profile/password.",
                  "Use certificate-based OpenVPN or WireGuard rather than password-only VPNs (PPTP is insecure).",
                  "Turn off VPN server types you don't use (VPN → VPN Server)."]},
    "aiprotection": {
        "what": "AiProtection (Trend Micro security built into ASUS routers) blocked malicious traffic, such as a dangerous website or a connection to a known botnet.",
        "risk": "A device on your network tried to reach something known to be harmful, which can mean it's infected.",
        "steps": ["Open AiProtection → Malicious Sites Blocking / Infected Device Prevention to see which device was involved.",
                  "Run a malware scan on that device and update it."]},
    "new_service_listen": {
        "what": "Failed logins on the router's USB file-sharing services (FTP or Samba).",
        "risk": "If FTP is reachable from the internet, attackers can guess passwords to reach files on the attached drive.",
        "steps": ["USB Application → Servers Center: turn off FTP if unused, and disable 'Enable WAN access'.",
                  "Use strong passwords for shared-folder accounts."]},
    "wan_down": {
        "what": "The router lost its connection to your internet provider.",
        "risk": "Every device loses internet until it reconnects. Repeated drops usually point to the modem/ONT, the cable between it and the router, or a problem on your ISP's side.",
        "steps": ["Note the times listed below and check whether they line up with any outage you noticed.",
                  "Reseat or replace the cable between the modem/ONT and the router's WAN port.",
                  "Restart the modem/ONT.",
                  "If drops continue, give your ISP these timestamps."]},
    "pppd_fail": {
        "what": "The PPPoE session (the login your router uses with some ISPs, common on DSL/fibre) failed or dropped.",
        "risk": "No internet while it's down. Authentication failures mean wrong PPPoE credentials. Echo timeouts mean the line or the ISP isn't responding.",
        "steps": ["Authentication failed: re-enter the PPPoE username/password from your ISP (WAN → Internet Connection).",
                  "Echo timeouts / LCP terminated: restart the modem and check cabling, then contact the ISP."]},
    "dhcp_client_deconfig": {
        "what": "The router gave up or lost the internet address (DHCP lease) it gets from your ISP.",
        "risk": "Brief outages each time it happens. Often goes hand in hand with WAN disconnects.",
        "steps": ["Restart the modem/ONT and the router.",
                  "If it repeats, report the times to your ISP."]},
    "dns_problems": {
        "what": "The router's DNS forwarder, which turns names like google.com into addresses, had trouble.",
        "risk": "Websites load slowly or fail with 'server not found'. 'Too many concurrent queries' can mean one device is flooding DNS, sometimes malware.",
        "steps": ["Try reliable DNS servers: WAN → DNS Server, e.g. 1.1.1.1 and 9.9.9.9.",
                  "If queries are maxing out, find the device making them (Traffic Analyzer) and check it."]},
    "dns_rebind": {
        "what": "The router refused DNS answers that pointed a public website name at a private or blank address. Its DNS rebind protection did this.",
        "risk": "A real rebind attack uses a website to reach devices on your network, like the router's own login page. "
                "Far more often, these entries come from an ad-blocking DNS service (Control D, NextDNS, AdGuard, Pi-hole) answering blocked domains with 0.0.0.0.",
        "steps": ["If you use an ad-blocking DNS service, choose it in Settings → Router → DNS filtering service. These entries are then listed as blocked domains (info).",
                  "Otherwise look at the domains listed. If they're unfamiliar, find which device looked them up and scan it.",
                  "Keep DNS rebind protection turned on in the router."]},
    "dns_filter_blocked": {
        "what": "Your ad-blocking DNS service blocked these domains by answering 0.0.0.0. The router's DNS rebind protection then rejected that answer and logged it as a 'possible DNS-rebind attack'.",
        "risk": "None. This is your filter blocking ads, trackers or other listed domains. Many entries in a short time just means a device is busy (a browser, smart TV or app).",
        "steps": ["Nothing to do.",
                  "To stop these log lines, have the filter answer NXDOMAIN instead of 0.0.0.0. In Control D: Profile → Settings → Blocked Query Response → NXDOMAIN.",
                  "Leave the router's DNS rebind protection on."]},
    "ntp_fail": {
        "what": "The router couldn't set its clock from an internet time server.",
        "risk": "A wrong clock breaks HTTPS certificate checks, VPNs, schedules (parental controls, Wi-Fi schedules) and makes log times unreliable.",
        "steps": ["Administration → System: set the NTP server to pool.ntp.org or time.google.com.",
                  "Usually fixes itself once the internet connection is stable."]},
    "dhcp_pool": {
        "what": "The router couldn't hand out an IP address to a device, or rejected a device's request.",
        "risk": "New devices can't join the network. Many rejections can mean a second DHCP server (another router or extender) is handing out conflicting addresses.",
        "steps": ["LAN → DHCP Server: widen the IP pool range or shorten the lease time.",
                  "Make sure only the main router has DHCP turned on; extenders should be in AP/AiMesh mode."]},
    "ip_conflict": {
        "what": "Two devices appear to be using the same IP address.",
        "risk": "Both devices get intermittent or no connectivity.",
        "steps": ["Check for devices with manually set (static) IPs inside the DHCP range.",
                  "Use DHCP reservations (LAN → DHCP Server → Manual Assignment) instead of static IPs."]},
    "link_flap": {
        "what": "A wired Ethernet port repeatedly lost and regained its connection.",
        "risk": "The device on that port keeps dropping off the network. This is usually a damaged cable, a loose plug, or a power-saving network card.",
        "steps": ["Reseat or replace the Ethernet cable on that port.",
                  "Try a different port on the router.",
                  "Turn off 'Energy-Efficient Ethernet' / power saving on the connected device's network adapter."]},
    "wifi_deauth": {
        "what": "A Wi-Fi device keeps getting disconnected from the router.",
        "risk": "Usually weak signal, the device roaming between AiMesh nodes, or aggressive power-saving on phones. Hundreds of disconnects in a short time can also be a deliberate 'deauthentication attack' that knocks devices off Wi-Fi.",
        "steps": ["Check where the device is relative to the router; weak signal is the most common cause.",
                  "Update the device's software, and turn off battery optimisation for Wi-Fi if possible.",
                  "If it happens to many devices at once, consider enabling Protected Management Frames (Wireless → Professional → PMF = Capable)."]},
    "wifi_auth_fail": {
        "what": "A device failed the Wi-Fi password check (WPA handshake).",
        "risk": "Usually a device remembering an old password. Many failures from a device you don't recognise means someone may be trying to guess your Wi-Fi password.",
        "steps": ["Forget and re-join the network on your own devices that fail.",
                  "If you don't recognise the device, use a long Wi-Fi password and WPA2/WPA3 (Wireless → General)."]},
    "reboot": {
        "what": "The router restarted (or its logging service restarted).",
        "risk": "Restarts you didn't trigger can mean power interruptions, overheating, a firmware crash, or a scheduled reboot.",
        "steps": ["If you didn't restart it: check the power supply and that the router isn't overheating.",
                  "Check Administration → System → Reboot Scheduler isn't enabled unexpectedly.",
                  "Update to the latest firmware."]},
    "oom": {
        "what": "The router ran out of memory and the system had to kill running programs to keep going.",
        "risk": "Features can silently stop working (Wi-Fi, VPN, security) and the router may become unstable or reboot.",
        "steps": ["Reboot the router.",
                  "Disable features you don't use: Traffic Analyzer, AiProtection statistics, USB apps (Download Master, media server).",
                  "Update firmware. If it keeps happening, the router may be undersized for your network."]},
    "crash": {
        "what": "A program on the router, or its operating system, crashed.",
        "risk": "The affected feature stops until it's restarted. Repeated crashes point to a firmware bug or failing hardware.",
        "steps": ["Update to the latest firmware (Administration → Firmware Upgrade).",
                  "If one program keeps crashing after updating, back up settings and do a factory reset.",
                  "Persistent kernel errors can indicate failing hardware."]},
    "watchdog": {
        "what": "The router's watchdog noticed a service had stopped responding and restarted it.",
        "risk": "Brief interruptions of that feature. Frequent restarts of the same service indicate a firmware problem.",
        "steps": ["Update firmware.", "If one service restarts repeatedly, factory reset and reconfigure."]},
    "service_restarts": {
        "what": "The router restarted one of its internal services many times.",
        "risk": "Settings changes, AiMesh syncing and watchdogs all cause restarts. Dozens a day can cause short Wi-Fi or connection blips.",
        "steps": ["If you weren't changing settings, update firmware.",
                  "On AiMesh systems, make sure all nodes run the same firmware version."]},
    "thermal": {
        "what": "The router reported a high temperature.",
        "risk": "Heat causes slowdowns, reboots and a shorter hardware life.",
        "steps": ["Give the router space and airflow; keep it off carpets and out of closed cabinets.",
                  "Clean dust from the vents."]},
    "storage_error": {
        "what": "Errors reading or writing the USB drive attached to the router, or the router's internal JFFS storage.",
        "risk": "Files on the USB drive may be corrupted or the drive may be failing. JFFS errors can lose router scripts and statistics.",
        "steps": ["Back up the USB drive now, then check it on a computer (chkdsk / fsck).",
                  "Replace the drive if errors continue.",
                  "For JFFS errors: Administration → System → 'Format JFFS partition at next boot', then reboot."]},
    "new_device": {
        "what": "A device that hasn't been seen on your network before was given an IP address by the router.",
        "risk": "Usually a new phone, guest or smart-home gadget. An unknown device can also mean someone has your Wi-Fi password.",
        "steps": ["Check Network Map → Clients for the device name and MAC address.",
                  "If you don't recognise it, block it there and change your Wi-Fi password."]},
    "other_errors": {
        "what": "The router logged messages mentioning errors or failures that don't match any known problem pattern.",
        "risk": "Most are harmless chatter, but a message repeating many times can hint at a problem.",
        "steps": ["Read the log lines below; search the exact message online together with your router model if it repeats a lot."]},
}

def _ip_kind(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return None
    if a.is_global:
        return "public"
    if a.is_private or a.is_loopback or a.is_link_local:
        return "local"
    return "special"


def _span(first: str | None, last: str | None) -> str:
    try:
        a, b = datetime.fromisoformat(first), datetime.fromisoformat(last)
    except (TypeError, ValueError):
        return ""
    s = int((b - a).total_seconds())
    if s < 60:
        return "within a minute"
    if s < 3600:
        return f"over {s // 60} minutes"
    if s < 86400:
        h, m = divmod(s // 60, 60)
        return f"over {h} h {m:02d} min"
    return f"over {s // 86400} days"


def _when(ts: str | None) -> str:
    try:
        return datetime.fromisoformat(ts).strftime("%a %b %d, %H:%M")
    except (TypeError, ValueError):
        return "unknown time"


def _ports(values) -> str:
    out = []
    for p in sorted({int(v) for v in values if str(v).isdigit()}):
        out.append(f"{p} ({PORT_NAMES[p]})" if p in PORT_NAMES else str(p))
    return ", ".join(out)


def _device(by_ip: dict, by_mac: dict, ip: str | None = None, mac: str | None = None) -> str:
    d = (by_mac.get(mac.lower()) if mac else None) or (by_ip.get(ip) if ip else None)
    if not d:
        return ""
    name = d.get("hostname") or "an unnamed device"
    return f"{name} ({d['mac']}, {d['ip']})"


def explain(f: dict, devices: list[dict] | None = None) -> dict:
    """Return {'what','risk','facts':[...],'why_rating','steps':[...]} for one finding."""
    t = TEXT.get(f["rule"]) or {"what": f.get("description", ""), "risk": "",
                                "steps": [f["recommendation"]] if f.get("recommendation") else []}
    devices = devices or []
    by_ip = {d["ip"]: d for d in devices if d.get("ip")}
    by_mac = {d["mac"].lower(): d for d in devices if d.get("mac")}
    det = f.get("details") or {}
    key = f.get("key") if f.get("key") not in (None, "-") else None
    rule = _RULES.get(f["rule"])
    facts: list[str] = []

    # How often / when
    n = f.get("count", 0)
    span = _span(f.get("first_seen"), f.get("last_seen"))
    if n == 1:
        facts.append(f"Happened once, on {_when(f.get('last_seen'))}.")
    else:
        facts.append(f"Happened {n} times {span}, from {_when(f.get('first_seen'))} to {_when(f.get('last_seen'))}."
                     if span else f"Happened {n} times.")

    # Who: IP-keyed rules
    ip = key if rule and rule.key == "ip" else None
    if ip:
        kind = _ip_kind(ip)
        if kind == "public":
            facts.append(f"Source address {ip} is on the internet, outside your home network.")
        elif kind == "local":
            dev = _device(by_ip, by_mac, ip=ip)
            facts.append(f"Source address {ip} is inside your own network" +
                         (f": {dev}." if dev else ". Look it up in Network Map → Clients to see which device it is."))
    if f["rule"] == "upnp_mapping" and ip:
        ports = det.get("ports") or []
        protos = "/".join(det.get("protos") or []) or "TCP/UDP"
        if ports:
            facts.append(f"Port(s) opened to the internet: {_ports(ports)} ({protos}).")
        apps = [s.split("for:", 1)[1].strip() for s in f.get("samples", []) if "for:" in s]
        if apps:
            facts.append("Requested by app: " + ", ".join(sorted(set(apps))) + ".")

    # Who: MAC-keyed (Wi-Fi)
    if f["rule"] == "wifi_deauth" and key:
        dev = _device(by_ip, by_mac, mac=key)
        facts.append(f"Device: {dev}." if dev else f"Device MAC address: {key} (not seen in DHCP yet; check Network Map → Clients).")
        if det.get("ifaces"):
            facts.append("Wireless interface(s): " + ", ".join(det["ifaces"]) + ".")

    if f["rule"] == "new_device":
        facts.append(f"Name: {det.get('hostname') or 'none reported'} · MAC: {key} · IP: {det.get('ip')}.")

    # Rule-specific specifics
    if det.get("users"):
        facts.append("Usernames tried: " + ", ".join(det["users"][:10]) + ".")
    if f["rule"] == "port_scan" and det.get("dpts"):
        nports = det.get("distinct_ports") or len(det["dpts"])
        listed = _ports(det["dpts"][:15])
        facts.append(f"Ports probed ({nports} different): {listed}" + (" …" if nports > 15 else "") + ".")
    if f["rule"] == "syn_flood" and key:
        facts.append(f"Targeted port: {_ports([key])}.")
    if f["rule"] in ("pppd_fail", "dns_problems", "dhcp_pool") and key:
        facts.append(f"Reported reason: “{key}”.")
    elif det.get("reasons"):
        facts.append("Reported reason(s): " + "; ".join(det["reasons"][:5]) + ".")
    if det.get("domains"):
        doms = det["domains"]
        facts.append(f"Domains ({len(doms)}{'+' if len(doms) >= 50 else ''}): " + ", ".join(doms[:15]) + (" …" if len(doms) > 15 else "") + ".")
    if f["rule"] == "link_flap" and key:
        facts.append(f"Port: {key}.")
    if det.get("procs"):
        facts.append("Program(s) affected: " + ", ".join(det["procs"][:8]) + ".")
    if f["rule"] == "service_restarts" and key:
        facts.append(f"Service: {key}.")
    if f["rule"] == "other_errors" and key:
        facts.append(f"Logged by: {key}.")

    return {"what": t["what"], "risk": t["risk"], "facts": facts,
            "why_rating": why_rating(f, rule), "steps": t["steps"]}


def why_rating(f: dict, rule) -> str:
    sev = f["severity"].upper()
    det = f.get("details") or {}
    if f["rule"] == "new_device":
        return f"Rated {sev}: an unknown device on your network is worth a quick check."
    if f["rule"] == "other_errors":
        return f"Rated {sev}: informational, as it didn't match a known problem."
    if f["rule"] == "dns_filter_blocked":
        return f"Rated {sev}: you told the app {det.get('filter', 'an ad-blocking DNS')} is in use, so these are its blocks, not attacks."
    if rule is None:
        return f"Rated {sev}."
    if det.get("source", "").startswith("internet"):
        return f"Rated {sev} because it came from the internet, meaning this service on your router can be reached from outside your home."
    if f["rule"] == "port_scan" and det.get("distinct_ports"):
        return (f"Rated {sev} because one address probed {det['distinct_ports']} different ports, which is a deliberate scan"
                + (", and it came from inside your network." if _ip_kind(f.get("key")) == "local" else "."))
    if rule.escalate_at and f["count"] >= rule.escalate_at:
        return (f"Rated {sev} (one level above normal) because it happened {f['count']} times; "
                f"{rule.escalate_at} or more raises the rating.")
    reasons = {
        "critical": "this can mean the router is compromised or failing",
        "high": "this affects your security or connectivity right now",
        "medium": "worth looking into, but not an emergency",
        "low": "usually harmless; listed so you can spot patterns",
        "info": "for your information",
    }
    return f"Rated {sev}: {reasons.get(f['severity'], '')}."
