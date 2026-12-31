"""Network packet capture forensic analyzer (Scapy with safe fallback)."""

from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Any

SUSPICIOUS_PORTS = {
    4444: "Metasploit / Reverse Shell Default",
    1337: "Common Backdoor / C2 Port",
    5555: "Android ADB / Remote Shell",
    6667: "IRC Botnet / C2 Channel",
    6666: "Suspicious IRC / Backdoor",
    9001: "Tor / Relay Traffic",
    3389: "RDP Remote Access",
    445: "SMB Lateral Movement",
    22: "SSH Remote Access",
    23: "Unencrypted Telnet",
    21: "Unencrypted FTP",
}

CLEARTEXT_PORTS = {21, 23, 80, 110, 143}


def analyze_network(file_path: str | Path, original_filename: str) -> dict[str, Any]:
    start = time.monotonic()
    path = Path(file_path)
    logs: list[str] = [
        "[TRACE FORENSIC ENGINE :: NETWORK ANALYZER]",
        f"> Target capture: {original_filename}",
        "> Loading packet capture with Scapy...",
    ]
    findings: list[dict[str, Any]] = []

    try:
        from scapy.all import DNS, DNSQR, IP, IPv6, Raw, TCP, UDP, rdpcap  # type: ignore

        packets = rdpcap(str(path))
        logs.append(f"> Decoded {len(packets)} packet(s) from capture.")
    except ImportError:
        logs.append("> [WARN] Scapy library is not installed.")
        return {
            "analyzer_type": "network",
            "status": "unavailable",
            "risk_level": "info",
            "summary": "Scapy is required for packet capture inspection and is not installed in this environment.",
            "findings": [],
            "metadata_json": {"tool_required": "scapy"},
            "execution_logs": logs,
            "external_tool_used": "Scapy (unavailable)",
            "tool_available": False,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "ioc_text": "",
        }
    except Exception as exc:
        logs.append(f"> [ERROR] Failed to parse PCAP/PCAPNG: {exc}")
        return {
            "analyzer_type": "network",
            "status": "failed",
            "risk_level": "info",
            "summary": f"Could not decode packet capture '{original_filename}': {exc}",
            "findings": [],
            "metadata_json": {},
            "execution_logs": logs,
            "external_tool_used": "Scapy",
            "tool_available": True,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "ioc_text": "",
        }

    protocols: Counter[str] = Counter()
    src_ips: Counter[str] = Counter()
    dst_ips: Counter[str] = Counter()
    dst_ports: Counter[int] = Counter()
    dns_queries: Counter[str] = Counter()
    connections: dict[tuple[str, str, int, str], dict[str, Any]] = {}
    ioc_fragments: list[str] = []
    syn_scan_tracker: dict[str, set[int]] = {}
    cleartext_hits = 0
    total_bytes = 0

    for pkt in packets[:20000]:
        pkt_len = len(pkt)
        total_bytes += pkt_len
        src_ip = dst_ip = None
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst

        proto_name = "OTHER"
        dport = 0
        if pkt.haslayer(TCP):
            proto_name = "TCP"
            dport = int(pkt[TCP].dport)
            sport = int(pkt[TCP].sport)
            if dport == 443 or sport == 443:
                proto_name = "TLS/HTTPS"
            elif dport == 80 or sport == 80:
                proto_name = "HTTP"
                cleartext_hits += 1
            elif dport == 22 or sport == 22:
                proto_name = "SSH"
            elif dport == 445 or sport == 445:
                proto_name = "SMB"
            elif dport in CLEARTEXT_PORTS:
                cleartext_hits += 1
            # SYN scan tracking
            flags = int(pkt[TCP].flags)
            if src_ip and (flags & 0x02) and not (flags & 0x10):
                syn_scan_tracker.setdefault(src_ip, set()).add(dport)
        elif pkt.haslayer(UDP):
            proto_name = "UDP"
            dport = int(pkt[UDP].dport)
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                proto_name = "DNS"
                try:
                    qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                    if qname:
                        dns_queries[qname] += 1
                        ioc_fragments.append(qname)
                except Exception:
                    pass
        elif pkt.haslayer(IP) and pkt[IP].proto == 1:
            proto_name = "ICMP"

        protocols[proto_name] += 1
        if src_ip:
            src_ips[src_ip] += 1
            ioc_fragments.append(src_ip)
        if dst_ip:
            dst_ips[dst_ip] += 1
            ioc_fragments.append(dst_ip)
        if dport:
            dst_ports[dport] += 1

        if src_ip and dst_ip:
            key = (src_ip, dst_ip, dport, proto_name)
            entry = connections.get(key)
            if entry:
                entry["packets"] += 1
                entry["bytes"] += pkt_len
            else:
                if len(connections) < 200:
                    connections[key] = {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dport,
                        "protocol": proto_name,
                        "packets": 1,
                        "bytes": pkt_len,
                        "suspicious": dport in SUSPICIOUS_PORTS,
                    }

        if pkt.haslayer(Raw):
            raw_bytes = bytes(pkt[Raw].load)[:512]
            text = raw_bytes.decode("ascii", errors="ignore")
            if any(k in text.lower() for k in ("host:", "user-agent:", "get /", "post /", "pass ")):
                ioc_fragments.append(text)

    # Suspicious port checks
    flagged_ports = [p for p in dst_ports if p in {4444, 1337, 5555, 6667, 6666, 9001, 23, 21}]
    for p in flagged_ports[:5]:
        findings.append({
            "title": f"Traffic on High-Risk Port {p} ({SUSPICIOUS_PORTS.get(p, 'Unusual Port')})",
            "severity": "critical" if p in {4444, 1337, 6667, 6666} else "high",
            "category": "Suspicious Traffic",
            "description": f"Observed {dst_ports[p]} packet(s) destined for port {p}, commonly associated with {SUSPICIOUS_PORTS.get(p, 'anomalous service activity')}.",
            "evidence_detail": f"dst_port={p}, packets={dst_ports[p]}",
        })
        logs.append(f"> [ALERT] Port {p} traffic observed ({dst_ports[p]} packets)")

    # Port scan detection
    for scanner_ip, ports_set in syn_scan_tracker.items():
        if len(ports_set) >= 6:
            findings.append({
                "title": "Potential TCP SYN Port Scan Detected",
                "severity": "high",
                "category": "Reconnaissance",
                "description": f"Host {scanner_ip} sent SYN packets to {len(ports_set)} distinct destination port(s).",
                "evidence_detail": f"src={scanner_ip}, unique_ports={sorted(list(ports_set))[:12]}",
            })
            logs.append(f"> [ALERT] Port scan pattern from {scanner_ip} ({len(ports_set)} ports)")

    # Suspicious DNS domains
    susp_dns = [d for d in dns_queries if any(t in d.lower() for t in (".xyz", ".top", ".tk", ".ru", ".pw", "c2", "exfil", "beacon", "update-")) or len(d) > 48]
    if susp_dns:
        findings.append({
            "title": "Suspicious DNS Query / Potential C2 or Tunneling",
            "severity": "high",
            "category": "Command & Control",
            "description": f"Identified {len(susp_dns)} DNS query(ies) matching high-risk TLDs, C2 keywords, or unusually long subdomain labels.",
            "evidence_detail": ", ".join(susp_dns[:6]),
        })
        logs.append(f"> [WARN] {len(susp_dns)} suspicious DNS domain(s): {', '.join(susp_dns[:4])}")

    if cleartext_hits > 0:
        findings.append({
            "title": "Unencrypted Cleartext Protocol Traffic",
            "severity": "medium",
            "category": "Protocol Security",
            "description": f"Observed {cleartext_hits} packet(s) over cleartext protocols (HTTP/FTP/Telnet/POP3/IMAP).",
            "evidence_detail": f"cleartext_packets={cleartext_hits}",
        })

    # Combine talkers
    all_talkers = Counter()
    all_talkers.update(src_ips)
    all_talkers.update(dst_ips)

    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "info"
    for f in findings:
        if sev_rank.get(f["severity"], 0) > sev_rank.get(highest, 0):
            highest = f["severity"]

    elapsed_ms = int((time.monotonic() - start) * 1000)
    logs.append(f"> Protocols: {dict(protocols)}")
    logs.append(f"> DNS queries: {len(dns_queries)} unique | Connections: {len(connections)}")
    logs.append(f"> Network forensic analysis completed in {elapsed_ms} ms.")

    return {
        "analyzer_type": "network",
        "status": "completed",
        "risk_level": highest,
        "summary": f"Decoded {len(packets)} packets ({total_bytes} bytes) across {len(protocols)} protocol(s), {len(dns_queries)} unique DNS query(ies), and {len(connections)} flows. Flagged {len(findings)} traffic indicator(s).",
        "findings": findings,
        "metadata_json": {
            "packet_count": len(packets),
            "total_bytes": total_bytes,
            "protocols": dict(protocols.most_common()),
            "top_talkers": [{"ip": ip, "packets": cnt} for ip, cnt in all_talkers.most_common(12)],
            "src_ips": [{"ip": ip, "packets": cnt} for ip, cnt in src_ips.most_common(10)],
            "dst_ips": [{"ip": ip, "packets": cnt} for ip, cnt in dst_ips.most_common(10)],
            "dst_ports": [{"port": p, "packets": cnt, "service_note": SUSPICIOUS_PORTS.get(p, "")} for p, cnt in dst_ports.most_common(15)],
            "dns_queries": [{"domain": d, "count": cnt, "suspicious": d in susp_dns} for d, cnt in dns_queries.most_common(40)],
            "connections": sorted(connections.values(), key=lambda c: c["packets"], reverse=True)[:80],
        },
        "execution_logs": logs,
        "external_tool_used": "Scapy",
        "tool_available": True,
        "duration_ms": elapsed_ms,
        "ioc_text": "\n".join(ioc_fragments[:1000]),
    }
