#!/usr/bin/env python3
import sys
from pathlib import Path
from collections import defaultdict, Counter
from datetime import datetime
import csv
import statistics

try:
    from scapy.all import PcapReader, TCP, UDP, IP, IPv6, DNS, BOOTP, DHCP, Raw
except Exception as e:
    print("Ошибка импорта scapy:", e)
    print("Установите scapy: pip install scapy")
    sys.exit(1)

# Параметры детекции
SCAN_PORT_THRESHOLD = 20        # уникальных dst-портов за WINDOW -> подозрение на сканирование
SCAN_WINDOW_SECONDS = 60
BEACON_MIN_CALLS = 5            # минимум звонков для проверки beaconing
BEACON_MAX_STD_SECONDS = 2.0    # низкое стандартное отклонение интервалов -> beacon-like
TOP_TALKERS_N = 10
SYN_FLOOD_THRESHOLD = 50        # SYN-only count threshold
#

def ts_to_float(pkt):
    # scapy packs have time attribute
    return getattr(pkt, 'time', None)

def tcp_flags_is_syn_only(tcp):
    # флаги TCP в scapy - целое, проверим SYN без ACK
    try:
        flags = int(tcp.flags)
        SYN = 0x02
        ACK = 0x10
        return (flags & SYN) and not (flags & ACK)
    except Exception:
        return False

def payload_bytes(pkt):
    if pkt.haslayer(Raw):
        try:
            return bytes(pkt[Raw].load)
        except Exception:
            return b''
    return b''

def http_download_heuristic(payload: bytes):
    # простая эвристика: наличие строк с .exe/.zip в GET/POST/uri либо content-type/ disposition
    low = payload.lower()
    if not low:
        return False, ''
    if b'.exe' in low or b'.zip' in low:
        return True, "contains .exe/.zip"
    if b'content-type:' in low and b'application/octet-stream' in low:
        return True, "content-type octet-stream"
    if b'content-disposition:' in low and (b'.exe' in low or b'.zip' in low):
        return True, "content-disposition indicates exe/zip"
    if b'user-agent:' in low and (b'curl' in low or b'wget' in low):
        return True, "suspicious user-agent"
    return False, ''

def try_extract_sni_from_tls_client_hello(payload: bytes):
    # Простая эвристика: ищем Server Name extension ASCII внутри TLS ClientHello raw bytes.
    # Это ненадёжно, но даёт пример альтернативного подхода (pyshark всё же точнее).
    if not payload or len(payload) < 5:
        return None
    # ищем ASCII "server_name" или похожие шаблоны
    try:
        idx = payload.find(b'server_name')
        if idx != -1:
            # возвращаем кусок рядом (utf-8 best-effort)
            start = max(0, idx-32)
            end = min(len(payload), idx+128)
            snippet = payload[start:end]
            try:
                return snippet.decode(errors='replace')
            except:
                return None
    except Exception:
        pass
    return None

def analyze_pcap(path: Path):
    if not path.exists():
        print("Файл не найден:", path)
        return

    out_dir = Path('outputs')
    out_dir.mkdir(exist_ok=True)

    # контейнеры
    ip_counts = Counter()
    flow_counts = Counter()
    src_to_dstports = defaultdict(list)   # src -> list of (dstport, ts)
    src_syn_only = Counter()
    http_alerts = []
    tls_snis = defaultdict(list)
    dns_counts = Counter()
    dns_nxdomain = []
    dhcp_msgs = defaultdict(int)
    per_pair_times = defaultdict(list)
    alerts = []

    print("Reading pcap:", path)
    reader = PcapReader(str(path))
    pkt_count = 0
    for pkt in reader:
        pkt_count += 1
        ts = ts_to_float(pkt)
        if ts is None:
            continue
        ts_dt = datetime.utcfromtimestamp(ts)

        # IP addresses
        src = dst = None
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src = pkt[IPv6].src
            dst = pkt[IPv6].dst

        if src:
            ip_counts[src] += 1
        if dst:
            ip_counts[dst] += 0

        # transport
        sport = dport = None
        proto = 'OTHER'
        if pkt.haslayer(TCP):
            proto = 'TCP'
            tcp = pkt[TCP]
            sport = getattr(tcp, 'sport', None)
            dport = getattr(tcp, 'dport', None)
            if tcp_flags_is_syn_only(tcp) and src:
                src_syn_only[src] += 1
            # raw payload
            pl = payload_bytes(pkt)
            is_dl, reason = http_download_heuristic(pl)
            if is_dl:
                alerts.append(("HTTP_DOWNLOAD", ts_dt.isoformat(), src or '', dst or '', reason))
                http_alerts.append((ts_dt.isoformat(), src, dst, reason))
            # TLS SNI attempt (ClientHello)
            sni_guess = try_extract_sni_from_tls_client_hello(pl)
            if sni_guess:
                tls_snis[sni_guess].append((ts, src, dst))
                # flag odd-looking SNI (simple heuristic)
                if any(ch.isdigit() for ch in sni_guess) and b'.' in pl:
                    alerts.append(("SNI_ODD", ts_dt.isoformat(), src or '', dst or '', sni_guess[:80]))
        elif pkt.haslayer(UDP):
            proto = 'UDP'
            udp = pkt[UDP]
            sport = getattr(udp, 'sport', None)
            dport = getattr(udp, 'dport', None)
        elif pkt.haslayer(BOOTP) or pkt.haslayer(DHCP):
            # DHCP/BOOTP
            proto = 'BOOT'
            if pkt.haslayer(DHCP):
                try:
                    options = pkt[DHCP].options
                    # options is list of tuples in scapy; find message-type
                    for o in options:
                        if isinstance(o, tuple) and o[0] == 'message-type':
                            dhcp_msgs[str(o[1])] += 1
                except Exception:
                    pass

        # flows & per_pair times
        key = (src or '', sport or '', dst or '', dport or '', proto)
        flow_counts[key] += 1
        if src and dst:
            per_pair_times[(src,dst,proto)].append(ts)

        # scanning info
        if src and dport:
            try:
                dp_int = int(dport)
            except Exception:
                dp_int = dport
            src_to_dstports[src].append((dport, ts))

        # DNS
        if pkt.haslayer(DNS):
            try:
                dns = pkt[DNS]
                # scapy DNS.qr = 0 query, 1 response; rcode in header
                qname = getattr(dns, 'qd', None)
                if qname and hasattr(qname, 'qname'):
                    dns_counts[getattr(qname, 'qname').decode() if isinstance(getattr(qname, 'qname'), bytes) else str(getattr(qname, 'qname'))] += 1
                rcode = getattr(dns, 'rcode', None)
                if rcode is not None:
                    # rcode 3 == NXDOMAIN in DNS header
                    if int(rcode) == 3:
                        dns_nxdomain.append((ts_dt.isoformat(), src or '', str(qname)))
                        alerts.append(("DNS_NXDOMAIN", ts_dt.isoformat(), src or '', dst or '', str(qname)))
            except Exception:
                pass

    reader.close()
    print(f"Packets processed: {pkt_count}")

    # --- analyze scan behaviour ---
    scan_reports = []
    for src, ports_ts in src_to_dstports.items():
        unique_ports = {p for p,t in ports_ts}
        if len(unique_ports) >= SCAN_PORT_THRESHOLD:
            times = [t for p,t in ports_ts]
            duration = max(times) - min(times) if times else 0
            if duration <= SCAN_WINDOW_SECONDS:
                scan_reports.append((src, len(unique_ports), duration))
                alerts.append(("PORT_SCAN", datetime.utcfromtimestamp(min(times)).isoformat(), src, '', f"unique_ports={len(unique_ports)},duration_s={duration}"))

    # --- beaconing detection ---
    beacon_reports = []
    for pair, times in per_pair_times.items():
        if len(times) >= BEACON_MIN_CALLS:
            times_sorted = sorted(times)
            intervals = [t2 - t1 for t1,t2 in zip(times_sorted, times_sorted[1:])]
            if intervals:
                mean = statistics.mean(intervals)
                std = statistics.pstdev(intervals) if len(intervals) > 0 else 0
                if std <= BEACON_MAX_STD_SECONDS and mean > 0:
                    src,dst,proto = pair
                    beacon_reports.append((src,dst,proto,len(times_sorted),mean,std))
                    alerts.append(("BEACON", datetime.utcfromtimestamp(times_sorted[0]).isoformat(), src, dst, proto, f"count={len(times_sorted)},mean={mean:.2f},std={std:.2f}"))

    # --- SYN flood detection ---
    syn_reports = []
    for src, count in src_syn_only.items():
        if count >= SYN_FLOOD_THRESHOLD:
            syn_reports.append((src,count))
            alerts.append(("SYN_FLOOD", datetime.utcfromtimestamp(0).isoformat(), src, '', f"syn_only_count={count}"))

    # --- write outputs (same formats as original script) ---
    suspicious_out = out_dir / 'suspicious_activity.csv'
    with suspicious_out.open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['type','timestamp','src','dst','proto_or_field','note'])
        for a in alerts:
            t = a[0]
            rest = a[1:]
            # pad to 4 fields after type
            while len(rest) < 4:
                rest = rest + ('',)
            w.writerow((t,)+tuple(rest[:4]))

    top_talkers = ip_counts.most_common(TOP_TALKERS_N)
    with (out_dir / 'top_talkers.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['ip','count'])
        for ip,c in top_talkers:
            w.writerow([ip,c])

    with (out_dir / 'scan_summary.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['src','unique_ports','duration_s'])
        for r in scan_reports:
            w.writerow(r)

    with (out_dir / 'alerts.log').open('w', encoding='utf-8') as f:
        for a in alerts:
            f.write(str(a) + "\n")

    print("Saved suspicious_activity:", suspicious_out)
    print("Saved alerts.log and auxiliary CSVs (top_talkers, scan_summary).")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python suspicious_detector_alt.py <file.pcap|file.pcapng>")
        sys.exit(1)
    analyze_pcap(Path(sys.argv[1]))