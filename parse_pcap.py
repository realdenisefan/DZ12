#!/usr/bin/env python3
"""
parse_pcap.py
Извлекает:
 - DNS-запросы (включая время, src, dst, имя запроса и ответы если есть)
 - Список уникальных IP
 - Счётчики соединений (flows) по 5-ке (src,sport,dst,dport,proto)
 - DHCP/BOOTP сообщения (если встречаются)
 - Строит PNG-график количества DNS-запросов по времени (агрегация по минутам)

Использует scapy (чтение пакетов), pandas (сводки / агрегация) и matplotlib (график).
"""
import sys
import os
import csv
import json
from collections import defaultdict
from datetime import datetime
import argparse

try:
    # scapy import
    from scapy.all import PcapReader, DNS, DNSQR, DNSRR, DHCP, BOOTP, IP, IPv6, UDP, TCP
except Exception as e:
    print("Ошибка импорта scapy:", e)
    print("Установите scapy: pip install scapy")
    sys.exit(1)

try:
    import pandas as pd
    import matplotlib.pyplot as plt
except Exception as e:
    print("Необходимые библиотеки pandas/matplotlib не установлены:", e)
    print("Установите: pip install pandas matplotlib")
    sys.exit(1)


def ts_to_iso(ts):
    try:
        return datetime.utcfromtimestamp(float(ts)).isoformat() + "Z"
    except Exception:
        return str(ts)


def extract_dns_answers(dns_layer):
    """Пытаемся собрать ответы из слоя DNS (без жёсткой зависимости от структуры)."""
    answers = []
    try:
        an = dns_layer.an
        # an может быть None, DNSRR или связкой DNSRR->payload
        current = an
        # Пройти по payload-цепочке
        while current:
            if isinstance(current, DNSRR):
                # rdata может быть None для некоторых типов
                r = getattr(current, "rdata", None)
                if r is None:
                    # как fallback: собрать поле rdata как строку через repr
                    answers.append(repr(current))
                else:
                    answers.append(str(r))
            else:
                # попытка приведения к строке (защитная)
                answers.append(str(current))
            # переход к следующему RR в payload
            try:
                if hasattr(current, 'payload') and current.payload:
                    # если payload - это ещё DNSRR, продолжим
                    current = current.payload
                    # но если payload содержит служебные поля, защитимся от бесконечного цикла
                    if current is an:
                        break
                else:
                    break
            except Exception:
                break
    except Exception:
        pass
    return answers


def parse_pcap(path, outdir='outputs'):
    os.makedirs(outdir, exist_ok=True)

    dns_rows = []
    dhcp_rows = []
    ips = set()
    flows = defaultdict(int)

    print("Открываю:", path)
    try:
        reader = PcapReader(path)
    except Exception as e:
        print("Не удалось открыть pcap pcapng через scapy:", e)
        print("Если файл pcapng не читается, попробуйте использовать исходный parse_pcap.py (pyshark) или конвертирую pcapng->pcap.")
        sys.exit(1)

    count = 0
    for pkt in reader:
        count += 1
        # временная метка
        ts = getattr(pkt, 'time', None)
        ts_iso = ts_to_iso(ts) if ts is not None else ''

        # IP адреса
        src = dst = None
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            ips.add(src); ips.add(dst)
        elif IPv6 in pkt:
            src = pkt[IPv6].src
            dst = pkt[IPv6].dst
            ips.add(src); ips.add(dst)

        # Транспортный уровень
        proto = None
        sport = None
        dport = None
        if UDP in pkt:
            proto = 'UDP'
            sport = getattr(pkt[UDP], 'sport', None)
            dport = getattr(pkt[UDP], 'dport', None)
        elif TCP in pkt:
            proto = 'TCP'
            sport = getattr(pkt[TCP], 'sport', None)
            dport = getattr(pkt[TCP], 'dport', None)

        if src and dst and proto:
            key = (src, sport or '', dst, dport or '', proto)
            flows[key] += 1

        # DNS
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            qname = ''
            qtype = ''
            try:
                if dns.qd and isinstance(dns.qd, DNSQR):
                    qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
                    qtype = getattr(dns.qd, 'qtype', '')
            except Exception:
                pass
            answers = extract_dns_answers(dns)
            dns_rows.append({
                'timestamp': ts_iso,
                'src': src or '',
                'dst': dst or '',
                'query_name': qname,
                'query_type': qtype,
                'response': ";".join(answers) if answers else ''
            })

        # DHCP / BOOTP
        if pkt.haslayer(DHCP) or pkt.haslayer(BOOTP):
            try:
                boot = pkt[BOOTP] if pkt.haslayer(BOOTP) else None
                dhcp = pkt[DHCP] if pkt.haslayer(DHCP) else None
                chaddr = getattr(boot, 'chaddr', '') if boot is not None else ''
                op = getattr(boot, 'op', '') if boot is not None else ''
                options = {}
                if dhcp and isinstance(dhcp.options, list):
                    for opt in dhcp.options:
                        if isinstance(opt, tuple) and len(opt) == 2:
                            options[str(opt[0])] = opt[1]
                dhcp_rows.append({'timestamp': ts_iso, 'op': op, 'chaddr': str(chaddr), 'options': options})
            except Exception:
                pass

    reader.close()
    print(f"Прочитано пакетов: {count}")

    # Сохранение CSV/JSON
    # DNS -> csv + json
    dns_csv = os.path.join(outdir, 'dns_queries.csv')
    with open(dns_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['timestamp','src','dst','query_name','query_type','response'])
        writer.writeheader()
        for r in dns_rows:
            writer.writerow(r)

    with open(os.path.join(outdir, 'dns_queries.json'), 'w', encoding='utf-8') as f:
        json.dump(dns_rows, f, ensure_ascii=False, indent=2)

    # IPs
    with open(os.path.join(outdir, 'ips.csv'), 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['ip'])
        for ip in sorted(ips):
            writer.writerow([ip])

    # Flows
    with open(os.path.join(outdir, 'connections.csv'), 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['src','sport','dst','dport','proto','count'])
        for (src,sport,dst,dport,proto), cnt in sorted(flows.items(), key=lambda x: -x[1]):
            writer.writerow([src, sport, dst, dport, proto, cnt])

    # DHCP
    with open(os.path.join(outdir, 'dhcp_messages.json'), 'w', encoding='utf-8') as f:
        json.dump(dhcp_rows, f, ensure_ascii=False, indent=2)

    print("Сохранены файлы в", outdir)
    print("DNS-запросов найдено:", len(dns_rows))
    print("Уникальных IP:", len(ips))
    print("Уникальных flows:", len(flows))
    # Визуализация: DNS по времени (аггрегация по минутам)
    try:
        if dns_rows:
            df = pd.DataFrame(dns_rows)
            # нормализуем timestamp
            df['ts'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df = df.dropna(subset=['ts'])
            df = df.set_index('ts')
            # агрегация по интервалу 1 минута
            counts = df['query_name'].resample('1T').count()
            figpath = os.path.join(outdir, 'dns_per_minute.png')
            plt.figure(figsize=(10,4))
            counts.plot(legend=False)
            plt.title("DNS queries per minute")
            plt.xlabel("time (UTC)")
            plt.ylabel("queries")
            plt.tight_layout()
            plt.savefig(figpath)
            plt.close()
            print("График сохранён в", figpath)
    except Exception as e:
        print("Ошибка при построении графика:", e)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Альтернативный парсер pcap/pcapng (scapy)")
    parser.add_argument('pcap', help='путь к файлу .pcap или .pcapng')
    parser.add_argument('--out', default='outputs', help='папка для результатов')
    args = parser.parse_args()
    parse_pcap(args.pcap, args.out)