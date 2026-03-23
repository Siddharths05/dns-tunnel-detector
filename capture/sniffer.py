from scapy.all import sniff, DNS, DNSQR, IP, get_if_list, conf
from datetime import datetime
import threading
import queue

packet_queue = queue.Queue(maxsize=1000)

def get_best_interface():
    """Pick the first non-loopback interface that looks real."""
    interfaces = get_if_list()
    for iface in interfaces:
        # Skip loopback
        if 'loopback' in iface.lower() or 'lo' == iface.lower():
            continue
        return iface
    return interfaces[0] if interfaces else None

def extract_features(packet):
    if not (packet.haslayer(DNS) and packet.haslayer(DNSQR)):
        return None
    dns_layer = packet[DNS]
    if dns_layer.qr != 0:
        return None
    query_name = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
    query_type = packet[DNSQR].qtype
    src_ip = packet[IP].src if packet.haslayer(IP) else 'unknown'
    type_map = {1:'A', 2:'NS', 5:'CNAME', 15:'MX',
                16:'TXT', 28:'AAAA', 255:'ANY', 43:'NULL'}
    return {
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'src_ip':    src_ip,
        'domain':    query_name,
        'type':      type_map.get(query_type, str(query_type)),
        'length':    len(query_name),
        'raw_type':  query_type,
    }

def on_packet(packet):
    features = extract_features(packet)
    if features:
        try:
            packet_queue.put_nowait(features)
        except queue.Full:
            pass

def start_sniffing(interface=None):
    def _run():
        iface = interface or get_best_interface()
        print(f"[*] Sniffing on interface: {iface}")
        sniff(
            iface=iface,
            filter="udp port 53",
            prn=on_packet,
            store=0,
        )
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    print("[*] Sniffer thread started")