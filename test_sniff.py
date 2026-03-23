
from scapy.all import sniff, DNS, DNSQR, get_if_list
import threading

def try_iface(iface):
    print(f"[*] Trying: {iface}")
    def on_pkt(pkt):
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            name = pkt[DNSQR].qname.decode('utf-8', errors='ignore')
            print(f"[HIT] Interface={iface} | Domain={name}")
    try:
        sniff(iface=iface, filter="udp port 53", prn=on_pkt, timeout=5, store=0)
    except Exception as e:
        print(f"[ERR] {iface} -> {e}")


for iface in get_if_list():
    try_iface(iface)