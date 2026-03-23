
from scapy.all import get_if_list, get_if_hwaddr, conf, sniff, DNS, DNSQR
import time

print("=== All available interfaces ===")
for i, iface in enumerate(get_if_list()):
    print(f"[{i}] {iface}")

print("\n=== Scapy default interface ===")
print(conf.iface)