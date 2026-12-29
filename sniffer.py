from scapy.all import sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, Raw

def show(pkt):
    if IP in pkt:
        ip, number = pkt[IP], pkt[IP].proto
    elif IPv6 in pkt:
        ip, number = pkt[IPv6], pkt[IPv6].nh
    else:
        return

    if TCP in pkt:
        proto = f"TCP {pkt[TCP].sport} -> {pkt[TCP].dport}"
    elif UDP in pkt:
        proto = f"UDP {pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif ICMP in pkt:
        proto = "ICMP"
    elif number == 58:
        proto = "ICMPv6"
    else:
        proto = f"Protocol {number}"

    print(f"{ip.src} -> {ip.dst} | {proto}")
    if Raw in pkt:
        print(f"   Payload: {pkt[Raw].load[:60]}")

print("Capturing for 60 seconds...")
packets = sniff(prn=show, timeout=60)
wrpcap("capture.pcap", packets)
print(f"Saved {len(packets)} packets to capture.pcap")
