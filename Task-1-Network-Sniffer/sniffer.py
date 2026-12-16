from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

print("===== LIVE NETWORK PACKET SNIFFER =====")
print("Capturing 10 live packets... (Open any website in your browser)\n")

# Convert protocol number to name
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}

packet_count = 0

def analyze_packet(packet):
    global packet_count
    if packet.haslayer(IP):
        packet_count += 1
        print("=" * 60)
        print(f"Packet #{packet_count}")
        print("Source IP      :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)

        proto_num = packet[IP].proto
        proto_name = PROTOCOLS.get(proto_num, "Other")
        print(f"Protocol       : {proto_name} ({proto_num})")

        # Ports (TCP/UDP)
        if packet.haslayer(TCP):
            print("Source Port    :", packet[TCP].sport)
            print("Dest Port      :", packet[TCP].dport)
            print("TCP Flags      :", packet[TCP].flags)
        elif packet.haslayer(UDP):
            print("Source Port    :", packet[UDP].sport)
            print("Dest Port      :", packet[UDP].dport)

        print("Packet Size    :", len(packet), "bytes")

        # Payload
        if packet.haslayer(Raw):
            print("Payload        :", packet[Raw].load[:60])
        else:
            print("Payload        : No Raw Data")

        print("\nPacket Summary :", packet.summary())

sniff(prn=analyze_packet, count=10)

print("\n===== Capture Complete =====")