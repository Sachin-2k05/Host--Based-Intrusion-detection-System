from scapy.all import sniff, IP, TCP, UDP, ARP
import detection

def packet_callback(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        if packet.haslayer(TCP):
            detection.log_activity(f"TCP Packet: {src_ip} -> {dst_ip}, Port {packet[TCP].dport}")
        elif packet.haslayer(UDP):
            detection.log_activity(f"UDP Packet: {src_ip} -> {dst_ip}, Port {packet[UDP].dport}")
        elif packet.haslayer(ARP):
            detection.log_activity(f"ARP Packet: {src_ip} -> {dst_ip} (Possible ARP Spoofing)")

def start_packet_sniffing():
    sniff(prn=packet_callback, store=False)
