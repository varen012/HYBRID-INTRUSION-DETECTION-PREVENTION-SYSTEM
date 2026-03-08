import time
from scapy.all import rdpcap, sniff, IP, TCP, UDP, ICMP, Raw
import pyshark

def read_pcap(filepath):
    """
    Reads a PCAP file and yields packet dictionaries.
    Uses Scapy for packet parsing.
    Yields:
        dict: Packet information containing src/dst IPs, ports, protocol, payload, etc.
    """
    try:
        # Load packets into memory - for massive pcaps, an iterative reader would be better
        packets = rdpcap(filepath)
        for pkt in packets:
            parsed = _parse_packet(pkt)
            if parsed:
                yield parsed
    except Exception as e:
        print(f"Error reading pcap with Scapy: {e}")

def capture_live(interface, callback):
    """
    Captures live traffic on the specified interface using Scapy.
    Args:
        interface (str): The network interface to sniff on (e.g., 'eth0', 'Wi-Fi')
        callback (func): A function to call with each parsed packet dictionary.
    """
    def packet_handler(pkt):
        parsed = _parse_packet(pkt)
        if parsed and callback:
            callback(parsed)

    try:
        # Start sniffing indefinitely without storing packets in memory
        sniff(iface=interface, prn=packet_handler, store=0)
    except Exception as e:
        print(f"Error capturing live traffic on {interface}: {e}")

def _parse_packet(pkt):
    """
    Helper function to safely extract fields from a Scapy packet.
    Handles malformed packets gracefully by catching exceptions.
    Returns:
        dict: Parsed packet info, or None if completely malformed.
    """
    try:
        # Base packet structure
        parsed = {
            'timestamp': float(pkt.time),
            'length': len(pkt),
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'protocol': None,
            'payload': b'',
            'flags': ''
        }
        
        # Check if IP layer exists extract IPs and Protocol
        if IP in pkt:
            parsed['src_ip'] = pkt[IP].src
            parsed['dst_ip'] = pkt[IP].dst
            parsed['protocol'] = pkt[IP].proto  # 6=TCP, 17=UDP, 1=ICMP
            
            # Transport Layer: TCP
            if TCP in pkt:
                parsed['src_port'] = pkt[TCP].sport
                parsed['dst_port'] = pkt[TCP].dport
                parsed['flags'] = str(pkt[TCP].flags)
                # Extract payload if it exists
                if Raw in pkt:
                    parsed['payload'] = pkt[TCP].payload.load
                    
            # Transport Layer: UDP
            elif UDP in pkt:
                parsed['src_port'] = pkt[UDP].sport
                parsed['dst_port'] = pkt[UDP].dport
                # Extract payload if it exists
                if Raw in pkt:
                    parsed['payload'] = pkt[UDP].payload.load
                    
            # Network Layer: ICMP
            elif ICMP in pkt:
                # ICMP doesn't have ports
                if Raw in pkt:
                    parsed['payload'] = pkt[ICMP].payload.load
                    
        return parsed
    except Exception as e:
        # Gracefully handle any unexpected packet structures
        return None