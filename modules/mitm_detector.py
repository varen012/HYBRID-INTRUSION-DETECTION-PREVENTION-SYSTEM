import time

class MitmDetector:
    """
    Detects Man-in-the-Middle (MITM) attacks, specifically via ARP spoofing.
    Maintains an internal ARP table to detect MAC address changes and anomalies.
    """
    def __init__(self, config=None):
        # Configuration can be passed if needed in the future
        self.config = config or {}
        # Internal ARP table: { ip_address: mac_address }
        self.arp_table = {}
        # Track ARP requests: { ip_address: timestamp }
        self.pending_requests = {}
        # Optionally set a known gateway IP to detect gateway impersonation specifically
        self.gateway_ip = self.config.get('gateway_ip')
        self.gateway_mac = self.config.get('gateway_mac')

    def analyze(self, packet_dict):
        """
        Analyzes a packet for MITM characteristics (ARP Spoofing/Poisoning).
        Args:
            packet_dict (dict): The parsed packet data containing ARP info if available.
        Returns:
            dict: An alert dictionary if an attack is detected, None otherwise.
        """
        if not packet_dict:
            return None
            
        current_time = packet_dict.get('timestamp', time.time())
        
        # Check if the packet dictionary has ARP-specific fields
        # Note: pcap_reader.py would need to extract these fields for this to hit from raw packets
        # For CIC-IDS-2017, ARP is usually not in the flow level, so this module is more
        # geared towards raw packets.
        arp_op = packet_dict.get('arp_op') # 1 = Request, 2 = Reply
        arp_src_ip = packet_dict.get('arp_src_ip')
        arp_src_mac = packet_dict.get('arp_src_mac')
        arp_dst_ip = packet_dict.get('arp_dst_ip')
        
        if not (arp_op and arp_src_ip and arp_src_mac):
            return None

        # 1. Record outgoing ARP requests
        if int(arp_op) == 1:
            # dst_ip is the IP we are asking about
            if arp_dst_ip:
                self.pending_requests[arp_dst_ip] = current_time
            return None

        # Process ARP Replies (op == 2)
        if int(arp_op) == 2:
            
            # 2. Detect ARP reply without prior request
            if arp_src_ip not in self.pending_requests and arp_src_ip not in self.arp_table:
                # We received a reply for an IP we haven't asked for and don't know
                # (Can happen naturally if sniffing traffic passively, so we might want to just learn it)
                # But strictly speaking, an unsolicited ARP reply can be an attack
                pass  # Often too noisy on passive sniffer, focusing on MAC change

            # 3. Detect Gateway Impersonation
            if self.gateway_ip and arp_src_ip == self.gateway_ip:
                if self.gateway_mac and arp_src_mac != self.gateway_mac:
                     return self._create_alert(current_time, "Gateway Impersonation", "CRITICAL", 
                                             arp_src_ip, packet_dict.get('dst_ip', 'Broadcast'), 
                                             f"Spoofed Gateway! Expected {self.gateway_mac}, got {arp_src_mac}")

            # 4. Detect MAC address change for known IP (Spoofing)
            if arp_src_ip in self.arp_table:
                known_mac = self.arp_table[arp_src_ip]
                if known_mac != arp_src_mac:
                    # MAC address for a known IP has changed! Classic ARP spoofing.
                    alert = self._create_alert(current_time, "ARP Spoofing / MAC Change", "CRITICAL", 
                                             arp_src_ip, packet_dict.get('dst_ip', 'Broadcast'), 
                                             f"MAC changed from {known_mac} to {arp_src_mac} for IP {arp_src_ip}")
                    # Update table to prevent alert storm, or keep alerting
                    self.arp_table[arp_src_ip] = arp_src_mac
                    return alert
            else:
                # 5. Detect Duplicate IP on same subnet (diff IPs sharing a MAC could be spoofing, or 1 IP jumping MACs)
                # Check if this MAC is already associated with a DIFFERENT IP
                for known_ip, mac in self.arp_table.items():
                    if mac == arp_src_mac and known_ip != arp_src_ip:
                        alert = self._create_alert(current_time, "Duplicate MAC / IP Conflict", "CRITICAL", 
                                                 arp_src_ip, packet_dict.get('dst_ip', 'Broadcast'), 
                                                 f"MAC {arp_src_mac} is claimed by {arp_src_ip} but already belongs to {known_ip}")
                        return alert

                # Learn the new mapping
                self.arp_table[arp_src_ip] = arp_src_mac
                
            # Clear pending request if it existed
            if arp_src_ip in self.pending_requests:
                del self.pending_requests[arp_src_ip]

        return None

    def _create_alert(self, timestamp, attack_type, severity, src_ip, dst_ip, details):
        """Helper to standardize alert dictionary format."""
        return {
            'timestamp': timestamp,
            'type': f'MITM - {attack_type}',
            'severity': severity,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'details': details
        }