import time

class DosDetector:
    """
    Detects Denial of Service (DoS) and Distributed Denial of Service (DDoS) attacks.
    Supports both raw packet dictionaries and CIC-IDS-2017 flow dictionaries.
    """
    def __init__(self, config):
        self.config = config
        
        # Load thresholds from config, with defaults if not present
        self.syn_flood_threshold = self.config.get('syn_flood_threshold', 100)
        self.udp_volume_threshold = self.config.get('udp_volume_threshold', 10000)
        self.icmp_flood_threshold = self.config.get('icmp_flood_threshold', 50)
        self.http_flood_threshold = self.config.get('http_flood_threshold', 200)
        self.slowloris_timeout = self.config.get('slowloris_timeout', 30)

    def analyze(self, flow_dict):
        """
        Analyzes a flow or packet dictionary for DoS characteristics.
        Args:
            flow_dict (dict): The flow or packet data.
        Returns:
            dict: An alert dictionary if an attack is detected, None otherwise.
        """
        if not flow_dict:
            return None
            
        current_time = flow_dict.get('timestamp', time.time())
        src_ip = flow_dict.get('src_ip', 'Unknown')
        dst_ip = flow_dict.get('dst_ip', 'Unknown')
        
        # CIC-IDS-2017 specific fields or fallbacks to raw packet defaults
        protocol = flow_dict.get('protocol', -1)
        dst_port = flow_dict.get('dst_port', flow_dict.get('Destination Port', -1))
        
        # Normalizing protocol names/numbers
        # scapy: TCP=6, UDP=17, ICMP=1
        is_udp = (protocol == 17) or (str(protocol).upper() == 'UDP')
        is_icmp = (protocol == 1) or (str(protocol).upper() == 'ICMP')
        
        # Flow metrics (handling both raw and CIC-IDS data)
        syn_count = flow_dict.get('syn_flag_count', flow_dict.get('SYN Flag Count', 0))
        flow_bps = flow_dict.get('flow_bytes_per_sec', flow_dict.get('Flow Bytes/s', 0))
        flow_pps = flow_dict.get('flow_packets_per_sec', flow_dict.get('Flow Packets/s', 0))
        flow_duration = flow_dict.get('flow_duration', flow_dict.get('Flow Duration', 0))
        
        # Convert duration to seconds if it's in microseconds (CIC-IDS uses microseconds)
        if flow_duration > 1000000:
            flow_duration_sec = flow_duration / 1000000.0
        else:
            flow_duration_sec = flow_duration
            
        total_fwd_packets = flow_dict.get('total_fwd_packets', flow_dict.get('Total Fwd Packets', 1))

        # Handle string 'Infinity' or NaN from CIC-IDS
        if isinstance(flow_bps, str) or flow_bps == float('inf') or flow_bps != flow_bps:
            flow_bps = 0
        if isinstance(flow_pps, str) or flow_pps == float('inf') or flow_pps != flow_pps:
            flow_pps = 0

        # 1. SYN Flood Detection
        if float(syn_count) > self.syn_flood_threshold:
            return self._create_alert(current_time, "SYN Flood", "HIGH", src_ip, dst_ip, 
                                     f"SYN count {syn_count} exceeds threshold {self.syn_flood_threshold}")

        # 2. UDP Amplification
        if is_udp and float(flow_bps) > self.udp_volume_threshold:
            return self._create_alert(current_time, "UDP Amplification", "CRITICAL", src_ip, dst_ip, 
                                     f"UDP Volume {flow_bps} B/s exceeds threshold {self.udp_volume_threshold}")

        # 3. ICMP Flood
        if is_icmp and float(flow_pps) > self.icmp_flood_threshold:
            return self._create_alert(current_time, "ICMP Flood", "HIGH", src_ip, dst_ip, 
                                     f"ICMP Rate {flow_pps} pps exceeds threshold {self.icmp_flood_threshold}")

        # 4. HTTP Flood
        if int(dst_port) == 80 and float(flow_pps) > self.http_flood_threshold:
            return self._create_alert(current_time, "HTTP Flood", "HIGH", src_ip, dst_ip, 
                                     f"HTTP Rate {flow_pps} pps exceeds threshold {self.http_flood_threshold}")

        # 5. Slowloris
        if int(dst_port) == 80 and flow_duration_sec > self.slowloris_timeout and float(total_fwd_packets) < 10:
            return self._create_alert(current_time, "Slowloris", "HIGH", src_ip, dst_ip, 
                                     f"Slow HTTP connection: duration {flow_duration_sec}s with {total_fwd_packets} packets")

        return None

    def _create_alert(self, timestamp, attack_type, severity, src_ip, dst_ip, details):
        """Helper to standardize alert dictionary format."""
        return {
            'timestamp': timestamp,
            'type': f'DoS - {attack_type}',
            'severity': severity,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'details': details
        }