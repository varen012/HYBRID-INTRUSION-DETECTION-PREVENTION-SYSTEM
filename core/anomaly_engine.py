import time

class AnomalyEngine:
    """
    Volumetric and Statistical Anomaly Detection Engine.
    Uses configurable sliding time windows to detect floods and scans.
    """
    def __init__(self, window_seconds=1.0):
        # The time window over which to aggregate statistics (in seconds)
        self.window_seconds = window_seconds
        
        # State tracking dictionary.
        # Format: { 'source_ip': { 'start_time': X, 'packet_count': Y, 'byte_count': Z, 'dst_ports': set() } }
        self.state = {}

    def track(self, flow_dict):
        """
        Updates internal tracking counters for the source IP in the given flow dictionary.
        Should be called for every incoming packet.
        """
        if not flow_dict or not flow_dict.get('src_ip'):
            return

        src_ip = flow_dict['src_ip']
        current_time = flow_dict.get('timestamp', time.time())
        packet_len = flow_dict.get('length', 0)
        dst_port = flow_dict.get('dst_port')

        # If we haven't seen this IP before, initialize its tracking state
        if src_ip not in self.state:
            self.state[src_ip] = {
                'start_time': current_time,
                'packet_count': 1,
                'byte_count': packet_len,
                'dst_ports': set([dst_port]) if dst_port else set(),
                'last_seen_dst': flow_dict.get('dst_ip')
            }
        else:
            # Calculate how long we've been tracking this IP in the current window
            time_diff = current_time - self.state[src_ip]['start_time']
            
            if time_diff > self.window_seconds:
                # The time window has expired. Reset the counters for a new window.
                self.state[src_ip] = {
                    'start_time': current_time,
                    'packet_count': 1,
                    'byte_count': packet_len,
                    'dst_ports': set([dst_port]) if dst_port else set(),
                    'last_seen_dst': flow_dict.get('dst_ip')
                }
            else:
                # Still within the current time window, aggregate the statistics
                self.state[src_ip]['packet_count'] += 1
                self.state[src_ip]['byte_count'] += packet_len
                self.state[src_ip]['last_seen_dst'] = flow_dict.get('dst_ip')
                if dst_port is not None:
                    self.state[src_ip]['dst_ports'].add(dst_port)

    def check_thresholds(self, config):
        """
        Evaluates the aggregated state against configured thresholds.
        Returns a list of anomaly alert dictionaries.
        """
        alerts = []
        current_time = time.time()
        
        # Load thresholds from the provided configuration dictionary
        # Defaulting to standard values if missing
        pps_threshold = config.get('udp_volume_threshold', 1000) # packets/sec 
        bps_threshold = config.get('icmp_flood_threshold', 5000000) # bytes/sec
        conn_threshold = config.get('syn_flood_threshold', 100) # unique destination ports/sec (indicative of port scanning)
        
        for ip, stats in self.state.items():
            
            # Detection: Volume/Packet Flood (e.g. DoS)
            if stats['packet_count'] > pps_threshold:
                alerts.append({
                    'timestamp': current_time,
                    'type': 'Anomaly - High Packet Rate (Flood)',
                    'severity': 'High',
                    'src_ip': ip,
                    'dst_ip': stats.get('last_seen_dst', 'Multiple'),
                    'details': f"Exceeded threshold: {stats['packet_count']} packets in <= {self.window_seconds}s"
                })
            
            # Detection: High Bandwidth Usage
            if stats['byte_count'] > bps_threshold:
                alerts.append({
                    'timestamp': current_time,
                    'type': 'Anomaly - High Bandwidth Allocation',
                    'severity': 'Medium',
                    'src_ip': ip,
                    'dst_ip': stats.get('last_seen_dst', 'Multiple'),
                    'details': f"Exceeded threshold: {stats['byte_count']} bytes in <= {self.window_seconds}s"
                })
                
            # Detection: Port Scanning Behavior (Connecting to many unique ports rapidly)
            if len(stats['dst_ports']) > conn_threshold:
                 alerts.append({
                    'timestamp': current_time,
                    'type': 'Anomaly - Port Scan / Sweep Behavior',
                    'severity': 'High',
                    'src_ip': ip,
                    'dst_ip': stats.get('last_seen_dst', 'Multiple'),
                    'details': f"Accessed {len(stats['dst_ports'])} unique ports in <= {self.window_seconds}s"
                })
                 
        return alerts