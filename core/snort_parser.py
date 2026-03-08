import re

def parse_rules(filepath):
    """
    Parses a Snort 3.x compatible rules file.
    Args:
        filepath (str): Path to the .rules file.
    Returns:
        list: A list of rule dictionaries containing action, protocol, IPs, ports, and options.
    """
    rules = []
    try:
        with open(filepath, 'r') as f:
            for line in f:
                # Clean up the line
                line = line.strip()
                
                # Ignore empty lines and inline comments
                if not line or line.startswith('#'):
                    continue
                
                # Regex to match the Snort rule header format: 
                # action proto src_ip src_port direction dst_ip dst_port (options)
                header_regex = r'^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<-|<>)\s+(\S+)\s+(\S+)\s+\((.*)\)'
                header_match = re.match(header_regex, line)
                
                if header_match:
                    action, proto, src_ip, src_port, direction, dst_ip, dst_port, options_str = header_match.groups()
                    
                    # Base rule dictionary
                    rule = {
                        'action': action,
                        'protocol': proto.lower(),
                        'src': src_ip,
                        'src_port': src_port,
                        'direction': direction,
                        'dst': dst_ip,
                        'dst_port': dst_port,
                        'sid': None,
                        'msg': '',
                        'content': [],
                        'flags': None,
                        'threshold': None
                    }
                    
                    # Parse the options inside the parentheses
                    # Options are separated by semicolons
                    options = options_str.split(';')
                    for opt in options:
                        opt = opt.strip()
                        if not opt:
                            continue
                        
                        # Options are usually key:value
                        if ':' in opt:
                            key, val = opt.split(':', 1)
                            key = key.strip()
                            # Remove surrounding quotes from values for easier processing
                            val = val.strip().strip('"') 
                            
                            # Map standard Snort options to the dictionary
                            if key == 'sid':
                                rule['sid'] = val
                            elif key == 'msg':
                                rule['msg'] = val
                            elif key == 'content':
                                # Note: Simplistic content parsing. 
                                # Real Snort parses |00| hex, but this works for basic string matching.
                                rule['content'].append(val)
                            elif key == 'flags':
                                rule['flags'] = val
                            elif key == 'threshold' or key == 'detection_filter':
                                rule['threshold'] = val
                                
                    rules.append(rule)
                    
    except Exception as e:
        print(f"Failed to parse Snort rules file '{filepath}': {e}")
        
    return rules