def replay(dataframe):
    """
    Takes a pandas DataFrame from cic_loader and yields rows as standardized 
    flow dictionaries that mirror the expected input of the detection modules.
    
    Args:
        dataframe (pd.DataFrame): The cleaned CIC-IDS-2017 dataset.
    Yields:
        dict: A standardized flow dictionary.
    """
    # Define the mapping between CIC-IDS columns and our engine's expected keys
    column_mapping = {
        'Flow Duration': 'flow_duration',
        'Total Fwd Packets': 'total_fwd_packets',
        'Total Backward Packets': 'total_bwd_packets',
        'Flow Bytes/s': 'flow_bytes_per_sec',
        'Flow Packets/s': 'flow_packets_per_sec',
        'SYN Flag Count': 'syn_flag_count',
        'FIN Flag Count': 'fin_flag_count',
        'RST Flag Count': 'rst_flag_count',
        'ACK Flag Count': 'ack_flag_count',
        'URG Flag Count': 'urg_flag_count',
        'Fwd Packet Length Mean': 'fwd_packet_length_mean',
        'Bwd Packet Length Mean': 'bwd_packet_length_mean',
        'Destination Port': 'dst_port',
        'Protocol': 'protocol',
        'Label': 'label' # Ground truth
    }
    
    # Iterating over rows via itertuples is much faster than iterrows
    for row in dataframe.itertuples(index=False):
        # Convert the named tuple to a dict
        row_dict = row._asdict()
        
        # Build the final flow dictionary
        flow = {
            # Placeholders since CIC-IDS CSVs often don't contain raw IPs per row easily 
            # or they are stripped from the base dataset.
            'src_ip': '10.0.0.1',
            'dst_ip': '192.168.1.1',
            'timestamp': 0.0 # Could map 'Timestamp' column if temporal ordering is strictly needed
        }
        
        # Map the specific fields we care about
        for cic_col, our_key in column_mapping.items():
            # itertuples modifies column names (e.g. replacing spaces with underscores)
            # We need to look up the modified attribute name
            attr_name = cic_col.replace(' ', '_').replace('/', '_')
            
            # Additional fixes for characters itertuples might strip/change
            if attr_name == 'Flow_Bytes_s': 
                 # Often pandas maps 'Flow Bytes/s' to something safe if it has spaces
                 pass
                 
            # A safer approach for itertuples when column names are complex:
            # We can access them via getattr if we precisely know how pandas translates them,
            # but mapping through standard dict keys on a fallback is safer.
            
            if cic_col in dataframe.columns:
                 # Find the index of the column
                 col_idx = dataframe.columns.get_loc(cic_col)
                 flow[our_key] = row[col_idx]
            else:
                 flow[our_key] = 0 # Default if column is completely missing
                 
        yield flow