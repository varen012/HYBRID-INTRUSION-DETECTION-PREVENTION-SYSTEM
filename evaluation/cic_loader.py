import pandas as pd
import os
import glob
import numpy as np

def load_dataset(folder_path):
    """
    Loads all CSV files from a folder and cleans/normalizes the CIC-IDS-2017 dataset.
    Args:
        folder_path (str): The directory containing the dataset CSVs.
    Returns:
        pd.DataFrame: A cleaned and normalized pandas DataFrame.
    """
    csv_files = glob.glob(os.path.join(folder_path, "*.csv"))
    
    if not csv_files:
        print(f"No CSV files found in {folder_path}")
        return pd.DataFrame()
        
    df_list = []
    
    for file in csv_files:
        try:
            # CIC-IDS files often have encoding issues, latin-1 is the safest fallback
            df = pd.read_csv(file, encoding='latin-1', low_memory=False)
            df_list.append(df)
        except Exception as e:
            print(f"Error loading {file}: {e}")
            
    if not df_list:
        return pd.DataFrame()
        
    # Combine all loaded CSVs
    full_df = pd.concat(df_list, ignore_index=True)
    
    # Clean column names (strip leading/trailing whitespace)
    full_df.columns = full_df.columns.str.strip()
    
    # Handle infinite values common in Flow Bytes/s and Flow Packets/s
    full_df = full_df.replace([np.inf, -np.inf], np.nan)
    
    # Drop rows with NaN values
    full_df.dropna(inplace=True)
    
    # Normalize the 'Label' column
    if 'Label' in full_df.columns:
        full_df['Label'] = full_df['Label'].astype(str).str.strip()
        full_df['Label'] = full_df['Label'].apply(_normalize_labels)
        
    return full_df


def _normalize_labels(label):
    """
    Helper to map specific CIC-IDS-2017 attack subsets into generic classes.
    """
    # DoS variations
    if label in ['DoS Hulk', 'DoS GoldenEye', 'DoS slowloris', 'DoS Hulk', 'DoS Slowhttptest']:
        return 'DoS'
    
    # DDoS 
    if label == 'DDoS':
        return 'DDoS'
        
    # PortScan
    if label == 'PortScan':
        return 'PortScan'
        
    # Botnet
    if 'Bot' in label:
        return 'Bot'
        
    # Web Attacks
    if label in ['Web Attack ¨C Brute Force', 'Web Attack - Brute Force', 
                 'Web Attack ¨C XSS', 'Web Attack - XSS', 
                 'Web Attack ¨C Sql Injection', 'Web Attack - Sql Injection']:
        # Note: CIC-IDS sometimes uses a weird encoding artifact '¨C' instead of '-'
        return 'Web Attack'
        
    if label == 'BENIGN':
        return 'BENIGN'
        
    # Fallback for completely unrecognized labels
    return 'Unknown'