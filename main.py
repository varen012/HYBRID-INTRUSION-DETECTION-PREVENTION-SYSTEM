import argparse
import yaml
import os
import sys

# Import Core Engines
from core.pcap_reader import read_pcap, capture_live
from core.snort_parser import parse_rules
from core.signature_engine import SignatureEngine
from core.anomaly_engine import AnomalyEngine

# Import Detection Modules
from modules.dos_detector import DosDetector
from modules.mitm_detector import MitmDetector
from modules.malware_fingerprinter import MalwareFingerprinter

# Import Alert Management
from alerts.alert_manager import AlertManager
from alerts.storage import AlertStorage
from dashboard.server import start_server

# Import Evaluation Modules
from evaluation.cic_loader import load_dataset
from evaluation.flow_replayer import replay
from evaluation.evaluator import Evaluator
from evaluation.metrics import compute_metrics, print_table, save_csv
from evaluation.eval_report import generate_report

def get_base_dir():
     return os.path.dirname(os.path.abspath(__file__))

def main():
    parser = argparse.ArgumentParser(description="NetShield IDS - Intrusion Detection System")
    parser.add_argument('--interface', type=str, help='Live capture mode on specified interface (e.g., eth0)')
    parser.add_argument('--pcap', type=str, help='PCAP replay mode from specified file path')
    parser.add_argument('--evaluate', type=str, help='CIC-IDS-2017 evaluation mode from specified CSV directory')
    args = parser.parse_args()

    # Load Configuration
    config_path = os.path.join(get_base_dir(), 'config', 'config.yaml')
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
    except FileNotFoundError:
        print(f"[-] Config file not found at {config_path}. Using defaults.")
        config = {}

    db_path = config.get('db_path', 'alerts.db')
    dashboard_port = config.get('dashboard_port', 8080)

    # Initialize Storage and Alert Manager
    storage = AlertStorage(db_path)
    alert_manager = AlertManager(storage, config)

    # Initialize Detection Modules
    dos_detector = DosDetector(config)
    mitm_detector = MitmDetector(config)
    malware_fingerprinter = MalwareFingerprinter(config)

    # Initialize Signature Engine
    signature_engine = SignatureEngine()
    rules_path = os.path.join(get_base_dir(), 'snort_rules', 'netshield.rules')
    if os.path.exists(rules_path):
         rules_list = parse_rules(rules_path)
         signature_engine.load_rules(rules_list)
         print(f"[*] Loaded {len(rules_list)} Snort rules.")
    else:
         print("[-] Snort rules file not found. Signature detection disabled.")

    # Initialize Anomaly Engine
    anomaly_engine = AnomalyEngine()

    print(f"[*] NetShield IDS Initializing...")

    # == EVALUATION MODE ==
    if args.evaluate:
        print(f"==================================================")
        print(f"[*] Starting CIC-IDS-2017 Evaluation Mode")
        print(f"[*] Loading dataset from {args.evaluate}...")
        
        dataset = load_dataset(args.evaluate)
        if dataset.empty:
             print("[-] Dataset is empty or failed to load. Exiting.")
             sys.exit(1)
             
        # Basic Dataset distribution stats
        stats = {
             'total_flows': len(dataset),
             'distribution': dataset['Label'].value_counts().to_dict() if 'Label' in dataset.columns else {}
        }
        print(f"[*] Dataset loaded successfully ({stats['total_flows']} flows).")
        
        evaluator = Evaluator(dos_detector, malware_fingerprinter, signature_engine, config)
        flow_iterator = replay(dataset)
        
        print(f"[*] Running evaluation pipeline...")
        results = evaluator.evaluate(flow_iterator)
        
        print(f"[*] Computing metrics...")
        metrics = compute_metrics(results)
        print_table(metrics)
        
        # Save evaluation results
        results_dir = os.path.join(get_base_dir(), 'evaluation', 'results')
        os.makedirs(results_dir, exist_ok=True)
        
        csv_out = os.path.join(results_dir, 'evaluation_metrics.csv')
        save_csv(metrics, csv_out)
        
        pdf_out = os.path.join(results_dir, 'evaluation_report.pdf')
        generate_report(metrics, stats, pdf_out)
        
        print(f"[*] Evaluation Complete. Exiting.")
        sys.exit(0)

    # == LIVE / PCAP MODE ==
    if args.interface or args.pcap:
        # Start Dashboard Server
        dashboard = start_server(alert_manager, port=dashboard_port)
        
        # Callback wrapper to funnel packets to all engines
        def packet_handler(packet_dict):
             # 1. Anomaly Engine Tracking
             anomaly_engine.track(packet_dict)
             anomaly_alerts = anomaly_engine.check_thresholds(config)
             for a in anomaly_alerts: alert_manager.process(a)
             
             # 2. Signature Matching
             matches = signature_engine.match(packet_dict)
             for m in matches:
                  # Convert snort match to alert schema
                  alert = {
                       'timestamp': packet_dict.get('timestamp'),
                       'type': 'Signature - ' + m.get('msg', 'Rule Match'),
                       'severity': 'HIGH',
                       'src_ip': packet_dict.get('src_ip'),
                       'dst_ip': packet_dict.get('dst_ip'),
                       'details': f"SID {m.get('sid')} fired on protocol {m.get('protocol')}"
                  }
                  alert_manager.process(alert)
                  
             # 3. Dedicated Module Analyzers
             d_alert = dos_detector.analyze(packet_dict)
             if d_alert: alert_manager.process(d_alert)
             
             m_alert = mitm_detector.analyze(packet_dict)
             if m_alert: alert_manager.process(m_alert)
             
             mf_alert = malware_fingerprinter.analyze(packet_dict)
             if mf_alert: alert_manager.process(mf_alert)


        if args.pcap:
             print(f"[*] Starting PCAP replay mode: {args.pcap}")
             try:
                 for pkt in read_pcap(args.pcap):
                      packet_handler(pkt)
                 print("[+] PCAP processing complete.")
             except KeyboardInterrupt:
                 print("\n[*] Shutting down...")
                 
        elif args.interface:
             print(f"[*] Starting Live Capture on interface: {args.interface}")
             try:
                 capture_live(args.interface, packet_handler)
             except KeyboardInterrupt:
                 print("\n[*] Shutting down...")
                 
        sys.exit(0)
        
    print("[-] Please specify an operation mode (--interface, --pcap, or --evaluate).")
    parser.print_help()

if __name__ == "__main__":
    main()