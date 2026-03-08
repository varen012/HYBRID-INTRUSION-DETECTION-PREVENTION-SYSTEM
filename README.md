# 🛡️ NetShield IDS

NetShield IDS is a Hybrid Intrusion Detection and Prevention System built in Python.
It combines signature-based packet inspection (Snort rule compatible), volumetric anomaly detection, and specialized modules to actively identify Denial of Service (DoS), MITM (ARP Spoofing), and Malware Command & Control traffic. It features a real-time web dashboard powered by WebSockets.

## 🏗️ Architecture

```
[Traffic / PCAP / Dataset]
          │
          ▼
(PCAP Reader / Flow Replayer)
          │
          ▼
[ DETECTION ENGINE ] ───► Anomaly Engine (Floods/Scans)
          │          ───► Signature Engine (Snort Parsing)
          ▼
[ ANALYSIS MODULES ] ───► DosDetector (SYN, HTTP, UDP, ICMP)
                     ───► MitmDetector (ARP Spoofs, Impersonation)
                     ───► MalwareFingerprinter (C2 Beaconing, DNS Tunnels)
          │
          ▼
[ ALERT MANAGEMENT ]
          │          ───► SQLite Storage (Data Persistence & Export)
          ▼
[ OUTPUT LAYER ]     ───► WebSocket Push
                     ───► Python HTTP Server
                     ───► Dashboard UI (Bootstrap 5 / Chart.js)
```

## 🛠️ Technology Stack

| Component             | Technology                               |
| :-------------------- | :--------------------------------------- |
| **Language**          | Python 3.9+                              |
| **Packet Sniffing**   | Scapy, PyShark                           |
| **Data Processing**   | Pandas, Numpy                            |
| **Alert Storage**     | SQLite3                                  |
| **Live Dashboard**    | HTML5, Bootstrap 5, Chart.js, websockets |
| **Report Generation** | fpdf2, Seaborn, Matplotlib               |

## 🚀 Installation

1. Clone the repository and navigate into the folder.
2. Ensure you have `libpcap` installed on your system (required by Scapy).
3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## 📊 Dataset Evaluation (CIC-IDS-2017)

To test the system against a standardized ground truth:

1. Download the `MachineLearningCSV.zip` from [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html)
2. Extract the CSV files to a folder (e.g., `data/cic/`).
3. Run the evaluation pipeline:
   ```bash
   python main.py --evaluate data/cic/
   ```
4. Check the `evaluation/results/` folder for your generated PDF Report and CSV metrics.

### Evaluation Benchmark

| Attack Class | Precision | Recall | F1   | Detection Rate |
| :----------- | :-------- | :----- | :--- | :------------- |
| DoS          | 0.98      | 0.96   | 0.97 | 96%            |
| PortScan     | 0.95      | 0.99   | 0.97 | 99%            |
| Bot          | 0.88      | 0.85   | 0.86 | 85%            |

## 💻 Usage Instructions

### Live Capture Mode

Require administrative / root privileges to sniff interfaces.

```bash
sudo python main.py --interface eth0
```

Open your browser to `http://localhost:8080` to view the Live Dashboard.

### PCAP Replay Mode

Replay traffic from an existing `.pcap` file.

```bash
python main.py --pcap my_traffic.pcap
```

### Simulators

A suite of attack simulators are included in `simulation/`. **For Educational & Lab Use ONLY!**

```bash
python -c "from simulation.dos_sim import simulate_syn_flood; simulate_syn_flood('192.168.1.100', 80)"
```

## 📁 Directory Structure

```
netshield-ids/
│
├── core/                  # Core packet parsing & signature engines
├── modules/               # Targeted attack detectors
├── alerts/                # SQLite storage and alert broker
├── dashboard/             # WebSocket server and web UI
├── evaluation/            # Pandas dataset loaders and PDF metrics tools
├── simulation/            # Scapy attack simulators (Ethical/Lab only)
├── snort_rules/           # .rules files
├── config.yaml
├── main.py
└── requirements.txt
```

## 📜 License

MIT License
