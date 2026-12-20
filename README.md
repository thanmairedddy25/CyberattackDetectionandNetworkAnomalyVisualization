# CyberShield: Cyberattack Detection and Network Anomaly Visualization

An academic SOC-style dashboard. **All traffic is synthetic**; nothing scans or attacks any real network.

## Run locally
```bash
cd cyberattack
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. Chart.js loads from a CDN, so the browser needs internet for the charts.

## Structure
```
app.py               Flask API, SQLite storage, alert logic, report
traffic.py           synthetic traffic generator, feature extraction, Isolation Forest detector
generate_dataset.py  regenerates data/sample_traffic.csv
data/sample_traffic.csv  labeled synthetic dataset (model training data)
templates/index.html, static/style.css, static/app.js   dashboard
```

## How detection works
1. `traffic.py` trains an **Isolation Forest** (150 trees) on `data/sample_traffic.csv` using six features: packet size, packet rate, destination port, failed logins, unique ports probed, SQL-injection keyword score.
2. Every new packet gets an **anomaly score** (0 typical, 1 highly anomalous).
3. Signature rules name the attack type (DDoS, Port Scan, Brute Force, SQL Injection). Packets the model flags that match no rule become **Suspicious Traffic**.
4. Risk levels: Normal, Suspicious, High (Port Scan, Brute Force), Critical (DDoS, SQL Injection).
5. Repeat events from one source in 60 seconds merge into one alert, which you can mark resolved.

## Demo scenarios (Simulate Cyberattack dropdown)
| Scenario | What it generates | Expected result |
|---|---|---|
| DDoS flood | 40 tiny, very high-rate packets from 5 botnet IPs | 5 Critical alerts |
| Port scan | 50 probes from one IP hitting many ports | 1 High alert |
| SSH brute force | 30 attempts with many failed logins on port 22/21/3389 | 1 High alert |
| SQL injection | 12 HTTP requests with payloads like `' OR 1=1 --` | 1 Critical alert (hover a row in Network Traffic to see the payload) |
| Multi-stage intrusion | scan, then brute force, then SQL injection from one IP | 3 alerts on the same source IP |

## Tips
- **Start Monitoring** polls the backend every 2 seconds; occasional attacks appear on their own.
- Delete `cybershield.db` to reset history.
