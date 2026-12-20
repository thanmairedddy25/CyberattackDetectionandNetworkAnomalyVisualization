"""Synthetic traffic generator + Isolation Forest detector (no real network access)."""
import os, re, random
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest

PROTOS = ['TCP', 'UDP', 'ICMP', 'HTTP']
ATTACKS = ['DDoS', 'Port Scan', 'Brute Force', 'SQL Injection', 'Suspicious Traffic']
FEATURES = ['size', 'rate', 'dst_port', 'failed_logins', 'unique_ports', 'sqli_score']
RISK = {'DDoS': 'Critical', 'SQL Injection': 'Critical', 'Brute Force': 'High',
        'Port Scan': 'High', 'Suspicious Traffic': 'Suspicious'}
CSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'sample_traffic.csv')
SQLI = ["' OR 1=1 --", "admin'; DROP TABLE users;--", "1 UNION SELECT username,password FROM users",
        "' OR 'a'='a", "1; SELECT SLEEP(5)--"]
PAGES = ['GET /index.html', 'GET /api/products', 'POST /login', 'GET /static/app.js', 'GET /search?q=laptop']
SQL_RE = re.compile(r"(union\s+select|or\s+1=1|drop\s+table|--|sleep\(|'\s*or\s*')", re.I)

ip_int = lambda: f"10.0.{random.randint(0, 3)}.{random.randint(2, 250)}"
ip_ext = lambda: f"{random.choice([45, 91, 103, 185, 203])}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def row(kind='Normal', src=None):
    u = random.uniform
    d = dict(proto='TCP', src=src or ip_ext(), dst=ip_int(), size=0, dst_port=443, rate=1.0,
             failed_logins=0, unique_ports=1, payload='', label=kind)
    if kind == 'Normal':
        p = random.choices(PROTOS, [40, 25, 5, 30])[0]
        port = {'TCP': random.choice([443, 22, 3306, 25]), 'UDP': random.choice([53, 123]),
                'ICMP': 0, 'HTTP': random.choice([80, 8080, 443])}[p]
        d.update(proto=p, dst_port=port, size=int(np.clip(random.gauss(600, 220), 60, 1500)),
                 rate=round(max(1, random.gauss(25, 10)), 1), unique_ports=random.randint(1, 3),
                 failed_logins=1 if random.random() < .05 else 0)
        if p == 'HTTP': d['payload'] = random.choice(PAGES)
        if random.random() < .4: d['src'], d['dst'] = ip_int(), ip_ext()  # outbound
    elif kind == 'DDoS':
        d.update(proto=random.choice(PROTOS), size=random.randint(40, 120), rate=round(u(800, 3000)),
                 dst_port=random.choice([80, 443]))
    elif kind == 'Port Scan':
        d.update(size=random.randint(40, 60), rate=round(u(80, 200)), dst_port=random.randint(1, 1024),
                 unique_ports=random.randint(25, 200))
    elif kind == 'Brute Force':
        d.update(size=random.randint(100, 300), rate=round(u(30, 80)), dst_port=random.choice([22, 21, 3389]),
                 failed_logins=random.randint(6, 40))
    elif kind == 'SQL Injection':
        d.update(proto='HTTP', size=random.randint(700, 1500), rate=round(u(15, 40)),
                 dst_port=random.choice([80, 443, 8080]), payload='POST /login ' + random.choice(SQLI))
    else:  # Suspicious Traffic
        d.update(proto=random.choice(['TCP', 'UDP']), size=random.randint(1300, 1500), rate=round(u(120, 300)),
                 dst_port=random.choice([4444, 31337, 6667, 8081]), unique_ports=random.randint(3, 8))
    return d


def featurize(df):
    f = df.copy()
    f['sqli_score'] = f['payload'].fillna('').apply(lambda p: min(1.0, len(SQL_RE.findall(p)) / 2))
    return f[FEATURES]


def classify(r):
    """Signature rules name the attack; Isolation Forest flags what rules miss."""
    if r['rate'] >= 500: return 'DDoS'
    if r['unique_ports'] >= 20: return 'Port Scan'
    if r['failed_logins'] >= 5: return 'Brute Force'
    if r['sqli_score'] >= .5: return 'SQL Injection'
    return None


def load_dataset():
    if os.path.exists(CSV): return pd.read_csv(CSV)
    random.seed(42)
    mix = {'Normal': 2500, 'DDoS': 60, 'Port Scan': 50, 'Brute Force': 50, 'SQL Injection': 40, 'Suspicious Traffic': 40}
    rows = [row(k) for k, n in mix.items() for _ in range(n)]
    random.shuffle(rows)
    df = pd.DataFrame(rows)
    try:
        os.makedirs(os.path.dirname(CSV), exist_ok=True)
        df.to_csv(CSV, index=False)
    except OSError:
        pass  # read-only filesystem (e.g. Vercel): keep the dataset in memory
    random.seed()
    return df


class Detector:
    def __init__(self):
        df = load_dataset()
        X = featurize(df)
        self.m = IsolationForest(n_estimators=150, random_state=42).fit(X)
        normal = self.m.decision_function(X[df['label'] == 'Normal'])
        self.thr = float(np.percentile(normal, 1.5))  # ~1.5% false-positive budget
        self.info = dict(model='Isolation Forest', trees=150, samples=len(df), features=FEATURES)

    def analyze(self, df):
        X = featurize(df)
        d = self.m.decision_function(X)
        score = 1 / (1 + np.exp(8 * d))  # 0 = typical, 1 = highly anomalous
        out = []
        for (_, r), s, dd in zip(X.iterrows(), score, d):
            a = classify(r) or ('Suspicious Traffic' if dd < self.thr else None)
            out.append(dict(attack=a or 'Normal', risk=RISK.get(a, 'Normal'), score=round(float(s), 3)))
        return out
