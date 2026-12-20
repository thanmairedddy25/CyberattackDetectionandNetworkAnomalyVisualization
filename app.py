import os, sqlite3, random, time
from datetime import datetime
from flask import Flask, jsonify, request, Response
from ui import INDEX_HTML
import pandas as pd
from traffic import Detector, row, ip_ext, PROTOS, ATTACKS

DB = '/tmp/cybershield.db' if os.environ.get('VERCEL') else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cybershield.db')  # Vercel only allows writes in /tmp
app = Flask(__name__, static_folder=None)
det = Detector()
SCHEMA = '''create table if not exists packets(id integer primary key autoincrement,batch int,ts text,epoch real,src text,dst text,direction text,proto text,size int,port int,rate real,payload text,status text,attack text,risk text,score real);
create table if not exists alerts(id integer primary key autoincrement,ts text,epoch real,src text,attack text,risk text,score real,count int,resolved int default 0);'''


def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c


def ingest(rows):
    res = det.analyze(pd.DataFrame(rows)); now = time.time(); ts = datetime.now().strftime('%H:%M:%S')
    with db() as c:
        batch = c.execute('select coalesce(max(batch),0)+1 from packets').fetchone()[0]
        for r, a in zip(rows, res):
            d = 'out' if r['src'].startswith('10.0.') else 'in'
            bad = a['attack'] != 'Normal'
            c.execute('insert into packets(batch,ts,epoch,src,dst,direction,proto,size,port,rate,payload,status,attack,risk,score) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                      (batch, ts, now, r['src'], r['dst'], d, r['proto'], r['size'], r['dst_port'], r['rate'], r['payload'],
                       'Anomalous' if bad else 'Normal', a['attack'], a['risk'], a['score']))
            if bad:  # group repeat events from the same source into one alert
                hit = c.execute('select id from alerts where src=? and attack=? and resolved=0 and epoch>?', (r['src'], a['attack'], now - 60)).fetchone()
                if hit: c.execute('update alerts set count=count+1,score=max(score,?) where id=?', (a['score'], hit['id']))
                else: c.execute('insert into alerts(ts,epoch,src,attack,risk,score,count) values(?,?,?,?,?,?,1)', (ts, now, r['src'], a['attack'], a['risk'], a['score']))


def state():
    c = db(); one = lambda s, *a: c.execute(s, a).fetchone()[0]
    tot = one('select count(*) from packets'); normal = one("select count(*) from packets where attack='Normal'")
    tl = [dict(r) for r in c.execute("select batch,min(ts) ts,sum(direction='in') inbound,sum(direction='out') outbound,sum(attack!='Normal') mal from packets group by batch order by batch desc limit 30")][::-1]
    mb = one('select coalesce(max(batch),0) from packets'); cells = {}
    for r in c.execute("select batch,proto,count(*) t,sum(attack!='Normal') m from packets where batch>? group by batch,proto", (mb - 12,)):
        cells[(r['proto'], r['batch'])] = [r['t'], r['m']]
    batches = range(max(1, mb - 11), mb + 1)
    return dict(
        stats=dict(total=tot, normal=normal, suspicious=one("select count(*) from packets where risk in ('Suspicious','High')"),
                   critical=one("select count(*) from packets where risk='Critical'"), anomaly_pct=round(100 * (tot - normal) / tot, 1) if tot else 0),
        timeline=tl, heat={p: [cells.get((p, b), [0, 0]) for b in batches] for p in PROTOS},
        dist={r['attack']: r['n'] for r in c.execute("select attack,count(*) n from packets where attack!='Normal' group by attack")},
        sev={r['risk']: r['n'] for r in c.execute('select risk,count(*) n from packets group by risk')},
        top=[dict(r) for r in c.execute("select src,count(*) n,group_concat(distinct attack) attacks from packets where attack!='Normal' group by src order by n desc limit 5")],
        alerts=[dict(r) for r in c.execute('select * from alerts order by id desc limit 40')],
        open_alerts=one('select count(*) from alerts where resolved=0'),
        live=[dict(r) for r in c.execute('select ts,src,dst,proto,size,attack,risk from packets order by id desc limit 10')],
        model=det.info)


def mixed(n, p_attack):
    rows = [row('Normal') for _ in range(n)]
    for _ in range(int(n * p_attack)):
        k = random.choice(ATTACKS); src = ip_ext(); rows += [row(k, src) for _ in range(random.randint(1, 4))]
    random.shuffle(rows); return rows


@app.get('/')
def index(): return Response(INDEX_HTML, mimetype='text/html')

@app.get('/favicon.ico')
@app.get('/favicon.png')
def favicon(): return '', 204

@app.get('/api/state')
def get_state(): return jsonify(state())

@app.post('/api/tick')
def tick():
    ingest(mixed(random.randint(6, 12), .25 if random.random() < .3 else 0)); return jsonify(state())

@app.post('/api/generate')
def generate():
    ingest(mixed(30, .2)); return jsonify(state())

@app.post('/api/simulate')
def simulate():
    sc = (request.get_json(silent=True) or {}).get('scenario', 'multi'); a = ip_ext()
    plan = {'ddos': [('DDoS', 40, None)], 'portscan': [('Port Scan', 50, a)], 'brute': [('Brute Force', 30, a)],
            'sqli': [('SQL Injection', 12, a)], 'multi': [('Port Scan', 15, a), ('Brute Force', 10, a), ('SQL Injection', 5, a)]}[sc]
    bots = [ip_ext() for _ in range(5)]
    rows = [row(k, src or random.choice(bots)) for k, n, src in plan for _ in range(n)] + [row('Normal') for _ in range(8)]
    random.shuffle(rows); ingest(rows); return jsonify(state())

@app.get('/api/packets')
def packets():
    q, att, risk = (request.args.get(k, '') for k in ('q', 'attack', 'risk'))
    sql, args = 'select * from packets where 1=1', []
    if q: sql += ' and (src like ? or dst like ? or proto like ? or attack like ?)'; args += [f'%{q}%'] * 4
    if att: sql += ' and attack=?'; args.append(att)
    if risk: sql += ' and risk=?'; args.append(risk)
    return jsonify([dict(r) for r in db().execute(sql + ' order by id desc limit 150', args)])

@app.post('/api/alerts/<int:i>/resolve')
def resolve(i):
    with db() as c: c.execute('update alerts set resolved=1 where id=?', (i,))
    return jsonify(state())

@app.post('/api/alerts/clear')
def clear():
    with db() as c: c.execute('delete from alerts')
    return jsonify(state())

@app.get('/api/report')
def report():
    s = state(); st = s['stats']
    L = ['CYBERSHIELD SECURITY REPORT', datetime.now().strftime('Generated %Y-%m-%d %H:%M:%S'), '(synthetic data, academic prototype)', '',
         f"Total packets: {st['total']}", f"Normal: {st['normal']}", f"Suspicious/High: {st['suspicious']}",
         f"Critical: {st['critical']}", f"Anomaly rate: {st['anomaly_pct']}%", f"Open alerts: {s['open_alerts']}", '', 'Attack breakdown']
    L += [f'  {k}: {v}' for k, v in s['dist'].items()] or ['  none']
    L += ['', 'Top sources']; L += [f"  {t['src']}: {t['n']} events ({t['attacks']})" for t in s['top']] or ['  none']
    L += ['', 'Alerts']; L += [f"  [{a['ts']}] {a['risk']:<10} {a['attack']:<18} {a['src']} x{a['count']} {'RESOLVED' if a['resolved'] else 'OPEN'}" for a in s['alerts']]
    return Response('\n'.join(L), mimetype='text/plain', headers={'Content-Disposition': 'attachment; filename=cybershield_report.txt'})


with db() as _c: _c.executescript(SCHEMA)
if not db().execute('select 1 from packets limit 1').fetchone():
    for _ in range(5): ingest([row('Normal') for _ in range(10)])

if __name__ == '__main__':
    app.run(port=5000, debug=False)
