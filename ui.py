"""Dashboard page (HTML + CSS + JS in one string, so no templates/static folders are needed)."""
INDEX_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberShield</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#0e1726;--panel:#15233a;--line:#243552;--text:#e6edf7;--mute:#8da0bd;--ok:#4cc9a0;--warn:#f2b84b;--high:#ff8a4c;--crit:#ff5468;--acc:#5aa9ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 'IBM Plex Sans',system-ui,sans-serif}
header{display:flex;flex-wrap:wrap;gap:16px;justify-content:space-between;align-items:center;padding:18px 24px;border-bottom:1px solid var(--line)}
h1{margin:0;font-size:22px;font-weight:600}.sub{margin:2px 0 0;color:var(--mute)}
h2{margin:0 0 12px;font-size:15px;font-weight:600;display:flex;align-items:center;gap:8px}
.hint{color:var(--mute);font-weight:400;font-size:12px}
.actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
button,.btn,select,input{font:inherit;color:var(--text);background:#1c2e4a;border:1px solid var(--line);border-radius:6px;padding:7px 12px;text-decoration:none;cursor:pointer}
button:hover,.btn:hover{border-color:var(--acc)}
button:focus-visible,.btn:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.primary{background:var(--acc);color:#07111f;border-color:var(--acc);font-weight:600}.primary.on{background:var(--ok);border-color:var(--ok)}
.danger{background:var(--crit);border-color:var(--crit);color:#1a0509;font-weight:600}
.mini{margin-left:auto;padding:3px 8px;font-size:12px}
main{padding:20px 24px;display:flex;flex-direction:column;gap:16px;max-width:1500px;margin:0 auto}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px;min-width:0}
.grid{display:grid;gap:16px}.two{grid-template-columns:1fr 1fr}.three{grid-template-columns:1fr 1fr 1fr}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:16px}
.stat{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--acc);border-radius:8px;padding:14px 16px}
.stat b{display:block;font-size:26px;font-weight:600}.stat span{color:var(--mute);font-size:13px}
.stat.ok{border-left-color:var(--ok)}.stat.warn{border-left-color:var(--warn)}.stat.crit{border-left-color:var(--crit)}
.chart{height:240px}.chart.small{height:200px}
.scroll{max-height:300px;overflow:auto}.scroll.tall{max-height:420px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{position:sticky;top:0;background:var(--panel);text-align:left;color:var(--mute);font-weight:500;padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:6px 8px;border-bottom:1px solid #1d2d48;white-space:nowrap;font-family:'IBM Plex Mono',monospace;font-size:12px}
tbody tr:hover{background:#1b2c47}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;font:500 12px 'IBM Plex Sans',sans-serif}
.Normal{background:#1d4a3d;color:var(--ok)}.Suspicious{background:#4d3f17;color:var(--warn)}.High{background:#512f1a;color:var(--high)}.Critical{background:#56212b;color:var(--crit)}
.plain{list-style:none;margin:0;padding:0}.plain li{display:flex;justify-content:space-between;gap:8px;padding:8px 0;border-bottom:1px solid var(--line)}
.plain small{display:block;color:var(--mute)}
#heat{display:grid;gap:4px}
.hrow{display:grid;grid-template-columns:48px repeat(12,1fr);gap:4px;align-items:center}
.hrow i{height:30px;border-radius:3px;background:#1a2b46}.hrow span{color:var(--mute);font-size:12px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}.filters input{flex:1;min-width:200px;cursor:text}
.empty{color:var(--mute);padding:12px 0}
footer{color:var(--mute);font-size:12px;text-align:center;padding:8px}
@media(max-width:1000px){.two,.three{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
</head>
<body>
<header>
  <div><h1>CyberShield</h1><p class="sub">Cyberattack detection on synthetic traffic</p></div>
  <div class="actions">
    <button id="monitor" class="primary">Start monitoring</button>
    <button id="gen">Generate traffic</button>
    <select id="scenario">
      <option value="multi">Multi-stage intrusion</option>
      <option value="ddos">DDoS flood</option>
      <option value="portscan">Port scan</option>
      <option value="brute">SSH brute force</option>
      <option value="sqli">SQL injection</option>
    </select>
    <button id="sim" class="danger">Simulate attack</button>
    <a href="/api/report" class="btn">Download report</a>
  </div>
</header>

<main>
  <section class="stats" id="stats"></section>

  <section class="grid two">
    <div class="panel"><h2>Traffic over time</h2><div class="chart"><canvas id="timeline"></canvas></div></div>
    <div class="panel"><h2>Protocol heatmap <span class="hint">last 12 batches, red = more malicious</span></h2><div id="heat"></div></div>
  </section>

  <section class="grid three">
    <div class="panel"><h2>Attack types</h2><div class="chart small"><canvas id="dist"></canvas></div></div>
    <div class="panel"><h2>Risk levels</h2><div class="chart small"><canvas id="sev"></canvas></div></div>
    <div class="panel"><h2>Top attacking sources</h2><ul id="top" class="plain"></ul></div>
  </section>

  <section class="grid two">
    <div class="panel">
      <h2>Alerts <span id="openCount" class="hint"></span>
        <button id="clearAlerts" class="mini">Clear all</button></h2>
      <div class="scroll"><table><thead><tr><th>Time</th><th>Risk</th><th>Attack</th><th>Source</th><th>Events</th><th></th></tr></thead><tbody id="alerts"></tbody></table></div>
    </div>
    <div class="panel"><h2>Live feed</h2>
      <div class="scroll"><table><thead><tr><th>Time</th><th>Source</th><th>Dest</th><th>Proto</th><th>Size</th><th>Status</th></tr></thead><tbody id="live"></tbody></table></div>
    </div>
  </section>

  <section class="panel">
    <h2>Network traffic</h2>
    <div class="filters">
      <input id="q" placeholder="Search IP, protocol or attack">
      <select id="fAttack"><option value="">All attacks</option><option>DDoS</option><option>Port Scan</option><option>Brute Force</option><option>SQL Injection</option><option>Suspicious Traffic</option><option>Normal</option></select>
      <select id="fRisk"><option value="">All risk levels</option><option>Critical</option><option>High</option><option>Suspicious</option><option>Normal</option></select>
    </div>
    <div class="scroll tall"><table><thead><tr><th>Time</th><th>Dir</th><th>Source</th><th>Dest</th><th>Proto</th><th>Port</th><th>Size</th><th>Rate</th><th>Attack</th><th>Risk</th><th>Score</th></tr></thead><tbody id="packets"></tbody></table></div>
    <p class="hint">Hover a row to see its payload.</p>
  </section>
  <footer id="model"></footer>
</main>
<script>
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tag = r => `<span class="tag ${esc(r)}">${esc(r)}</span>`;
const COL = {DDoS:'#ff5468','SQL Injection':'#ff8a4c','Brute Force':'#f2b84b','Port Scan':'#5aa9ff','Suspicious Traffic':'#b48cff'};
const RCOL = {Normal:'#4cc9a0',Suspicious:'#f2b84b',High:'#ff8a4c',Critical:'#ff5468'};
let timer = null, charts = {};
Chart.defaults.color = '#8da0bd'; Chart.defaults.borderColor = '#243552';

async function api(url, method = 'GET', body) {
  try {
    const r = await fetch(url, {method, headers: body ? {'Content-Type':'application/json'} : {}, body: body ? JSON.stringify(body) : undefined});
    if (!r.ok) throw new Error(r.status);
    return await r.json();
  } catch (e) { console.error(url, e); return null; }
}
function chart(id, cfg) {
  if (charts[id]) { charts[id].data = cfg.data; charts[id].update('none'); return; }
  charts[id] = new Chart($(id), {...cfg, options: {responsive: true, maintainAspectRatio: false, animation: false, ...cfg.options}});
}
function render(s) {
  if (!s) return;
  const st = s.stats;
  $('stats').innerHTML = [['Total packets', st.total, ''], ['Normal', st.normal, 'ok'], ['Suspicious / High', st.suspicious, 'warn'],
    ['Critical', st.critical, 'crit'], ['Anomaly rate', st.anomaly_pct + '%', 'warn']]
    .map(([l, v, c]) => `<div class="stat ${c}"><b>${v}</b><span>${l}</span></div>`).join('');
  chart('timeline', {type: 'line', data: {labels: s.timeline.map(t => t.ts), datasets: [
    {label: 'Inbound', data: s.timeline.map(t => t.inbound), borderColor: '#5aa9ff', tension: .3},
    {label: 'Outbound', data: s.timeline.map(t => t.outbound), borderColor: '#4cc9a0', tension: .3},
    {label: 'Malicious', data: s.timeline.map(t => t.mal), borderColor: '#ff5468', tension: .3}]}});
  const dk = Object.keys(s.dist);
  chart('dist', {type: 'doughnut', data: {labels: dk, datasets: [{data: dk.map(k => s.dist[k]), backgroundColor: dk.map(k => COL[k] || '#888'), borderWidth: 0}]}, options: {plugins: {legend: {position: 'right'}}}});
  const sk = ['Normal', 'Suspicious', 'High', 'Critical'];
  chart('sev', {type: 'bar', data: {labels: sk, datasets: [{data: sk.map(k => s.sev[k] || 0), backgroundColor: sk.map(k => RCOL[k])}]}, options: {plugins: {legend: {display: false}}, scales: {y: {type: 'logarithmic', min: 1}}}});
  $('heat').innerHTML = Object.entries(s.heat).map(([p, cells]) => `<div class="hrow"><span>${esc(p)}</span>` + cells.map(([t, m]) => {
    const bg = t === 0 ? '' : m ? `background:rgba(255,84,104,${Math.min(1, .25 + m / t)})` : 'background:rgba(76,201,160,.35)';
    return `<i style="${bg}" title="${t} packets, ${m} malicious"></i>`;
  }).join('') + '</div>').join('');
  $('top').innerHTML = s.top.length ? s.top.map(t => `<li><div>${esc(t.src)}<small>${esc(t.attacks)}</small></div><b>${t.n}</b></li>`).join('') : '<li class="empty">No attackers yet. Simulate an attack to see sources here.</li>';
  $('openCount').textContent = `${s.open_alerts} open`;
  $('alerts').innerHTML = s.alerts.length ? s.alerts.map(a => `<tr><td>${esc(a.ts)}</td><td>${tag(a.risk)}</td><td>${esc(a.attack)}</td><td>${esc(a.src)}</td><td>x${a.count}</td>
    <td>${a.resolved ? 'Resolved' : `<button class="mini" data-id="${a.id}">Resolve</button>`}</td></tr>`).join('') : '<tr><td colspan="6" class="empty">No alerts. Simulate an attack to trigger one.</td></tr>';
  $('live').innerHTML = s.live.map(p => `<tr><td>${esc(p.ts)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td><td>${esc(p.proto)}</td><td>${p.size}</td><td>${tag(p.risk)}</td></tr>`).join('');
  $('model').textContent = `${s.model.model}, ${s.model.trees} trees, trained on ${s.model.samples} samples. Synthetic data only.`;
}
async function loadPackets() {
  const p = new URLSearchParams({q: $('q').value, attack: $('fAttack').value, risk: $('fRisk').value});
  const rows = await api('/api/packets?' + p); if (!rows) return;
  $('packets').innerHTML = rows.length ? rows.map(r => `<tr title="${esc(r.payload || 'no payload')}"><td>${esc(r.ts)}</td><td>${r.direction}</td><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.proto)}</td><td>${r.port}</td><td>${r.size}</td><td>${r.rate}</td><td>${esc(r.attack)}</td><td>${tag(r.risk)}</td><td>${r.score}</td></tr>`).join('')
    : '<tr><td colspan="11" class="empty">No packets match these filters.</td></tr>';
}
async function refresh(method = 'GET', url = '/api/state', body) { render(await api(url, method, body)); loadPackets(); }
$('monitor').onclick = e => {
  if (timer) { clearInterval(timer); timer = null; e.target.textContent = 'Start monitoring'; e.target.classList.remove('on'); }
  else { timer = setInterval(() => refresh('POST', '/api/tick'), 2000); e.target.textContent = 'Stop monitoring'; e.target.classList.add('on'); }
};
$('gen').onclick = () => refresh('POST', '/api/generate');
$('sim').onclick = () => refresh('POST', '/api/simulate', {scenario: $('scenario').value});
$('clearAlerts').onclick = () => refresh('POST', '/api/alerts/clear');
$('alerts').onclick = e => { const id = e.target.dataset.id; if (id) refresh('POST', `/api/alerts/${id}/resolve`); };
['q', 'fAttack', 'fRisk'].forEach(i => $(i).addEventListener('input', loadPackets));
refresh();
</script>
</body>
</html>
'''
