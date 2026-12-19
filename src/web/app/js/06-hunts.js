// ---------- hunts ----------
let volumeChart = null;
function huntSection(title, inner) { return `<h2>${title}</h2>${inner || '<div class="empty">no findings</div>'}`; }

function renderBeaconing(rows) {
  if (!rows.length) return '';
  return huntSection(`Beaconing candidates (${rows.length})`, `
    <table><tr><th>score</th><th>src &rarr; dst</th><th class="num">conns</th><th class="num">mean interval</th><th class="num">jitter</th><th class="num">interval CV</th><th class="num">size CV</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td>
      <td>${esc(r.src_ip)} &rarr; <b>${esc(r.dst_ip)}</b>${r.dst_port != null ? ':' + r.dst_port : ''}</td>
      <td class="num">${r.conns}</td><td class="num">${fmtDuration(r.meanIntervalMs)}</td>
      <td class="num">&plusmn;${fmtDuration(r.jitterMs)}</td><td class="num">${r.cv.toFixed(3)}</td>
      <td class="num">${r.sizeCv == null ? '-' : r.sizeCv.toFixed(3)}</td></tr>`).join('')}</table>
    <div class="hint">low CV = regular check-ins = malware C2 phoning home</div>`);
}

function renderLongConns(rows) {
  if (!rows.length) return '';
  return huntSection(`Long connections (${rows.length})`, `
    <table><tr><th>duration</th><th>src &rarr; dst</th><th>proto</th><th class="num">sent</th><th class="num">recv</th></tr>
    ${rows.map((r) => `<tr><td><b>${fmtDuration(r.durationMs)}</b></td>
      <td>${esc(r.src_ip)} &rarr; ${esc(r.dst_ip)}${r.dst_port != null ? ':' + r.dst_port : ''}</td>
      <td>${esc(r.proto ?? '-')}</td><td class="num">${fmtBytes(r.bytesSent)}</td><td class="num">${fmtBytes(r.bytesRecv)}</td></tr>`).join('')}</table>`);
}

function renderVolume(rows) {
  if (!rows.length) return '';
  return huntSection(`Top hosts by volume (${rows.length})`, `
    <canvas id="volumeChart" role="img" aria-label="Bar chart of top hosts by bytes; data table follows">Bar chart of top hosts by bytes; data table follows.</canvas>
    <table><tr><th>host</th><th class="num">bytes</th><th class="num">conns</th><th class="num">vs median</th></tr>
    ${rows.map((r) => `<tr><td>${esc(r.ip)}</td><td class="num">${fmtBytes(r.bytes)}</td><td class="num">${r.conns}</td>
      <td class="num ${r.medianRatio != null && r.medianRatio >= 10 ? 'up' : ''}">${r.medianRatio == null ? '&infin;' : r.medianRatio.toFixed(1) + 'x'}</td></tr>`).join('')}</table>`);
}

function mountVolumeChart(rows) {
  const canvas = $('volumeChart');
  if (!canvas) return;
  const top = rows.slice(0, 15);
  if (volumeChart) volumeChart.destroy();
  volumeChart = new Chart(canvas, {
    type: 'bar',
    data: {
      labels: top.map((r) => r.ip),
      datasets: [{ label: 'bytes transferred', data: top.map((r) => r.bytes), backgroundColor: '#58a6ffcc' }],
    },
    options: {
      indexAxis: 'y',
      animation: false,
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => fmtBytes(c.raw) } } },
      scales: { x: { ticks: { callback: (v) => fmtBytes(v) }, grid: { color: '#30363d' } }, y: { grid: { display: false } } },
    },
  });
}

function renderDnsTunnel(rows) {
  if (!rows.length) return '';
  return huntSection(`DNS tunneling / DGA candidates (${rows.length})`, `
    <table><tr><th>score</th><th>base domain</th><th class="num">unique names</th><th class="num">queries</th><th class="num">NXDOMAIN</th><th class="num">TXT</th><th class="num">max label</th><th class="num">entropy</th><th class="num">resolved ips -> conns</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.base)}</b></td>
      <td class="num">${r.uniqueQnames.toLocaleString()}</td><td class="num">${r.conns.toLocaleString()}</td>
      <td class="num">${(r.nxRatio * 100).toFixed(0)}%</td><td class="num">${(r.txtShare * 100).toFixed(0)}%</td>
      <td class="num">${r.maxLabelLen}</td><td class="num">${r.avgEntropy.toFixed(2)}</td>
      <td class="num">${r.joinedConns ? `${r.resolvedIps} -> ${r.joinedConns}` : '-'}</td></tr>`).join('')}</table>
    <div class="hint">many unique high-entropy subdomains under one base = DNS tunneling; NXDOMAIN floods = DGA; conns reaching the resolved answer IPs confirm real tunnel traffic</div>`);
}

function renderFftBeacons(rows) {
  if (!rows.length) return '';
  return huntSection(`FFT beacon candidates (${rows.length})`, `
    <table><tr><th>score</th><th>src &rarr; dst</th><th class="num">conns</th><th class="num">period</th><th class="num">peak vs noise</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td>
      <td>${esc(r.src_ip)} &rarr; <b>${esc(r.dst_ip)}</b>${r.dst_port != null ? ':' + r.dst_port : ''}</td>
      <td class="num">${r.conns}</td><td class="num">${fmtDuration(r.periodMs)}</td>
      <td class="num">${r.peakRatio}x</td></tr>`).join('')}</table>
    <div class="hint">spectral peak in the connection-count time series = scheduled check-in, even with jitter the interval-CV hunt misses</div>`);
}

let clusterChart = null;
let clusterData = null;
function renderDnsClusters(res) {
  if (!res.clusters.length && !res.outliers.length) return '';
  clusterData = res.scatter;
  return huntSection(`DNS name clustering (${res.uniqueQnames.toLocaleString()} unique names &rarr; ${res.clusters.length} clusters, ${res.noise} lone outliers)`, `
    <canvas id="clusterChart" height="110" role="img" aria-label="Scatter plot of DNS name clusters; cluster table follows">Scatter plot of DNS name clusters; cluster table follows.</canvas>
    <table><tr><th>cluster</th><th class="num">names</th><th class="num">entropy</th><th class="num">max label</th><th class="num">digits</th><th class="num">rarity</th><th>samples</th></tr>
    ${res.clusters.map((c) => `<tr><td><b>${c.cluster}</b></td><td class="num">${c.size}</td>
      <td class="num">${c.meanEntropy.toFixed(2)}</td><td class="num">${c.meanMaxLabel.toFixed(0)}</td>
      <td class="num">${(c.meanDigitRatio * 100).toFixed(0)}%</td><td class="num">${c.meanRarity.toFixed(2)}</td>
      <td class="mono">${esc(c.samples.slice(0, 3).join(', '))}</td></tr>`).join('')}</table>
    ${res.outliers.length ? `<div class="hint">lone outliers: ${res.outliers.map((o) => esc(o.qname)).join(' &middot; ')}</div>` : ''}
    <div class="hint">density clusters over engineered name features - the weird names land in their own small cluster (unsupervised, no baseline needed)</div>`);
}

function mountClusterChart() {
  const canvas = $('clusterChart');
  if (!canvas || !clusterData) return;
  const noise = clusterData.filter((p) => p.c === -1);
  const clustered = clusterData.filter((p) => p.c >= 0);
  const palette = ['#f85149', '#d29922', '#3fb950', '#58a6ff', '#bc8cff', '#f778ba', '#76e3ea', '#ffa657'];
  const datasets = [
    { label: 'lone outliers', data: noise.map((p) => ({ x: p.x, y: p.y, q: p.q })), pointBackgroundColor: '#f85149', pointRadius: 3 },
    { label: 'clustered', data: clustered.map((p) => ({ x: p.x, y: p.y, q: p.q, c: p.c })), pointBackgroundColor: clustered.map((p) => palette[p.c % palette.length]), pointRadius: 2.5 },
  ];
  if (clusterChart) clusterChart.destroy();
  clusterChart = new Chart(canvas, {
    type: 'scatter',
    data: { datasets },
    options: {
      animation: false,
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c2) => c2.raw.q } } },
      scales: { x: { grid: { color: '#30363d' }, title: { display: true, text: 'PCA 1' } }, y: { grid: { color: '#30363d' }, title: { display: true, text: 'PCA 2' } } },
    },
  });
}

function renderMl(rows) {
  if (!rows.length) return '';
  return huntSection(`Population outliers - autoencoder (${rows.length})`, `
    <table><tr><th>host</th><th class="num">reconstruction error</th><th>worst-fitting features (z)</th></tr>
    ${rows.map((r) => `<tr><td><b>${esc(r.ip)}</b></td><td class="num">${r.score.toFixed(3)}</td>
      <td>${r.topDeviations.map((d) => `${esc(d.feature)}=${d.z}`).join(', ')}</td></tr>`).join('')}</table>
    <div class="hint">neural net trained on the tenant's own hosts; a bad reconstruction = "doesn't look like the rest of the estate" - where to look, not a verdict</div>`);
}

function shortToken(t) {
  return t.length > 28 ? `${t.slice(0, 25)}...` : t;
}

function renderLogLines(rows) {
  if (!rows.length) return '';
  return huntSection(`Log-line outliers - autoencoder (${rows.length})`, `
    <table><tr><th class="num">loss</th><th>line</th><th>top tokens</th></tr>
    ${rows.map((r) => `<tr><td class="num">${r.score.toFixed(3)}</td>
      <td><span class="mono">${esc(r.line.length > 220 ? `${r.line.slice(0, 217)}...` : r.line)}</span></td>
      <td class="hint">${r.topTokens.map((t) => `<span title="${esc(t.token)}">${esc(shortToken(t.token))}</span>`).join(' ')}</td></tr>`).join('')}</table>
    <div class="hint">neural net trained on the tenant's retained SIEM raw log lines (timestamps stripped); a bad token reconstruction = "doesn't look like the rest of the log stream" - where to look, not a verdict</div>`);
}

function renderIsoForest(rows) {
  if (!rows.length) return '';
  return huntSection(`Host outliers - isolation forest (${rows.length})`, `
    <table><tr><th>host</th><th class="num">conns</th><th class="num">score</th><th>strongest deviations (z)</th></tr>
    ${rows.map((r) => `<tr><td><b>${esc(r.ip)}</b></td><td class="num">${r.conns}</td><td class="num">${r.score}</td>
      <td>${r.topDeviations.map((d) => `${esc(d.feature)} z=${d.z}`).join(', ')}</td></tr>`).join('')}</table>
    <div class="hint">no trained model needed - each host is scored by how easily the forest isolates it from the population; where to look, not a verdict</div>`);
}
