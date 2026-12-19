// ---------- network map ----------
let netSimRun = 0;
function fmtStamp(ms) {
  return ms == null ? '-' : new Date(ms).toISOString().replace('T', ' ').slice(0, 16);
}

function roleColor(role) {
  return role === 'server' ? '#58a6ff' : role === 'unknown' ? '#8b949e' : '#3fb950';
}

function renderNetGraph(edges) {
  if (!edges.length) return '<h2>Network graph</h2><div class="empty">no host-to-host traffic in this dataset</div>';
  return `<h2>Network graph</h2>
    <div class="hint">drag nodes to rearrange; line width = bytes; blue = server, green = client, gray = unknown</div>
    <svg id="netSvg" width="100%" height="460" viewBox="0 0 1000 460" preserveAspectRatio="xMidYMid meet"
      style="background:var(--panel);border:1px solid var(--border);border-radius:6px;touch-action:none"></svg>`;
}

function hostButton(ip) {
  return `<button class="host-link" data-ip="${esc(ip)}" title="show host profile">${esc(ip)}</button>`;
}

function renderInventory(rows) {
  if (!rows.length) return '';
  const shown = rows.slice(0, 25);
  return `<h2>Host inventory (${rows.length})</h2>${rows.length > shown.length ? `<span class="hint">showing top ${shown.length} of ${rows.length} by bytes</span>` : ''}
    <table><tr><th>ip</th><th>role</th><th class="num">peers</th><th class="num">conns</th><th class="num">bytes</th><th>first seen</th><th>names</th></tr>
    ${shown.map((r) => `<tr><td>${hostButton(r.ip)}</td><td style="color:${roleColor(r.role)}">${esc(r.role)}</td>
      <td class="num">${r.peers}</td><td class="num">${r.conns}</td><td class="num">${fmtBytes(r.bytes)}</td>
      <td>${fmtStamp(r.firstSeenMs)}</td><td class="hint">${esc(r.names.slice(0, 3).join(', '))}</td></tr>`).join('')}</table>`;
}

function renderZeekAssets(a) {
  const hosts = a.hosts ?? [], services = a.services ?? [], software = a.software ?? [];
  if (!hosts.length && !services.length && !software.length) {
    return `<h2>Observed assets (Zeek)</h2><div class="empty">no Zeek asset logs imported - add known_hosts.log, known_services.log or software.log to a Zeek import (or upload one alone) to populate hostnames, services and software.</div>`;
  }
  const hostShown = hosts.slice(0, 25), svcShown = services.slice(0, 25), swShown = software.slice(0, 25);
  const more = (all, shown) => all > shown ? ` <span class="hint">(showing ${shown} of ${all})</span>` : '';
  return `<h2>Observed assets (Zeek)</h2>
    <div class="hint">observed from Zeek known_hosts, known_services and software logs across this tenant's Zeek imports.</div>
    <p class="hint"><b>Hosts (${hosts.length})</b>${more(hosts.length, hostShown.length)}</p>
    ${hosts.length ? `<table><tr><th>ip</th><th>hostnames</th><th>macs</th></tr>
      ${hostShown.map((r) => `<tr><td>${hostButton(r.ip)}</td><td>${esc(r.hostnames.join(', ') || '-')}</td><td class="hint">${esc(r.macs.join(', ') || '-')}</td></tr>`).join('')}</table>` : '<div class="empty">none imported</div>'}
    <p class="hint"><b>Services (${services.length})</b>${more(services.length, svcShown.length)}</p>
    ${services.length ? `<table><tr><th>ip</th><th class="num">port</th><th>proto</th><th>service</th></tr>
      ${svcShown.map((r) => `<tr><td>${hostButton(r.ip)}</td><td class="num">${r.port}</td><td>${esc(r.proto || '-')}</td><td class="hint">${esc(r.service || '-')}</td></tr>`).join('')}</table>` : '<div class="empty">none imported</div>'}
    <p class="hint"><b>Software (${software.length})</b>${more(software.length, swShown.length)}</p>
    ${software.length ? `<table><tr><th>ip</th><th>software</th><th>version</th><th>type</th></tr>
      ${swShown.map((r) => `<tr><td>${hostButton(r.ip)}</td><td>${esc(r.name)}</td><td>${esc(r.version || '-')}</td><td class="hint">${esc(r.softwareType || '-')}</td></tr>`).join('')}</table>` : '<div class="empty">none imported</div>'}`;
}

function renderZoneFlows(flows) {
  if (!flows.length) return '<h2>Zone flows</h2><div class="empty">none in this dataset - source has no interface data (FortiGate SIEM imports carry zones; Zeek logs do not)</div>';
  const max = Math.max(...flows.map((f) => f.bytes), 1);
  return `<h2>Zone flows</h2>
    <table><tr><th>zone pair</th><th style="width:220px">bytes</th><th class="num">flows</th><th class="num">conns</th></tr>
    ${flows.map((f) => `<tr><td>${esc(f.src_zone)} &rarr; ${esc(f.dst_zone)}</td>
      <td><span class="bar md"><i style="width:${Math.max(2, Math.round((f.bytes / max) * 100))}%"></i></span> ${fmtBytes(f.bytes)}</td>
      <td class="num">${f.flows}</td><td class="num">${f.conns}</td></tr>`).join('')}</table>
    <div class="hint">flows = distinct host pairs; zones come from firewall interfaces, never guessed</div>`;
}

function mountNetGraph(edges, inventory) {
  const svg = $('netSvg');
  if (!svg || !edges.length) return;
  // a new mount cancels the previous simulation loop - stacked rAF loops never let the DOM settle
  const run = ++netSimRun;
  const W = 1000, H = 460;
  const role = {};
  for (const r of inventory) role[r.ip] = r.role;
  const nodes = [];
  const idx = {};
  for (const e of edges) {
    for (const ip of [e.src_ip, e.dst_ip]) {
      if (!(ip in idx)) { idx[ip] = nodes.length; nodes.push({ ip, x: 0, y: 0, vx: 0, vy: 0, fixed: false, fx: 0, fy: 0 }); }
    }
  }
  nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / nodes.length;
    n.x = W / 2 + (Math.cos(a) * 180) + ((i % 7) - 3) * 14;
    n.y = H / 2 + (Math.sin(a) * 140) + (((i * 13) % 11) - 5) * 7;
  });
  const maxBytes = Math.max(...edges.map((e) => e.bytes), 1);
  const links = edges.map((e) => ({ s: idx[e.src_ip], t: idx[e.dst_ip], bytes: e.bytes, label: e.ports.join(',') }));

  const svgPoint = (ev) => {
    const rect = svg.getBoundingClientRect();
    return { x: ((ev.clientX - rect.left) * W) / rect.width, y: ((ev.clientY - rect.top) * H) / rect.height };
  };
  const hit = (p) => {
    for (let i = nodes.length - 1; i >= 0; i--) {
      const dx = nodes[i].x - p.x, dy = nodes[i].y - p.y;
      if (dx * dx + dy * dy < 144) return i;
    }
    return -1;
  };
  let drag = -1;
  let raf = 0;
  let downAt = null;
  svg.onpointerdown = (ev) => {
    const i = hit(svgPoint(ev));
    if (i >= 0) {
      drag = i; nodes[i].fixed = true; nodes[i].fx = nodes[i].x; nodes[i].fy = nodes[i].y;
      downAt = { x: ev.clientX, y: ev.clientY };
      tick = 0;
      // the settle budget kills the rAF chain; a drag must restart it or later drags do nothing
      if (!raf) raf = requestAnimationFrame(step);
      try { svg.setPointerCapture(ev.pointerId); } catch { /* synthetic events carry no active pointer */ }
      ev.preventDefault();
    }
  };
  svg.onpointermove = (ev) => {
    if (drag < 0) return;
    const p = svgPoint(ev);
    nodes[drag].fx = Math.max(14, Math.min(W - 14, p.x));
    nodes[drag].fy = Math.max(14, Math.min(H - 14, p.y));
  };
  const release = (ev) => {
    if (drag < 0) return;
    const i = drag;
    drag = -1;
    nodes[i].fixed = false;
    const moved = downAt && ev && (Math.abs(ev.clientX - downAt.x) > 3 || Math.abs(ev.clientY - downAt.y) > 3);
    downAt = null;
    if (!moved) showHostCard(nodes[i].ip); // click without drag = inspect
  };
  svg.onpointerup = release;
  svg.onpointercancel = () => { if (drag >= 0) { nodes[drag].fixed = false; drag = -1; downAt = null; } };

  function draw() {
    // SVG markup must be parsed in the SVG namespace - HTML parsing yields non-rendering HTMLUnknownElements
    const doc = new DOMParser().parseFromString(
      `<svg xmlns="http://www.w3.org/2000/svg">${
        links.map((l) => {
          const a = nodes[l.s], b = nodes[l.t];
          const w = 1 + Math.round(4 * Math.sqrt(l.bytes / maxBytes));
          return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="#30363d" stroke-width="${w}"><title>${esc(a.ip)} → ${esc(b.ip)} : ${esc(l.label)}</title></line>`;
        }).join('') +
        nodes.map((n) => `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="7" fill="${roleColor(role[n.ip])}" stroke="#0d1117" stroke-width="1.5" style="cursor:grab"><title>${esc(n.ip)} (${esc(role[n.ip] ?? 'unknown')})</title></circle>` +
          `<text x="${Math.min(n.x + 10, W - 84).toFixed(1)}" y="${(n.y + 4).toFixed(1)}" fill="#8b949e" font-size="11" style="pointer-events:none">${esc(n.ip)}</text>`).join('')
      }</svg>`,
      'image/svg+xml');
    svg.replaceChildren(...Array.from(doc.documentElement.childNodes));
  }

  let tick = 0;
  function step() {
    // repulsion + springs + gravity, damped; stops after a settle budget
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y;
        const d2 = Math.max(dx * dx + dy * dy, 400);
        const d = Math.sqrt(d2);
        const f = 30000 / d2;
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
      }
    }
    for (const l of links) {
      const a = nodes[l.s], b = nodes[l.t];
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
      const f = (d - 100) * 0.03;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
    }
    for (const n of nodes) {
      if (n.fixed) { n.x = n.fx; n.y = n.fy; n.vx = 0; n.vy = 0; continue; }
      n.vx += (W / 2 - n.x) * 0.0018;
      n.vy += (H / 2 - n.y) * 0.0018;
      n.vx *= 0.85; n.vy *= 0.85;
      n.x = Math.max(14, Math.min(W - 14, n.x + n.vx));
      n.y = Math.max(14, Math.min(H - 14, n.y + n.vy));
    }
    draw();
    if (++tick < 400 && run === netSimRun) raf = requestAnimationFrame(step);
    else raf = 0;
  }
  step();
}

function renderPolicy(rows) {
  if (!rows.length) return '';
  const kindLabel = { 'client-as-server': 'client acting as server', 'proxy-bypass': 'proxy bypass', 'first-contact': 'first contact', 'silent-host': 'host went silent' };
  return huntSection(`Policy violations (${rows.length})`, `
    <p class="hint">judged against this tenant's own history: workstations exposing services, clients bypassing their inferred proxy, first-ever contacts, hosts that went dark.</p>
    <table><tr><th>score</th><th>kind</th><th>src</th><th>dst</th><th class="num">conns</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(kindLabel[r.kind] ?? r.kind)}</td><td>${esc(r.src_ip)}</td><td>${esc(r.dst_ip ?? '-')}${r.dst_port !== null && r.dst_port !== undefined ? ':' + r.dst_port : ''}</td><td class="num">${r.conns}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderMisconfig(rows) {
  if (!rows.length) return '';
  const kindLabel = { 'dns-bypass': 'DNS bypass', 'cleartext-egress': 'cleartext egress', 'exposed-service': 'exposed service', 'zone-crossing': 'zone crossing', 'ip-visibility-gap': 'IP visibility gap', 'zone-path-outlier': 'zone path outlier' };
  return huntSection(`Misconfigurations (${rows.length})`, `
    <p class="hint">configuration smells rather than attacker tradecraft: clients bypassing internal DNS, cleartext protocols leaving the perimeter, risky services reachable from outside, guest zones crossing into internal networks - each finding says what to verify.</p>
    <table><tr><th>score</th><th>kind</th><th>src</th><th>dst</th><th class="num">peers</th><th class="num">conns</th><th>detail</th></tr>
    ${rows.map((m) => `<tr><td>${scoreBar(m.score)}</td><td>${esc(kindLabel[m.kind] ?? m.kind)}</td><td>${esc(m.src_ip)}</td><td>${m.zones ? esc(m.zones) : `${esc(m.dst_ip ?? '-')}${m.dst_port !== null && m.dst_port !== undefined ? ':' + m.dst_port : ''}`}</td><td class="num">${m.peers}</td><td class="num">${m.conns}</td><td class="hint">${esc(m.detail)}</td></tr>`).join('')}</table>`);
}

function renderGaps(payload) {
  const rows = payload.findings ?? [];
  const head = payload.note ? `<h2>Visibility gaps</h2><div class="empty">${esc(payload.note)}</div>`
    : rows.length ? '' : `<h2>Visibility gaps</h2><div class="empty">no gaps - the same hosts are active in both windows (${esc(payload.from ?? '?')} vs ${esc(payload.to ?? '?')})</div>`;
  if (!rows.length) return head;
  return huntSection(`Visibility gaps (${rows.length})`, `
    <p class="hint">hosts seen in one window but not the other: new endpoints, decommissioned machines, or lost visibility. ${esc(payload.from)} vs ${esc(payload.to)}.</p>
    <table><tr><th>ip</th><th>status</th><th class="num">conns</th><th>last seen</th><th>detail</th></tr>
    ${rows.map((g) => `<tr><td>${esc(g.ip)}</td><td>${g.direction === 'vanished' ? '<span style="color:var(--yellow)">vanished</span>' : 'new'}</td><td class="num">${g.conns}</td><td>${fmtStamp(g.lastSeenMs)}</td><td class="hint">${esc(g.detail)}</td></tr>`).join('')}</table>`);
}

async function runNet() {
  const out = $('netOut');
  if (!state.tenant) return;
  const label = $('huntDs').value;
  const gen = renderGen;
  setBusy($('runNet'), true);
  const ph = 'mapping...';
  out.textContent = ph;
  try {
    const zeek = await api('/api/zeek-assets');
    if (!label) {
      if (gen !== renderGen) { if (out.textContent === ph) out.textContent = ''; return; }
      setHtml(out, renderZeekAssets(zeek));
      return;
    }
    const [inv, net] = await Promise.all([api('/api/inventory', { label }), api('/api/netmap', { label })]);
    if (gen !== renderGen) { if (out.textContent === ph) out.textContent = ''; return; }
    setHtml(out, renderNetGraph(net.edges) + '<div id="hostCard" hidden></div>' + renderInventory(inv) + renderZeekAssets(zeek) + renderZoneFlows(net.zoneFlows));
    mountNetGraph(net.edges, inv);
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runNet'), false); }
}

async function showHostCard(ip) {
  const card = $('hostCard');
  if (!card) return;
  card.hidden = false;
  card.textContent = `profiling ${ip}...`;
  try {
    const h = await api('/api/host', { ip });
    setHtml(card, `
      <h2>Host profile - ${esc(h.ip)}</h2>
      <p class="hint">${h.internal ? 'internal' : 'external'} host, present in ${h.datasetsSeen} of this tenant's event datasets</p>
      <table><tr><th class="num">peers</th><th class="num">external peers</th><th class="num">conns</th><th class="num">bytes</th><th>service surface</th><th>first seen</th><th>last seen</th></tr>
      <tr><td class="num">${h.peers}</td><td class="num">${h.extPeerCount}</td><td class="num">${h.conns}</td><td class="num">${fmtBytes(h.bytes)}</td><td>${h.inboundServiceConns} conns from ${h.inboundServicePeers} peers</td><td>${fmtStamp(h.firstSeenMs)}</td><td>${fmtStamp(h.lastSeenMs)}</td></tr></table>
      <p class="hint">ports: ${h.ports.length ? h.ports.map((p) => esc(String(p))).join(', ') : 'none recorded'} &middot; peers: ${h.peerIps.length ? h.peerIps.map(esc).join(', ') : 'none'}</p>
      <p class="hint">hostnames: ${h.hostnames?.length ? h.hostnames.map(esc).join(', ') : 'none from Zeek'}${h.macs?.length ? ` &middot; macs: ${h.macs.map(esc).join(', ')}` : ''}</p>
      <p class="hint">services: ${h.services?.length ? h.services.map((s) => `${esc(s.ip)}:${s.port}/${esc(s.proto || '?')}${s.service ? ` (${esc(s.service)})` : ''}`).join(', ') : 'none from Zeek'}</p>
      <p class="hint">software: ${h.software?.length ? h.software.map((w) => `${esc(w.name)}${w.version ? ` ${esc(w.version)}` : ''}${w.softwareType ? ` [${esc(w.softwareType)}]` : ''}`).join(', ') : 'none from Zeek'}</p>`);
  } catch (err) { showError(card, err); }
}

async function runBaseline() {
  const out = $('baselineOut');
  if (!state.tenant) return;
  const gen = renderGen;
  setBusy($('runBaseline'), true);
  const ph = 'profiling...';
  out.textContent = ph;
  try {
    const p = await api('/api/profile');
    if (gen !== renderGen) { if (out.textContent === ph) out.textContent = ''; return; }
    const cov = Object.keys(p.coverage).sort().map((k) => `${k} dataset${k === '1' ? '' : 's'}: ${p.coverage[k]} hosts`).join(' &middot; ');
    setHtml(out, `
      <h2>Tenant baseline - ${esc(state.tenant)}</h2>
      <p class="hint">learned from every imported window of this tenant; the policy hunt judges new windows against it.</p>
      <table><tr><th class="num">hosts</th><th class="num">internal</th><th class="num">external</th><th class="num">servers</th><th class="num">clients</th><th class="num">unknown</th></tr>
      <tr><td class="num">${p.hosts}</td><td class="num">${p.internal}</td><td class="num">${p.external}</td><td class="num">${p.roles.server}</td><td class="num">${p.roles.client}</td><td class="num">${p.roles.unknown}</td></tr></table>
      <h2>Inferred proxies</h2>
      ${p.proxies.length ? `<table><tr><th>proxy</th><th class="num">clients</th><th class="num">ext targets</th><th class="num">users</th></tr>${p.proxies.map((x) => `<tr><td>${esc(x.ip)}</td><td class="num">${x.clients}</td><td class="num">${x.extTargets}</td><td class="num">${x.users}</td></tr>`).join('')}</table><p class="hint">heuristic: proxy-port fan-in from 3+ peers plus 8+ distinct external web targets - inferred, verify before acting.</p>` : '<div class="empty">none inferred - no host combines proxy-port fan-in with wide external web egress</div>'}
      <h2>Dataset coverage</h2>
      <p class="hint">${cov || 'no data yet'}</p>
      <h2>Top hosts by traffic</h2>
      <table><tr><th>ip</th><th>role</th><th class="num">peers</th><th class="num">external peers</th><th class="num">conns</th><th class="num">bytes</th><th class="num">datasets</th></tr>
      ${p.top.map((h) => `<tr><td>${esc(h.ip)}</td><td>${esc(h.role)}</td><td class="num">${h.peers}</td><td class="num">${h.extPeerCount}</td><td class="num">${h.conns}</td><td class="num">${fmtBytes(h.bytes)}</td><td class="num">${h.datasetsSeen}</td></tr>`).join('')}</table>`);
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runBaseline'), false); }
}

$('runDiff').onclick = runDiff;
$('diffExport').onclick = downloadDiffCsv;
$('runAll').onclick = runAll;
$('brief').onclick = briefing;
$('runNet').onclick = runNet;
$('runBaseline').onclick = runBaseline;

function renderDrift(r) {
  if (!r) return '';
  if (r.note) return `<h2>Network drift</h2><div class="empty">${esc(r.note)}</div>`;
  const s = r.summary;
  return `<h2>Network drift - ${esc(s.subject)}</h2>
    <p class="hint">newest window scored against everything learned from older imports: new hosts, new talker pairs, new DNS names, off-hours activity, volume and fan-out spikes.</p>
    <div class="chips">
      <div class="chip"><b>${s.hosts}</b><small>learned hosts</small></div>
      <div class="chip"><b>${s.pairs}</b><small>learned pairs</small></div>
      <div class="chip"><b>${s.names}</b><small>learned names</small></div>
      <div class="chip"><b>${s.folded.length}</b><small>datasets learned</small></div>
    </div>
    <h2>Drift findings (${r.findings.length})</h2>${findingTable(r.findings)}`;
}

function renderPeers(r) {
  if (!r) return '';
  if (r.note) return `<h2>Peer groups</h2><div class="empty">${esc(r.note)}</div>`;
  const s = r.summary;
  return `<h2>Peer groups - ${s.groups} role/site groups</h2>
    <p class="hint">each declared host is scored against the learned medians of its role x site group: a compromised box whose own history looks consistent still stands out among its peers.</p>
    <div class="chips">
      <div class="chip"><b>${s.groups}</b><small>groups</small></div>
      <div class="chip"><b>${s.hostsScored}</b><small>hosts scored</small></div>
      <div class="chip"><b>${s.declared}</b><small>declared hosts</small></div>
    </div>
    <h2>Peer outliers (${r.findings.length})</h2>${findingTable(r.findings)}`;
}

function renderEpochs(r) {
  if (!r) return '';
  if (r.note) return `<h2>Weekly epochs</h2><div class="empty">${esc(r.note)}</div>`;
  const s = r.summary;
  return `<h2>Weekly epochs - ${s.weeks.length} weeks learned</h2>
    <p class="hint">each import lands in the ISO week of its own timestamps: hosts that go silent after weeks of activity and week-over-week volume jumps show up here.</p>
    <div class="chips">
      <div class="chip"><b>${esc(s.weeks.join(', '))}</b><small>weeks</small></div>
      <div class="chip"><b>${s.active}</b><small>active this week</small></div>
      <div class="chip"><b>${s.new}</b><small>new this week</small></div>
      <div class="chip"><b>${s.gone}</b><small>gone</small></div>
      <div class="chip"><b>${s.hosts}</b><small>hosts total</small></div>
    </div>
    <h2>Epoch findings (${r.findings.length})</h2>${findingTable(r.findings)}`;
}

async function runDrift() {
  const out = $('driftOut');
  if (!state.tenant) return;
  const gen = renderGen;
  setBusy($('runDrift'), true);
  out.innerHTML = '<div class="empty">learning...</div>';
  try {
    const [d, p, e] = await Promise.allSettled([
      api('/api/hunt', { hunt: 'drift' }),
      api('/api/hunt', { hunt: 'peers' }),
      api('/api/hunt', { hunt: 'epochs' }),
    ]);
    if (gen !== renderGen) { if (out.querySelector('.empty') && out.children.length === 1) out.innerHTML = ''; return; }
    const errs = [d, p, e].filter((x) => x.status === 'rejected').map((x) => String(x.reason && x.reason.message ? x.reason.message : x.reason));
    const parts = [
      d.status === 'fulfilled' ? renderDrift(d.value) : '',
      p.status === 'fulfilled' ? renderPeers(p.value) : '',
      e.status === 'fulfilled' ? renderEpochs(e.value) : '',
    ];
    if (errs.length) parts.push(`<div class="error">${esc([...new Set(errs)].join('; '))}</div>`);
    setHtml(out, parts.join(''));
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runDrift'), false); }
}
$('runDrift').onclick = runDrift;
for (const b of document.querySelectorAll('.tab')) b.onclick = () => showTab(b.dataset.tab);
for (const b of document.querySelectorAll('.wstab')) b.onclick = () => showWorkspace(b.dataset.ws);
// roving-tabindex navigation: arrows move within the active workspace's view tabs or the workspace bar
document.querySelector('.tabbar').addEventListener('keydown', (e) => {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight' && e.key !== 'Home' && e.key !== 'End') return;
  const wsTabs = [...document.querySelectorAll('.wstab')];
  const i = wsTabs.indexOf(document.activeElement);
  if (i < 0) return;
  const next = e.key === 'Home' ? wsTabs[0]
    : e.key === 'End' ? wsTabs[wsTabs.length - 1]
    : wsTabs[(i + (e.key === 'ArrowRight' ? 1 : wsTabs.length - 1)) % wsTabs.length];
  next.focus();
  showWorkspace(next.dataset.ws);
  e.preventDefault();
});
$('subnav').addEventListener('keydown', (e) => {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight' && e.key !== 'Home' && e.key !== 'End') return;
  const tabs = [...$('subnav').querySelectorAll('.tab:not([hidden])')];
  const i = tabs.indexOf(document.activeElement);
  if (i < 0) return;
  const next = e.key === 'Home' ? tabs[0]
    : e.key === 'End' ? tabs[tabs.length - 1]
    : tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
  next.focus();
  showTab(next.dataset.tab);
  e.preventDefault();
});
