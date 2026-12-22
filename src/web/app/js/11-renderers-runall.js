function renderLateral(rows) {
  if (!rows.length) return '';
  return huntSection(`Lateral movement candidates (${rows.length})`, `
    <table><tr><th>score</th><th>src &rarr; dst</th><th class="num">port</th><th class="num">conns</th><th class="num">bytes</th><th>first seen</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td>
      <td>${esc(r.src_ip)} &rarr; <b>${esc(r.dst_ip)}</b></td>
      <td class="num">${r.dst_port ?? '-'}</td><td class="num">${r.conns}</td>
      <td class="num">${fmtBytes(r.bytes)}</td><td>${fmtStamp(r.firstSeenMs)}</td></tr>`).join('')}</table>
    <div class="hint">workstation-to-workstation traffic on admin ports (SMB/RDP/WinRM/RPC), no server involved = worm or hands-on-keyboard movement</div>`);
}

function renderScan(rows) {
  if (!rows.length) return '';
  return huntSection(`Port scans (${rows.length})`, `
    <p class="hint">one host touching many (host, port) pairs with tiny or empty responses - internal discovery sweeps before lateral movement. Click events for the raw rows.</p>
    <table><tr><th>score</th><th>src</th><th class="num">pairs</th><th class="num">ports</th><th class="num">conns</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.src_ip)}</td><td class="num">${r.pairs}</td><td class="num">${r.ports}</td><td class="num">${r.conns}</td><td class="hint">${esc(r.detail)}${r.samples.length ? '<br>' + r.samples.map(esc).join('<br>') : ''}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderTransfer(rows) {
  if (!rows.length) return '';
  return huntSection(`Payload downloads with follow-on contact (${rows.length})`, `
    <p class="hint">an executable/archive download followed by first-ever contact with a new host - classic dropper/staging chain (T1105). Click events for the raw rows.</p>
    <table><tr><th>score</th><th>src</th><th class="num">bytes</th><th>payload</th><th>new dsts (first after)</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.src_ip)}</td><td class="num">${fmtBytes(r.bytes_recv)}</td><td class="hint">${esc(r.uri)}</td><td>${esc(r.new_dsts.slice(0, 4).map((d, i) => `${d} (${Math.round((r.delta_ms !== null && i === 0 ? r.delta_ms : 0) / 1000)}s)`).join(', '))}${r.new_dsts.length > 4 ? `, +${r.new_dsts.length - 4} more` : ''}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderExfil(rows) {
  if (!rows.length) return '';
  return huntSection(`Exfil-direction flows (${rows.length})`, `
    <p class="hint">internal hosts uploading far more to an external destination than they get back - legit traffic is download-dominated (T1041). Cloud backup can look like this too; check the destination before escalating.</p>
    <table><tr><th>score</th><th>src &rarr; dst</th><th class="num">sent</th><th class="num">recvd</th><th class="num">ratio</th><th class="num">conns</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.src_ip)} &rarr; <b>${esc(r.dst_ip)}</b></td><td class="num">${fmtBytes(r.sent)}</td><td class="num">${fmtBytes(r.recv)}</td><td class="num">${r.ratio === Infinity ? 'one-way' : r.ratio.toFixed(1) + ':1'}</td><td class="num">${r.conns}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}" data-dst="${esc(r.dst_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderDdnsC2(rows) {
  if (!rows.length) return '';
  return huntSection(`Dynamic-DNS C2 candidates (${rows.length})`, `
    <p class="hint">free dynamic-DNS domains (hopto.org, ddns.net, duckdns.org, ...) queried by very few internal hosts - legit shared domains have many sources; C2 channels over dynamic DNS usually have one (T1071.004). Some home-lab users also have dynamic-DNS names, so check the querier before escalating.</p>
    <table><tr><th>score</th><th>domain</th><th class="num">queries</th><th class="num">names</th><th class="num">sources</th><th class="num">txt</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.domain)}</b></td><td class="num">${r.conns}</td><td class="num">${r.subdomains}</td><td class="num">${r.srcs}</td><td class="num">${Math.round(r.txtShare * 100)}%</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderResponseOutlier(rows) {
  if (!rows.length) return '';
  return huntSection(`Response-size outliers (${rows.length})`, `
    <p class="hint">web responses far off the normal size for their path: one huge 200 next to small ones can be a successful injection dumping data; one source with many errors and tiny responses can be blind/error-based probing (T1190). Confirm against the URI and source before escalating.</p>
    <table><tr><th>score</th><th>form</th><th>server</th><th>uri</th><th class="num">reqs</th><th class="num">median resp</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.form)}</td><td>${esc(r.host)}</td><td class="hint">${esc(r.form === 'large' ? r.uri : '-')}</td><td class="num">${r.reqs}</td><td class="num">${fmtBytes(r.medianRecv)}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-dst="${esc(r.host)}">events</button></td></tr>`).join('')}</table>`);
}

function renderPcr(rows) {
  if (!rows.length) return '';
  return huntSection(`Pushed-connection-remote (PCR) outliers (${rows.length})`, `
    <p class="hint">per-host push/pull balance: PCR = (sent - recv) / total, from +1.0 (all upload) to -1.0 (all download). Hosts far on the upload side, or drowning in DNS queries vs actual flows, are exfil candidates (T1041 / T1048.003). Backup jobs can look like this too.</p>
    <table><tr><th>score</th><th>form</th><th>host</th><th class="num">PCR</th><th class="num">sent</th><th class="num">recvd</th><th class="num">events</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.form)}</td><td><b>${esc(r.host)}</b></td><td class="num">${r.pcr >= 0 ? '+' : ''}${r.pcr.toFixed(2)}</td><td class="num">${fmtBytes(r.sent)}</td><td class="num">${fmtBytes(r.recv)}</td><td class="num">${r.conns}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.host)}">events</button></td></tr>`).join('')}</table>`);
}

function renderIngress(rows) {
  if (!rows.length) return '';
  return huntSection(`External remote-services ingress (${rows.length})`, `
    <p class="hint">outside sources reaching internal SSH/RDP/WinRM/VNC ports: exposed remote access from the internet is the classic way in, and new client names or odd hours are stolen-credential tells (T1133). Check whether these sources are known VPN/scanner assets before escalating.</p>
    <table><tr><th>score</th><th>source</th><th class="num">hosts</th><th class="num">sessions</th><th>ports</th><th class="num">traffic</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td class="num">${r.dsts}</td><td class="num">${r.conns}</td><td>${esc(r.ports.join('/'))}</td><td class="num">${fmtBytes(r.bytes)}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderRareUri(rows) {
  if (!rows.length) return '';
  return huntSection(`Rare URIs (${rows.length})`, `
    <p class="hint">URIs requested at most a couple of times across the whole dataset from one source: one-off probes, forgotten admin endpoints, or data drops (T1190). Exploit-pattern URIs are matched separately in the web hunt; static assets are excluded here.</p>
    <table><tr><th>score</th><th>uri</th><th class="num">reqs</th><th>source</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.uri)}${r.sensitive ? ' <b>[sensitive path]</b>' : ''}</td><td class="num">${r.reqs}</td><td>${esc(r.sampleSrc)}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.sampleSrc)}">events</button></td></tr>`).join('')}</table>`);
}

function renderDga(rows) {
  if (!rows.length) return '';
  return huntSection(`Per-src DNS noise, DGA-shaped (${rows.length})`, `
    <p class="hint">one source asking mostly unique names that mostly fail to resolve: the DGA beacon tell (T1568.002), also failed-resolution scanning or misconfigured churn. Legit resolvers repeat names; DGA never does.</p>
    <table><tr><th>score</th><th>source</th><th class="num">queries</th><th class="num">NXDOMAIN</th><th class="num">unique</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td class="num">${r.queries}</td><td class="num">${r.nxDomains}</td><td class="num">${r.uniqueQnames}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderAuthBrute(rows) {
  if (!rows.length) return '';
  return huntSection(`HTTP auth brute/spray (${rows.length})`, `
    <p class="hint">one source getting mostly 401/403 from one server: password spraying and credential stuffing look like failure floods with few or no successes (T1110). Real users fail occasionally and succeed.</p>
    <table><tr><th>score</th><th>source</th><th>server</th><th class="num">failures</th><th class="num">successes</th><th class="num">reqs</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src)}</b></td><td>${esc(r.host)}</td><td class="num">${r.failures}</td><td class="num">${r.successes}</td><td class="num">${r.total}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.src)}">events</button></td></tr>`).join('')}</table>`);
}

function renderFastFlux(rows) {
  if (!rows.length) return '';
  return huntSection(`Fast-flux domains (${rows.length})`, `
    <p class="hint">one name resolving to a rotating set of many IPs whose answer sets churn between lookups: fast-flux C2 infrastructure (T1568.001). Big CDNs also return many IPs, but their sets stay stable - the churn check is what tells them apart.</p>
    <table><tr><th>score</th><th>domain</th><th class="num">lookups</th><th class="num">distinct IPs</th><th class="num">churn</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.qname)}</b></td><td class="num">${r.lookups}</td><td class="num">${r.distinctIps}</td><td class="num">${Math.round(r.churn * 100)}%</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderDnsLookalike(rows) {
  if (!rows.length) return '';
  return huntSection(`Lookalike domains (${rows.length})`, `
    <p class="hint">queried base domains impersonating a brand through lookalike spelling, Punycode, edit distance or a brand plus lure keyword (T1583.001). Real brand domains stay quiet.</p>
    <table><tr><th>score</th><th>domain</th><th>brand</th><th>kind</th><th class="num">lookups</th><th class="num">sources</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.domain)}</b></td><td>${esc(r.brand)}</td><td>${esc(r.kind)}</td><td class="num">${r.queries}</td><td class="num">${r.sources}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderAuthSpray(rows) {
  if (!rows.length) return '';
  return huntSection(`Identity password spray (${rows.length})`, `
    <p class="hint">one source failing identity sign-ins across many accounts: Entra sign-in, O365 UAL or CloudTrail ConsoleLogin records (T1110.003). A real user retries one account and succeeds.</p>
    <table><tr><th>score</th><th>source</th><th class="num">failures</th><th class="num">accounts</th><th class="num">successes</th><th>sample users</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td class="num">${r.failures}</td><td class="num">${r.distinctUsers}</td><td class="num">${r.successes}</td><td class="hint">${esc(r.sampleUsers.join(', '))}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderCloudControl(rows) {
  if (!rows.length) return '';
  return huntSection(`Cloud control-plane (${rows.length})`, `
    <p class="hint">root activity, audit-log tampering, credential and permission changes, and public exposure from CloudTrail, GCP audit, O365 UAL and Entra records. Failed calls are ignored.</p>
    <table><tr><th>score</th><th>category</th><th>actor</th><th>action</th><th>source</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.category)}</td><td><b>${esc(r.actor)}</b></td><td>${esc(r.action)}</td><td>${esc(r.src_ip)}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderImpossibleTravel(rows) {
  if (!rows.length) return '';
  return huntSection(`Impossible travel (${rows.length})`, `
    <p class="hint">the same account signing in successfully from different countries faster than commercial travel allows (T1078). Failed attempts and same-country sign-ins stay quiet.</p>
    <table><tr><th>score</th><th>user</th><th>from</th><th>to</th><th class="num">gap</th><th class="num">distance</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.user)}</b></td><td>${esc([r.fromCity, r.fromCountry].filter(Boolean).join(', '))}</td><td>${esc([r.toCity, r.toCountry].filter(Boolean).join(', '))}</td><td class="num">${r.gapMinutes}m</td><td class="num">${r.distanceKm === null ? '-' : `${r.distanceKm.toLocaleString()} km`}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderTlsWeak(rows) {
  if (!rows.length) return '';
  return huntSection(`Weak TLS endpoints (${rows.length})`, `
    <p class="hint">external TLS endpoints presenting legacy protocol versions (SSLv2/SSLv3/TLS 1.0/1.1) or self-signed certificates. Internal services and current TLS stay quiet.</p>
    <table><tr><th>score</th><th>endpoint</th><th>SNI</th><th>weak versions</th><th>certificate</th><th class="num">sessions</th><th class="num">sources</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.dst_ip)}${r.dst_port === null ? '' : `:${r.dst_port}`}</b></td><td>${esc(r.host || '-')}</td><td>${esc((r.weakVersions || []).join(', ') || '-')}</td><td>${r.selfSigned ? 'self-signed' : 'trusted'}</td><td class="num">${r.sessions}</td><td class="num">${r.sources}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderTlsNonStdPort(rows) {
  if (!rows.length) return '';
  return huntSection(`TLS on non-standard ports (${rows.length})`, `
    <p class="hint">external endpoints carrying TLS on ports not normally used for it (T1571). Standard TLS ports and internal services stay quiet.</p>
    <table><tr><th>score</th><th>endpoint</th><th>SNI</th><th class="num">sessions</th><th class="num">sources</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.dst_ip)}:${r.dst_port}</b></td><td>${esc(r.host || '-')}</td><td class="num">${r.sessions}</td><td class="num">${r.sources}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderHttpNonStdPort(rows) {
  if (!rows.length) return '';
  return huntSection(`HTTP on non-standard ports (${rows.length})`, `
    <p class="hint">external endpoints serving HTTP on ports not normally used for the web (T1571). Standard web ports and internal services stay quiet.</p>
    <table><tr><th>score</th><th>endpoint</th><th>host</th><th class="num">requests</th><th class="num">sources</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.dst_ip)}:${r.dst_port}</b></td><td>${esc(r.host || '-')}</td><td class="num">${r.requests}</td><td class="num">${r.sources}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.sampleSrc)}">events</button></td></tr>`).join('')}</table>`);
}

function renderHttpEncodedUri(rows) {
  if (!rows.length) return '';
  return huntSection(`Encoded HTTP URI payloads (${rows.length})`, `
    <p class="hint">base64-shaped payloads carried in URL paths or query strings (T1132.001): encoded C2 check-ins and chunked data exfiltration over HTTP. Plain slugs, lowercase hex IDs and dotted JWTs stay quiet.</p>
    <table><tr><th>score</th><th>source</th><th>destination</th><th>host</th><th class="num">requests</th><th class="num">URIs</th><th class="num">longest</th><th>sample URI</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td>${esc(r.dst_ip)}</td><td>${esc(r.host || '-')}</td><td class="num">${r.requests}</td><td class="num">${r.uris}</td><td class="num">${r.maxLen}</td><td class="hint">${esc(r.sampleUri)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderCustomHunt(rows) {
  if (!rows.length) return '';
  const hunt = rows[0] && rows[0].hunt ? rows[0].hunt : 'local';
  return huntSection(`Local module: ${esc(hunt)} (${rows.length})`, `
    <table><tr><th>score</th><th>subject</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.subject)}</b></td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>
    <div class="hint">local module hunt - operator-installed detector, not a built-in; verify before acting</div>`);
}

function renderExfilApp(rows) {
  if (!rows.length) return '';
  return huntSection(`Exfil over allowed apps (${rows.length})`, `
    <p class="hint">large upload-dominant flows to external destinations over allowed web or SSL apps - data leaving through traffic the firewall permitted, not blocked. Cloud backup and file-sharing apps can look like this too; confirm the destination before escalating.</p>
    <table><tr><th>score</th><th>src &rarr; dst</th><th>app</th><th class="num">sent</th><th class="num">recvd</th><th class="num">ratio</th><th class="num">flows</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.src_ip)} &rarr; <b>${esc(r.dst_host || r.dst_ip)}</b></td><td>${esc(r.app || '-')}</td><td class="num">${fmtBytes(r.sentBytes)}</td><td class="num">${fmtBytes(r.recvBytes)}</td><td class="num">${r.ratio === Infinity ? 'one-way' : r.ratio.toFixed(1) + ':1'}</td><td class="num">${r.flows}</td><td class="hint">${esc(r.detail)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}" data-dst="${esc(r.dst_ip)}">events</button></td></tr>`).join('')}</table>`);
}

function renderNetworkAuth(rows) {
  if (!rows.length) return '';
  return huntSection(`Network auth failures (${rows.length})`, `
    <p class="hint">repeated Kerberos or NTLM failures from one source/user pair - credential guessing or a misconfigured service account. Confirm the identity owner before escalating.</p>
    <table><tr><th>score</th><th>source</th><th>user</th><th class="num">fails</th><th class="num">dst(s)</th><th>apps</th><th>error</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip || '-')}</b></td><td>${esc(r.user_name || '-')}</td><td class="num">${r.fails}</td><td class="num">${r.distinctDsts}</td><td>${esc((r.apps || []).join('/'))}</td><td class="hint">${esc(r.errorMsg || '-')}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderSmbLateral(rows) {
  if (!rows.length) return '';
  return huntSection(`Lateral SMB movement (${rows.length})`, `
    <p class="hint">one internal source reaching many internal hosts on 445, or touching ADMIN$/C$/IPC$ - a lateral-movement pattern. Confirm host role before escalating.</p>
    <table><tr><th>score</th><th>source</th><th class="num">targets</th><th>target list</th><th class="num">admin hits</th><th>file actions</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td class="num">${r.distinctDsts}</td><td class="hint">${esc((r.targets || []).join(', '))}</td><td class="num">${r.adminShareHits}</td><td>${esc((r.fileActions || []).join(', ') || '-')}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderPolicyAnomaly(rows) {
  if (!rows.length) return '';
  return huntSection(`Policy anomalies (${rows.length})`, `
    <p class="hint">default or implicit rules, or rules never seen in the tenant's other event windows - a first-seen rule can be a shadow policy, a default rule can be a misconfigured deny. Confirm with the firewall owner before escalating.</p>
    <table><tr><th>score</th><th>rule</th><th>zones</th><th class="num">hits</th><th class="num">bytes</th><th class="num">srcs</th><th>flags</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.rule_name || r.rule_id || '-')}</b></td><td>${esc(r.src_zone || '-')} &rarr; ${esc(r.dst_zone || '-')}</td><td class="num">${r.hits}</td><td class="num">${fmtBytes(r.bytes)}</td><td class="num">${r.distinctSrcs}</td><td>${[r.isNew ? 'new' : '', r.isDefault ? 'default' : ''].filter(Boolean).join(', ') || '-'}</td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`);
}

function renderFileIntel(rows) {
  if (!rows.length) return '';
  return huntSection(`File hash intel matches (${rows.length})`, `
    <p class="hint">observed file transfers whose SHA-256 matches a tenant known-bad indicator - confirm the file name and source host before escalating. A hash match is evidence the file was seen, not proof it ran.</p>
    <table><tr><th>score</th><th>file</th><th>hash</th><th>source</th><th class="num">flows</th><th>destinations</th><th class="num">first</th><th class="num">last</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.file_name || '-')}</b></td><td><code>${esc(r.file_hash)}</code></td><td>${esc(r.src_ip || '-')}</td><td class="num">${r.flows}</td><td class="hint">${esc((r.dsts || []).join(', ') || '-')}</td><td class="num">${fmtStamp(r.firstTs)}</td><td class="num">${fmtStamp(r.lastTs)}</td><td class="hint">${esc(r.detail)}</td><td>${r.src_ip ? `<button class="ev-btn" data-src="${esc(r.src_ip)}" data-q="${esc(r.file_hash)}">events</button>` : ''}</td></tr>`).join('')}</table>`);
}

function renderTlsAnomaly(rows) {
  if (!rows.length) return '';
  return huntSection(`TLS cert / SNI anomalies (${rows.length})`, `
    <p class="hint">external TLS flows with invalid certificate validation or SNI/cert mismatch - inspect the certificate issuer and JA3S before blocking a destination, since TLS interception can trigger both flags.</p>
    <table><tr><th>score</th><th>source -> destination</th><th>flags</th><th class="num">flows</th><th>validation</th><th>version</th><th>issuer</th><th>ja3s</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.subject)}</b></td><td>${esc((r.flags || []).join(', '))}</td><td class="num">${r.flows}</td><td>${esc((r.validations || []).join(', ') || '-')}</td><td>${esc((r.versions || []).join(', ') || '-')}</td><td class="hint">${esc((r.issuers || []).join(', ') || '-')}</td><td class="hint">${esc((r.ja3s || []).join(', ') || '-')}</td><td class="hint">${esc(r.detail)}</td><td>${r.src_ip ? `<button class="ev-btn" data-src="${esc(r.src_ip)}" data-q="${esc(r.dst_ip)}">events</button>` : ''}</td></tr>`).join('')}</table>`);
}

function renderDenySpike(rows) {
  if (!rows.length) return '';
  return huntSection(`Deny spikes (${rows.length})`, `
    <p class="hint">one source with a burst of denied or dropped flows across many ports - a firewall sweep or a misconfigured scanner, often a first step before lateral movement. Confirm the source and ports before escalating.</p>
    <table><tr><th>score</th><th>source</th><th class="num">denies</th><th class="num">dst hosts</th><th class="num">ports</th><th>sample ports</th><th>first seen</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td><b>${esc(r.src_ip)}</b></td><td class="num">${r.denies}</td><td class="num">${r.distinctDsts}</td><td class="num">${r.distinctPorts}</td><td class="hint">${esc((r.samplePorts || []).join(', '))}</td><td>${fmtStamp(r.firstTs)}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}">events</button></td></tr>`).join('')}</table>`);
}

const HUNT_RENDERERS = {
  beaconing: (r) => renderBeaconing(r.findings),
  'fft-beacons': (r) => renderFftBeacons(r.findings),
  'long-conns': (r) => renderLongConns(r.findings),
  volume: (r) => renderVolume(r.findings),
  dnstunnel: (r) => renderDnsTunnel(r.findings),
  'dns-clusters': (r) => renderDnsClusters(r.findings),
  lateral: (r) => renderLateral(r.findings),
  scan: (r) => renderScan(r.findings),
  transfer: (r) => renderTransfer(r.findings),
  exfil: (r) => renderExfil(r.findings),
  policy: (r) => renderPolicy(r.findings),
  gaps: (r) => renderGaps(r),
  web: (r) => renderWeb(r.findings),
  'ddns-c2': (r) => renderDdnsC2(r.findings),
  'resp-outlier': (r) => renderResponseOutlier(r.findings),
  pcr: (r) => renderPcr(r.findings),
  ingress: (r) => renderIngress(r.findings),
  'rare-uri': (r) => renderRareUri(r.findings),
  dga: (r) => renderDga(r.findings),
  'auth-brute': (r) => renderAuthBrute(r.findings),
  'dns-lookalike': (r) => renderDnsLookalike(r.findings),
  'auth-spray': (r) => renderAuthSpray(r.findings),
  'cloud-control': (r) => renderCloudControl(r.findings),
  'impossible-travel': (r) => renderImpossibleTravel(r.findings),
  'tls-weak': (r) => renderTlsWeak(r.findings),
  'tls-nonstd-port': (r) => renderTlsNonStdPort(r.findings),
  'http-nonstd-port': (r) => renderHttpNonStdPort(r.findings),
  'http-encoded-uri': (r) => renderHttpEncodedUri(r.findings),
  'fast-flux': (r) => renderFastFlux(r.findings),
  misconfig: (r) => renderMisconfig(r.findings),
  'deny-spike': (r) => renderDenySpike(r.findings),
  'exfil-app': (r) => renderExfilApp(r.findings),
  'policy-anomaly': (r) => renderPolicyAnomaly(r.findings),
  'smb-lateral': (r) => renderSmbLateral(r.findings),
  'network-auth': (r) => renderNetworkAuth(r.findings),
  'file-intel': (r) => renderFileIntel(r.findings),
  'tls-anomaly': (r) => renderTlsAnomaly(r.findings),
  intel: (r) => renderIntelHits(r.findings),
  'ml-anomaly': (r) => renderMl(r.findings),
  'ml-lines': (r) => renderLogLines(r.findings),
  'iso-forest': (r) => renderIsoForest(r.findings),
  custom: (r) => renderCustomHunt(r.findings || []),
};

async function runAll() {
  const out = $('huntOut');
  const label = $('huntDs').value;
  let ok = false;
  if (!label || !state.tenant) return false;
  const gen = renderGen;
  clearQueue();
  queue.datasetLabel = label;
  resetFinding();
  state.running = { label };
  updateContextBar();
  setBusy($('runAll'), true);
  book.editor = null;
  book.opener = null;
  out.innerHTML = '<div class="empty">queuing hunts...</div>';
  const bookLoad = Promise.all([loadBook(), loadFeedback()]).catch(() => {});
  try {
    const submitted = await apiPost('/api/run-all', { tenant: state.tenant, label });
    if (gen !== renderGen) return;
    const job = await trackJob(submitted.job, out);
    await bookLoad;
    if (gen !== renderGen) return;
    if (job.status !== 'ok') throw jobFailure(job);
    const result = job.result || {};
    const readiness = result.readiness || {};
    const defs = Array.isArray(readiness.catalog) ? readiness.catalog : [];
    applyHuntCatalog(defs);
    const all = Array.isArray(readiness.hunts) ? readiness.hunts : [];
    const ready = all.filter((h) => h.ready);
    const skipped = all.filter((h) => !h.ready);
    const byHunt = result.byHunt && typeof result.byHunt === 'object' ? result.byHunt : {};
    const errs = Array.isArray(result.errors) ? result.errors : [];
    const results = Object.values(byHunt);
    const meta = (results.find((r) => r?.dataset) ?? { dataset: null }).dataset;
    const someFindings = results.some((r) => r && ((r.findings?.length ?? 0) || (r.findings?.clusters?.length ?? 0) || (r.findings?.outliers?.length ?? 0)));
    const belowThreshold = results.reduce((n, r) => n + (r?.belowThreshold ?? 0), 0);
    const ruleImpact = { suppressions: {}, thresholds: {}, feedback: {} };
    const addRuleImpact = (kind, counts, maxOnly) => {
      for (const [key, value] of Object.entries(counts ?? {})) {
        const n = Number(value);
        ruleImpact[kind][key] = maxOnly ? Math.max(ruleImpact[kind][key] ?? 0, n) : (ruleImpact[kind][key] ?? 0) + n;
      }
    };
    for (const [huntId, r] of Object.entries(byHunt)) {
      if (!r?.ruleImpact || huntId === 'ensemble') continue;
      addRuleImpact('suppressions', r.ruleImpact.suppressions, false);
      addRuleImpact('thresholds', r.ruleImpact.thresholds, false);
      addRuleImpact('feedback', r.ruleImpact.feedback, false);
    }
    if (byHunt.ensemble?.ruleImpact) {
      addRuleImpact('suppressions', byHunt.ensemble.ruleImpact.suppressions, true);
      addRuleImpact('thresholds', byHunt.ensemble.ruleImpact.thresholds, true);
      addRuleImpact('feedback', byHunt.ensemble.ruleImpact.feedback, true);
    }
    setHtml(out, `
      <div class="meta">${meta ? esc(dsMeta(meta)) : ''}</div>
      ${skipped.length ? `<div class="meta">skipped: ${esc(skipped.map((h) => `${h.id} (${h.reason ?? 'not ready'})`).join('; '))}</div>` : ''}
      ${errs.length ? `<div class="error">${esc(errs.join('; '))}</div>` : ''}
      ${belowThreshold ? `<div class="meta">${belowThreshold} finding(s) hidden below severity thresholds</div>` : ''}
      ${byHunt.ensemble ? renderEnsemble(byHunt.ensemble.findings, byHunt.ensemble.suppressed, byHunt.ensemble.belowThreshold) : ''}
      ${defs.filter((h) => h.renderer !== 'ensemble' && typeof HUNT_RENDERERS[h.renderer] === 'function' && byHunt[h.id]).map((h) => HUNT_RENDERERS[h.renderer](byHunt[h.id])).join('')}
      ${!someFindings && ready.length ? '<div class="empty">no findings from any detector - either a quiet network or the data is too thin (try importing a longer window)</div>' : ''}`);
    mountVolumeChart(byHunt.volume?.findings ?? []);
    mountClusterChart();
    mountQueue();
    const queueRows = Array.isArray(byHunt.ensemble?.findings?.rows) ? byHunt.ensemble.findings.rows : [];
    const findingsCount = Math.max(queueRows.length, Number(byHunt.ensemble?.findings?.total) || 0);
    const run = { at: new Date().toISOString(), findings: findingsCount, ready: ready.length, skipped: skipped.length, errors: errs.length, ruleImpact };
    try { localStorage.setItem(lastRunKey(label), JSON.stringify(run)); } catch { /* storage unavailable */ }
    if (state.tenant && label === state.datasetLabel) state.lastRun = run;
    state.running = null;
    updateContextBar();
    ok = true;
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally {
    if (state.running && state.running.label === label) state.running = null;
    setBusy($('runAll'), false);
    updateContextBar();
    renderOverview();
  }
  return ok;
}

let briefPreviewSeq = 0;

function briefFraming() {
  return '<div class="warn" role="note">Untrusted suggestion - model output can be wrong or manipulated by log-derived text. Verify every claim against raw events before acting.</div>';
}

async function llmNextStep(out, trigger, title, buildBody) {
  if (!out) return;
  const capture = () => {
    const maskEl = out.querySelector('.llm-mask-ips');
    const detailEl = out.querySelector('.llm-omit-detail');
    out.__redaction = { maskIps: maskEl ? maskEl.checked : false, omitDetail: detailEl ? detailEl.checked : false };
    return out.__redaction;
  };
  const redaction = capture();
  const seq = (out.__seq = (out.__seq || 0) + 1);
  if (trigger) setBusy(trigger, true);
  out.innerHTML = '<div class="empty">preparing preview...</div>';
  try {
    const r = await apiPost('/api/brief/preview', buildBody(redaction));
    if (seq !== out.__seq) return;
    const remote = r.endpointLoopback ? '' : ' - remote endpoint allowed by THREATHUNT_LLM_ALLOW_REMOTE=1';
    let what = `${Number(r.includedRows)} findings`;
    if (r.mode === 'playbook') { const n = Number(r.includedRows); what = `${n} playbook step${n === 1 ? '' : 's'}`; }
    else if (r.mode === 'finding') what = 'one finding';
    setHtml(out, `<h3>${esc(title)} - preview</h3>${briefFraming()}
      <div class="meta">${esc(r.model)} at ${esc(r.endpointHost)} - sending ${esc(what)}${remote}</div>
      <div class="brief-options">
        <label><input type="checkbox" class="llm-mask-ips" ${r.redaction.maskIps ? 'checked' : ''}> Mask IPv4 addresses in subject and detail</label>
        <label><input type="checkbox" class="llm-omit-detail" ${r.redaction.omitDetail ? 'checked' : ''}> Omit detail text (send hunt, subject, score only)</label>
      </div>
      <details open><summary class="hint">Exact prompt that will be sent</summary><pre class="brief brief-preview">${esc(r.prompt)}</pre></details>
      <div class="toolbar"><button type="button" class="primary llm-send">Send to model</button><button type="button" class="llm-cancel">Cancel</button></div>`);
    out.querySelector('.llm-mask-ips').onchange = () => llmNextStep(out, trigger, title, buildBody);
    out.querySelector('.llm-omit-detail').onchange = () => llmNextStep(out, trigger, title, buildBody);
    out.querySelector('.llm-cancel').onclick = () => { out.__seq = (out.__seq || 0) + 1; setHtml(out, ''); };
    out.querySelector('.llm-send').onclick = async () => {
      const sendBtn = out.querySelector('.llm-send');
      setBusy(sendBtn, true);
      try {
        const r2 = await apiPost('/api/brief', buildBody(out.__redaction || r.redaction));
        if (seq !== out.__seq) return;
        setHtml(out, `<h3>${esc(title)}</h3>${briefFraming()}<div class="meta">${esc(r2.model)} - ${esc(r2.generated_at)}</div><div class="brief">${esc(r2.brief)}</div><div class="hint">Nothing was run. Review this suggestion and act manually.</div>`);
      } catch (err) { if (seq === out.__seq) showError(out, err); }
      finally { setBusy(sendBtn, false); }
    };
  } catch (err) { if (seq === out.__seq) showError(out, err); }
  finally { if (trigger) setBusy(trigger, false); }
}

function briefBody() {
  return {
    tenant: state.tenant,
    datasetLabel: $('huntDs').value,
    rows: queue.rows,
    redaction: { maskIps: $('briefMaskIps')?.checked === true, omitDetail: $('briefOmitDetail')?.checked === true },
  };
}

async function briefing() {
  const out = $('briefOut');
  if (!queue.rows?.length) { showError(out, new Error('run all hunts first - briefing sends the triage queue to the model')); return; }
  const seq = ++briefPreviewSeq;
  const body = briefBody();
  setBusy($('brief'), true);
  out.innerHTML = '<div class="empty">preparing preview...</div>';
  try {
    const r = await apiPost('/api/brief/preview', body);
    if (seq !== briefPreviewSeq) return;
    const capped = r.totalRows > r.includedRows ? ` (first ${Number(r.includedRows)} of ${Number(r.totalRows)})` : '';
    const remote = r.endpointLoopback ? '' : ' - remote endpoint allowed by THREATHUNT_LLM_ALLOW_REMOTE=1';
    setHtml(out, `<h2>LLM briefing - preview</h2>${briefFraming()}
      <div class="meta">${esc(r.model)} at ${esc(r.endpointHost)} - sending ${Number(r.includedRows)} findings${capped}${remote}</div>
      <div class="brief-options">
        <label><input type="checkbox" id="briefMaskIps" ${r.redaction.maskIps ? 'checked' : ''}> Mask IPv4 addresses in subject and detail</label>
        <label><input type="checkbox" id="briefOmitDetail" ${r.redaction.omitDetail ? 'checked' : ''}> Omit detail text (send hunt, subject, score only)</label>
      </div>
      <details open><summary class="hint">Exact prompt that will be sent</summary><pre class="brief brief-preview">${esc(r.prompt)}</pre></details>
      <div class="toolbar"><button class="primary" id="briefSend">Send to model</button><button id="briefCancel">Cancel</button></div>`);
    $('briefMaskIps').onchange = briefing;
    $('briefOmitDetail').onchange = briefing;
    $('briefSend').onclick = sendBriefing;
    $('briefCancel').onclick = () => { briefPreviewSeq++; setHtml(out, ''); };
  } catch (err) { if (seq === briefPreviewSeq) showError(out, err); }
  finally { setBusy($('brief'), false); }
}

async function sendBriefing() {
  const out = $('briefOut');
  const send = $('briefSend');
  setBusy($('brief'), true);
  setBusy(send, true);
  try {
    const r = await apiPost('/api/brief', briefBody());
    setHtml(out, `<h2>LLM briefing</h2>${briefFraming()}<div class="meta">${esc(r.model)} - ${esc(r.generated_at)}</div><div class="brief">${esc(r.brief)}</div>`);
  } catch (err) { showError(out, err); }
  finally { setBusy($('brief'), false); }
}
