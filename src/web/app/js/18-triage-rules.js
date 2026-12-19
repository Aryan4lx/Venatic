// ---------- triage rules ----------
function lastRuleImpact() {
  const lr = state.lastRun;
  return lr && lr.ruleImpact ? lr.ruleImpact : null;
}
function affectedCell(impact, kind, key) {
  if (!impact) return '<td class="num hint" title="run all hunts to see affected counts">-</td>';
  return `<td class="num">${Number(impact[kind]?.[String(key)] ?? 0)}</td>`;
}
function renderSuppressionList(rules) {
  const out = $('suppListOut');
  if (!rules.length) {
    setHtml(out, '<div class="empty">no suppression rules for this tenant yet</div>');
    return;
  }
  const impact = lastRuleImpact();
  setHtml(out, `<h2>Active suppressions (${rules.length})</h2>
    <div class="supp-scroll"><table><tr><th class="num">#</th><th>hunt</th><th>pattern</th><th>note</th><th>created</th><th class="num">affected</th><th></th></tr>
    ${rules.map((r) => `<tr><td class="num">${r.id}</td><td>${esc(r.hunt)}</td><td><code>${esc(r.pattern)}</code></td><td class="hint">${esc(r.note || '-')}</td><td class="hint">${esc(r.createdAt)}</td>${affectedCell(impact, 'suppressions', r.id)}<td><button type="button" class="supp-del" data-id="${r.id}" aria-label="remove suppression #${r.id}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.supp-del')) b.onclick = async () => {
    if (!state.tenant) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing suppression ${b.dataset.id}`);
      return;
    }
    try {
      await apiPost('/api/suppressions/delete', { tenant: state.tenant, id: Number(b.dataset.id) });
      setHtml($('suppOut'), `<div class="ok">suppression #${b.dataset.id} removed</div>`);
      await loadSuppressions();
      await loadQuality();
    } catch (err) { showError($('suppOut'), err); }
  };
}
async function loadSuppressions() {
  if (!state.tenant) return;
  const gen = renderGen;
  try {
    const rules = await api('/api/suppressions');
    if (gen !== renderGen) return;
    renderSuppressionList(rules);
  } catch (err) { if (gen === renderGen) showError($('suppOut'), err); }
}
$('suppForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('suppOut');
  if (!state.tenant) return;
  try {
    const r = await apiPost('/api/suppressions', {
      tenant: state.tenant,
      hunt: $('suppHunt').value,
      pattern: $('suppPattern').value.trim(),
      note: $('suppNote').value.trim(),
    });
    $('suppPattern').value = '';
    $('suppNote').value = '';
    setHtml(out, `<div class="ok">rule #${r.rule.id} added: ${esc(r.rule.pattern)} (${esc(r.rule.hunt)}) - re-run hunts to apply it</div>`);
    await loadSuppressions();
    await loadQuality();
  } catch (err) { showError(out, err); }
};
$('refreshSupp').onclick = () => { loadSuppressions(); loadThresholds(); loadFeedback(); loadQuality(); };

// ---------- severity thresholds ----------
function renderThresholdList(thresholds) {
  const out = $('threshListOut');
  if (!thresholds.length) {
    setHtml(out, '<div class="empty">no severity thresholds for this tenant yet</div>');
    return;
  }
  const impact = lastRuleImpact();
  setHtml(out, `<h2>Active thresholds (${thresholds.length})</h2>
    <div class="supp-scroll"><table><tr><th>hunt</th><th class="num">min score</th><th>updated</th><th class="num">affected</th><th></th></tr>
    ${thresholds.map((t) => `<tr><td>${esc(t.hunt)}</td><td class="num">${t.minScore}</td><td class="hint">${esc(t.updatedAt)}</td>${affectedCell(impact, 'thresholds', t.hunt)}<td><button type="button" class="thresh-del" data-hunt="${esc(t.hunt)}" aria-label="remove threshold ${esc(t.hunt)}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.thresh-del')) b.onclick = async () => {
    if (!state.tenant) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing threshold ${b.dataset.hunt}`);
      return;
    }
    try {
      await apiPost('/api/thresholds/delete', { tenant: state.tenant, hunt: b.dataset.hunt });
      setHtml($('threshOut'), '<div class="ok">threshold removed</div>');
      await loadThresholds();
      await loadQuality();
    } catch (err) { showError($('threshOut'), err); }
  };
}
async function loadThresholds() {
  if (!state.tenant) return;
  const gen = renderGen;
  try {
    const thresholds = await api('/api/thresholds');
    if (gen !== renderGen) return;
    renderThresholdList(thresholds);
  } catch (err) { if (gen === renderGen) showError($('threshOut'), err); }
}
$('threshForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('threshOut');
  if (!state.tenant) return;
  try {
    const r = await apiPost('/api/thresholds', {
      tenant: state.tenant,
      hunt: $('threshHunt').value,
      minScore: Number($('threshScore').value),
    });
    $('threshScore').value = '';
    setHtml(out, `<div class="ok">threshold set: ${esc(r.threshold.hunt)} &ge; ${r.threshold.minScore} - re-run hunts to apply it</div>`);
    await loadThresholds();
    await loadQuality();
  } catch (err) { showError(out, err); }
};
// ---------- analyst feedback ----------
function renderFeedbackList(rules) {
  const out = $('fbListOut');
  if (!out) return;
  if (!rules.length) {
    setHtml(out, '<div class="empty">no feedback rules for this tenant yet</div>');
    return;
  }
  const impact = lastRuleImpact();
  setHtml(out, `<h2>Active feedback (${rules.length})</h2>
    <div class="supp-scroll"><table><tr><th class="num">#</th><th>hunt</th><th>pattern</th><th>verdict</th><th>note</th><th>updated</th><th class="num">affected</th><th></th></tr>
    ${rules.map((r) => `<tr><td class="num">${r.id}</td><td>${esc(r.hunt)}</td><td><code>${esc(r.pattern)}</code></td><td>${esc(verdictLabel(r.verdict))}</td><td class="hint">${esc(r.note || '-')}</td><td class="hint">${esc(r.updatedAt)}</td>${affectedCell(impact, 'feedback', r.id)}<td><button type="button" class="fb-del" data-id="${r.id}" aria-label="remove feedback #${r.id}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.fb-del')) b.onclick = async () => {
    if (!state.tenant) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing feedback ${b.dataset.id}`);
      return;
    }
    try {
      await apiPost('/api/feedback/delete', { tenant: state.tenant, id: Number(b.dataset.id) });
      setHtml($('fbOut'), '<div class="ok">feedback removed</div>');
      await loadFeedback();
    } catch (err) { showError($('fbOut'), err); }
  };
}
async function loadFeedback() {
  if (!state.tenant) {
    feedback.rules = [];
    renderFeedbackList([]);
    loadQuality();
    return;
  }
  const gen = renderGen;
  try {
    const rules = await api('/api/feedback');
    if (gen !== renderGen) return;
    feedback.rules = rules;
    renderFeedbackList(rules);
    if ($('queueBody') && queue.rows.length) renderQueue();
    loadQuality();
  } catch (err) { if (gen === renderGen) showError($('fbOut'), err); }
}
// ---------- disposition quality ----------
function renderQuality(r) {
  const out = $('qualityOut');
  if (!out) return;
  if (!r || !r.totals || !r.totals.total) {
    setHtml(out, '<div class="empty">no dispositions yet - set confirmed / false-positive feedback on findings to see quality rates</div>');
    return;
  }
  const pctText = (v) => (v === null || v === undefined ? '-' : `${v}%`);
  const hunts = r.byHunt || [];
  const suggestions = r.suggestions || [];
  const digest = r.digest || { days: 7, counts: { confirmed: 0, falsePositive: 0, needsFollowUp: 0, total: 0 }, needsFollowUp: [] };
  const dc = digest.counts;
  setHtml(out, `
    <h3>By hunt</h3>
    ${hunts.length ? `<div class="supp-scroll"><table>
      <thead><tr><th>hunt</th><th class="num">confirmed</th><th class="num">false positive</th><th class="num">needs follow-up</th><th class="num">total</th><th class="num">FP rate</th><th class="num">confirm rate</th></tr></thead>
      <tbody>${hunts.map((h) => `<tr><td>${esc(h.hunt)}</td><td class="num">${h.confirmed}</td><td class="num">${h.falsePositive}</td><td class="num">${h.needsFollowUp}</td><td class="num">${h.total}</td><td class="num">${pctText(h.falsePositiveRate)}</td><td class="num">${pctText(h.confirmRate)}</td></tr>`).join('')}</tbody>
    </table></div>` : '<div class="empty">no hunt groups</div>'}
    <h3>Tuning suggestions (advisory, not applied)</h3>
    ${suggestions.length ? `<ul class="quality-suggestions">${suggestions.map((s) => `<li><b>${esc(s.kind === 'suppress' ? 'suppression' : 'threshold')}</b> - ${esc(s.reason)}</li>`).join('')}</ul>` : '<div class="empty">no tuning suggestions from current feedback</div>'}
    <h3>Last ${digest.days} days digest</h3>
    <p class="hint">${dc.total} dispositions: ${dc.confirmed} confirmed, ${dc.falsePositive} false positive, ${dc.needsFollowUp} needs follow-up.</p>
    ${digest.needsFollowUp.length ? `<ul>${digest.needsFollowUp.map((f) => `<li>needs follow-up: <code>${esc(f.hunt)}</code> ${esc(f.pattern)}${f.note ? ` - ${esc(f.note)}` : ''}</li>`).join('')}</ul>` : '<p class="hint">no open follow-ups updated in this window</p>'}
  `);
}
async function loadQuality() {
  const out = $('qualityOut');
  if (!out) return;
  if (!state.tenant) {
    setHtml(out, '<div class="empty">select a tenant to see disposition quality</div>');
    return;
  }
  const gen = renderGen;
  try {
    const report = await api('/api/quality');
    if (gen !== renderGen) return;
    renderQuality(report);
  } catch (err) { if (gen === renderGen) showError(out, err); }
}
$('fbForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('fbOut');
  if (!state.tenant) return;
  try {
    const r = await apiPost('/api/feedback', {
      tenant: state.tenant,
      hunt: $('fbHunt').value,
      pattern: $('fbPattern').value.trim(),
      verdict: $('fbVerdict').value,
      note: $('fbNote').value.trim(),
    });
    $('fbPattern').value = '';
    $('fbNote').value = '';
    setHtml(out, `<div class="ok">feedback #${r.rule.id} saved: ${esc(r.rule.pattern)} (${esc(r.rule.hunt)}) -> ${esc(verdictLabel(r.rule.verdict))} - re-run hunts to apply it</div>`);
    await loadFeedback();
  } catch (err) { showError(out, err); }
};