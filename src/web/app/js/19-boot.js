let routeBusy = false;
async function applyRoute() {
  if (!state.tenants.length) return;
  const route = readRoute();
  const sel = $('tenant');
  const tenant = route.tenant && state.tenants.includes(route.tenant) ? route.tenant : sel.value;
  if (tenant !== sel.value) {
    sel.value = tenant;
    try { localStorage.setItem('tenant', tenant); } catch { /* storage unavailable */ }
    await loadDatasets(route.tenant === tenant ? route.ds : null);
  } else {
    const ds = route.ds && state.datasets.some((d) => d.kind === 'events' && d.label === route.ds) ? route.ds : null;
    if (ds && ds !== state.datasetLabel) selectActiveDataset(ds, { silent: true });
  }
  if (route.sec && DATA_SECTIONS.includes(route.sec)) state.section = route.sec;
  const tab = route.tab && TAB_NAMES.has(route.tab) ? route.tab : 'overview';
  if (tab !== state.tab) showTab(tab, { restoring: true });
  else if (tab === 'data') scrollToDataSection(state.section, false, state.section === 'import' ? 'nearest' : 'start');
}
async function handleRouteChange() {
  if (routeBusy) return;
  routeBusy = true;
  try { await applyRoute(); } finally { routeBusy = false; }
}
async function restoreRouteView() {
  const route = readRoute();
  if (route.sec && DATA_SECTIONS.includes(route.sec)) state.section = route.sec;
  const tab = !state.tenants.length ? 'data' : (route.tab && TAB_NAMES.has(route.tab) ? route.tab : 'overview');
  showTab(tab, { restoring: true });
  syncRoute('replace');
}
async function boot() {
  try { await loadContracts(); } catch { /* exportQueue retries lazily */ }
  await loadTenants();
  await restoreRouteView();
}
document.querySelector('.skip-link').addEventListener('click', (ev) => {
  ev.preventDefault();
  const main = document.querySelector('main');
  main.focus();
  main.scrollIntoView({ block: 'start' });
});
document.querySelector('main').addEventListener('click', (ev) => {
  const demoBtn = ev.target.closest('[data-load-demo]');
  if (demoBtn) { void loadDemoTenant(demoBtn); return; }
  const go = ev.target.closest('[data-goto]');
  if (go) { showTab(go.dataset.goto); return; }
  const dataSec = ev.target.closest('[data-data-section]');
  if (dataSec) { scrollToDataSection(dataSec.dataset.dataSection, true); syncRoute('replace'); return; }
  if (ev.target.closest('[data-run-hunts]')) { showTab('hunts'); void runAll(); }
});
$('huntDs').onchange = () => selectActiveDataset($('huntDs').value);
for (const id of ['evDs', 'trainDs', 'linesTrainDs']) $(id).onchange = () => selectActiveDataset($(id).value);
for (const id of EV_FILTER_FIELDS) {
  $(id).addEventListener('input', saveEventFilters);
  $(id).addEventListener('change', saveEventFilters);
}
window.addEventListener('popstate', () => { handleRouteChange().catch(bootFail); });
window.addEventListener('hashchange', () => { handleRouteChange().catch(bootFail); });
boot().catch(bootFail);

$('lockForm').onsubmit = async (ev) => {
  ev.preventDefault();
  sessionStorage.setItem('venatic-token', $('lockPw').value);
  $('lockPw').value = '';
  setHtml($('lockErr'), '');
  try {
    await loadTenants();
    $('lock').hidden = true;
    await restoreRouteView();
  } catch (err) {
    sessionStorage.removeItem('venatic-token');
    setHtml($('lockErr'), esc('wrong password - check it and try again'));
    $('lockPw').focus();
  }
};