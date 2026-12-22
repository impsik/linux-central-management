(() => {
  const el = id => document.getElementById('updates-' + id);
  const names = { os: 'OS managed', guardian: 'Guardian managed', monitor: 'Monitoring only', restore: 'Original settings' };
  const hints = {
    os: 'Restore native timers as configured. Block automated Guardian patch jobs. Manual package jobs remain available. This does not install or enable a missing OS updater.',
    guardian: 'Pause native scheduled installers while an approved Apply policy is healthy. Guardian only installs fixes covered by your policy. Native updates resume if the lease expires after 10 minutes.',
    monitor: 'Keep the original OS configuration. Block scheduled and manual Guardian package jobs. Native updates, terminal commands and Ansible can still change packages.',
    restore: 'Remove Guardian overrides and mode restrictions. Existing policies and watches may resume automatic installations.'
  };
  let targets = [], rows = [], pending = false, admin = false, poll, refreshed = 0, generation = 0;
  function node(tag, value, cls) {
    const n = document.createElement(tag);
    n.textContent = value;
    if (cls) n.className = cls;
    return n;
  }
  async function request(body) {
    const res = await fetch('/update-management', body ? {
      method: 'PUT', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': window.getCookie('fleet_csrf')}, body: JSON.stringify(body)
    } : {});
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Update management unavailable');
    return data;
  }
  function message(text, kind = '') {
    el('status').className = kind;
    el('status').textContent = text;
  }
  function controls() {
    const mode = el('mode').value;
    const blocked = mode === 'guardian' && rows.some(r => r.blocked);
    const editable = admin && targets.length && rows.length === targets.length;
    el('edit').hidden = !editable;
    el('apply').hidden = !editable;
    el('mode').disabled = pending;
    el('refresh').disabled = pending;
    el('approval').hidden = !mode || blocked;
    el('approval').querySelector('span').textContent = 'I confirm this change for all ' + targets.length + ' listed hosts.';
    el('help').textContent = blocked ? rows.filter(r => r.blocked).map(r => r.hostname + ' — ' + r.blocked).join(' · ')
      : hints[mode] || 'Running jobs will not be interrupted.';
    el('apply').disabled = !editable || pending || !mode || blocked || !el('confirm').checked;
  }
  function render(row) {
    const article = node('article', '');
    article.dataset.agentId = row.agent_id;
    const title = node('div', '');
    title.append(node('strong', row.hostname), node('small', row.ip || row.agent_id));
    const native = node('div', '');
    native.append(node('strong', 'OS · ' + row.native, row.warning ? 'status-warn' : ''),
      node('small', (row.backend || 'unknown').toUpperCase() + ' · ' +
        (row.checked ? new Date(row.checked * 1000).toLocaleString() : 'Not checked')));
    const mode = node('div', names[row.mode]);
    if (row.pending) mode.append(node('small', 'Waiting for agent confirmation…'));
    article.append(title, native, mode);
    const info = node('details', '');
    info.append(node('summary', 'Timer details'));
    for (const s of row.sources) {
      info.append(node('div', [s.timer, s.active ? 'active' : 'inactive', s.enabled ? 'enabled' : 'disabled',
        s.installs ? 'install' : ['apt-daily.timer', 'dnf-makecache.timer'].includes(s.timer) ? 'metadata only' : 'no installation', s.held ? 'paused' : ''].filter(Boolean).join(' · ')));
    }
    if (!row.sources.length) info.append(node('div', 'No supported timer reported.'));
    article.append(info);
    if (row.warning || row.error) article.append(node('div', row.warning || row.error, 'status-warn'));
    return article;
  }
  async function load(saved = '') {
    const token = ++generation;
    clearTimeout(poll);
    pending = true;
    controls();
    if (!saved) message('Reading update settings…', 'is-busy');
    try {
      const data = await request();
      if (token !== generation) return;
      rows = data.hosts.filter(h => !targets.length || targets.includes(h.agent_id));
      admin = data.can_manage;
      el('hosts').replaceChildren(...rows.map(render));
      if (targets.length && rows.length !== targets.length) {
        message('Host selection changed. Close this dialog and select the hosts again.', 'status-warn');
      } else if (rows.some(h => h.pending && h.fresh && !h.error)) {
        message('Waiting for the agent to verify the change. This can take a minute.', 'is-busy');
        poll = setTimeout(() => load(saved), 5000);
      } else {
        message(saved || (targets.length ? '' : 'Select hosts in Host Inventory to change their mode.'));
      }
    } catch (e) {
      if (token === generation) { admin = false; message(e.message, 'status-warn'); }
    } finally {
      if (token === generation) { pending = false; controls(); }
    }
  }
  function open(ids) {
    targets = [...new Set(ids)];
    rows = [];
    admin = false;
    el('hosts').replaceChildren();
    el('mode').value = '';
    el('confirm').checked = false;
    el('modal').showModal();
    void load();
  }
  async function dashboard(background) {
    const banner = el('warning');
    if (!banner || (background && Date.now() - refreshed < 60000)) return;
    refreshed = Date.now();
    try {
      const {hosts} = await request();
      const warnings = hosts.filter(h => h.warning);
      banner.hidden = !warnings.length;
      banner.replaceChildren();
      if (!warnings.length) return;
      const link = node('button', 'Review update settings', 'btn');
      link.type = 'button';
      link.onclick = () => open(warnings.map(h => h.agent_id));
      banner.append(node('strong', 'Update management · ' + warnings.length + (warnings.length === 1 ? ' host needs attention' : ' hosts need attention'), 'status-warn'));
      for (const h of warnings.slice(0, 3)) banner.append(node('div', h.hostname + ' — ' + h.warning));
      banner.append(link);
    } catch {
      banner.hidden = false;
      banner.textContent = 'Could not check automatic update settings. Refresh to retry.';
    }
  }
  function bind(selection) {
    el('open').onclick = () => open(selection());
    el('close').onclick = () => el('modal').close();
    el('modal').onclose = () => { ++generation; clearTimeout(poll); };
    el('refresh').onclick = () => { el('confirm').checked = false; void load(); };
    el('mode').onchange = () => { el('confirm').checked = false; controls(); };
    el('confirm').onchange = controls;
    el('apply').onclick = async () => {
      if (el('apply').disabled) return;
      const token = ++generation;
      clearTimeout(poll);
      pending = true;
      controls();
      message('Saving update settings…', 'is-busy');
      try {
        const data = await request({agent_ids: targets, mode: el('mode').value, confirm: true});
        void dashboard(false);
        if (token !== generation) return;
        el('confirm').checked = false;
        el('mode').value = '';
        await load('Mode saved for ' + data.updated + ' host(s).');
      } catch (e) {
        if (token === generation) {
          pending = false;
          el('confirm').checked = false;
          message(e.message, 'status-warn');
          controls();
        }
      }
    };
  }
  window.guardianUpdates = { bind, dashboard };
})();
