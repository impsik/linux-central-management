(() => {
  let timer, sequence = 0;
  const byId = id => document.getElementById(id);
  const el = (tag, text, css) => {
    const node = document.createElement(tag);
    node.textContent = text;
    if (css) node.className = css;
    return node;
  };
  function mount(show) {
    const tab = el('section', '', 'tab-content-custom');
    tab.id = 'health-tab';
    byId('packages-tab').after(tab);
    const button = el('button', 'Health checks', 'btn btn-primary host-action-btn');
    button.id = 'host-action-health';
    button.type = 'button';
    button.onclick = show;
    byId('host-action-packages').after(button);
  }

  async function load(agent, admin, run = false, auto = false) {
    clearTimeout(timer);
    const token = ++sequence;
    const tab = byId('health-tab');
    const active = () => token === sequence && tab.classList.contains('active');
    const url = '/hosts/' + encodeURIComponent(agent) + '/application-health';
    const button = el('button', 'Run checks', 'btn btn-primary');
    button.type = 'button';
    button.id = 'run-application-health';
    button.hidden = !admin;
    button.onclick = () => load(agent, admin, true);
    const title = el('h2', 'Application health', 'health-title');
    const status = el('p', run ? 'Checking host…' : 'Loading health checks…', 'status-muted');
    status.setAttribute('role', 'status');
    if (!auto) tab.replaceChildren(title, status);
    try {
      if (run) {
        const res = await fetch(url, {method:'POST', headers:{'X-CSRF-Token': window.getCookie('fleet_csrf')}});
        if (!res.ok) throw new Error('Unable to queue checks. Verify host connectivity and permissions.');
      }
      const res = await fetch(url, {cache:'no-store'});
      if (!res.ok) throw new Error('Health report unavailable.');
      const data = await res.json();
      if (!active()) return;
      const pending = ['queued', 'running'].includes(data.status);
      button.disabled = pending;
      const date = t => t ? new Date(t).toLocaleString() : '';
      const state = data.status === 'success' && !data.checks.length ? 'No checks configured' :
        (pending ? 'Checking host…' : data.status);
      status.textContent = [agent, state, date(data.checked_at)].filter(Boolean).join(' · ');
      status.className = pending ? 'status-warn' : data.status === 'failed' ? 'status-error' : 'status-muted';
      const card = el('div', '', 'admin-card');
      const body = el('div', '', 'admin-card-body');
      card.append(el('div', 'Agent checks', 'admin-card-title'), body);
      body.append(button, status);
      const grid = el('div', '', 'health-checks');
      for (const check of data.checks) {
        const row = el('div', '', 'admin-card');
        row.append(el('strong', check.name), el('div', check.type + ' · ' + check.ms + ' ms', 'status-muted'),
                   el('span', check.ok ? 'Passed' : 'Failed', check.ok ? 'status-ok' : 'status-error'));
        grid.append(row);
      }
      body.append(grid);
      if (!data.checks.length && !pending) body.append(el('p', 'Checks are defined on this host in /etc/fleet-agent/patch-health.json. Requires agent 1.6 or later.', 'status-muted'));
      const recovery = el('section', '', 'admin-card');
      const history = el('div', '', 'admin-card-body');
      recovery.append(el('div', 'Snapshot protection', 'admin-card-title'), history);
      history.append(el('strong', data.protected ? 'Enabled · external worker required' : 'Not configured'));
      const phases = {
        reviewed: 'Reviewed · failed', pending: 'Waiting for snapshot worker', preparing: 'Creating snapshot', ready: 'Snapshot ready',
        checking: 'Verifying application', restoring: 'Restoring snapshot', review: 'Operator review required',
        restored: 'Update failed · Previous state restored', committed: 'Update verified', blocked: 'Pre-flight blocked'
      };
      for (const item of data.recovery) {
        const warning = ['review','restored','blocked','reviewed'].includes(item.phase);
        history.append(el('p', [date(item.time), phases[item.phase] || item.phase].filter(Boolean).join(' · '),
                          warning ? 'status-warn' : item.phase === 'committed' ? 'status-ok' : 'status-muted'));
        if (item.phase === 'review' && admin) {
          const unlock = el('button', 'Acknowledge recovery review…', 'btn');
          unlock.type = 'button';
          unlock.onclick = async () => {
            if (!window.confirm('Have you verified the VM, application and snapshot? Queued maintenance can resume. This does not restore or delete the snapshot.')) return;
            unlock.disabled = true;
            try {
              const res = await fetch(url + '/review/' + encodeURIComponent(item.id),
                {method:'POST', headers:{'X-CSRF-Token': window.getCookie('fleet_csrf')}});
              if (!res.ok) throw new Error();
              if (active()) load(agent, admin);
            } catch {
              if (active()) status.textContent = 'Could not acknowledge review. Refresh and retry.';
            }
          };
          history.append(unlock);
        }
      }
      tab.replaceChildren(title, card, recovery);
      timer = setTimeout(() => { if (active()) load(agent, admin, false, true); }, pending ? 1500 : 10000);
    } catch (e) {
      if (active()) tab.replaceChildren(title, el('p', e.message, 'status-error'), button);
    }
  }
  window.guardianHealth = {mount, load};
})();
