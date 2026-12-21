(function (w) {
  const shared = w.phase3Shared || {};

  function formatDateSafe(value) {
    if (!value) return '–';
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
  }

  function formatShortTimeSafe(ctx, value) {
    if (typeof shared.formatShortTimeSafe === 'function') return shared.formatShortTimeSafe(ctx, value);
    if (ctx && typeof ctx.formatShortTime === 'function') return ctx.formatShortTime(value);
    if (typeof w.formatShortTime === 'function') return w.formatShortTime(value);
    return formatDateSafe(value);
  }

  async function buildHttpError(resp, label) {
    let detail = '';
    try {
      const data = await resp.clone().json();
      detail = data?.detail || data?.error || '';
    } catch (_) {
      try {
        detail = (await resp.text() || '').slice(0, 180);
      } catch (_) { }
    }
    return new Error(`${label} (${resp.status}${detail ? `: ${detail}` : ''})`);
  }

  function cssVar(name, fallback) {
    const raw = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return raw || fallback;
  }

  let attentionItemsCache = [];
  let attentionPage = 1;

  function getAttentionPageSize() {
    const raw = String(document.getElementById('overview-attention-page-size')?.value || '10').trim().toLowerCase();
    if (raw === 'all') return Infinity;
    const n = Number(raw);
    return n === 50 ? 50 : 10;
  }

  function setAttentionPage(page) {
    const n = Number(page);
    attentionPage = Number.isFinite(n) && n > 0 ? Math.floor(n) : 1;
  }

  function updateAttentionPagination(totalCount) {
    const pageSize = getAttentionPageSize();
    const totalPages = pageSize === Infinity ? 1 : Math.max(1, Math.ceil(totalCount / pageSize));
    if (attentionPage > totalPages) attentionPage = totalPages;
    if (attentionPage < 1) attentionPage = 1;

    const prevBtn = document.getElementById('overview-attention-page-prev');
    const nextBtn = document.getElementById('overview-attention-page-next');
    const labelEl = document.getElementById('overview-attention-page-label');
    if (prevBtn) prevBtn.disabled = attentionPage <= 1 || totalPages <= 1;
    if (nextBtn) nextBtn.disabled = attentionPage >= totalPages || totalPages <= 1;
    if (labelEl) labelEl.textContent = pageSize === Infinity ? 'All hosts' : `Page ${attentionPage} / ${totalPages}`;
    return { pageSize, totalPages };
  }

  function wireAttentionIssueLinks(ctx, attentionEl) {
    attentionEl.querySelectorAll('a.attention-issue').forEach(a => {
      a.addEventListener('click', (e) => {
        e.preventDefault();
        const aid = a.getAttribute('data-agent-id') || '';
        const hostname = a.getAttribute('data-hostname') || aid;
        const kind = a.getAttribute('data-kind') || '';
        if (!aid) return;
        ctx.selectHost(aid, hostname);
        if (kind === 'disk') return ctx.openDiskModal(aid);
        if (kind === 'cpu') {
          ctx.showServerInfo();
          document.getElementById('top-processes-body')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
          return;
        }
        if (kind === 'security_updates' || kind === 'updates') {
          return ctx.showPackages({ updateFilter: kind === 'security_updates' ? 'security' : 'regular' });
        }
        if (kind === 'reboot_required') {
          w.showToast('Host reports reboot required', 'info');
          return ctx.showServerInfo();
        }
        if (kind === 'offline') return w.showToast('Host appears offline', 'error');
        ctx.showServerInfo();
      });
    });
  }

  function renderAttentionRows(ctx) {
    const attentionEl = document.getElementById('overview-attention');
    if (!attentionEl) return;
    const counterEl = document.getElementById('overview-attention-counter');
    const rows = Array.isArray(attentionItemsCache) ? attentionItemsCache : [];
    const totalCount = rows.length;
    const { pageSize } = updateAttentionPagination(totalCount);

    if (!totalCount) {
      if (counterEl) counterEl.textContent = '0 / 0 hosts shown';
      attentionEl.innerHTML = '<div class="status-ok">All clear. No high-priority issues detected.</div>';
      return;
    }

    const pageRows = pageSize === Infinity
      ? rows
      : rows.slice((attentionPage - 1) * pageSize, attentionPage * pageSize);
    const start = pageSize === Infinity ? 1 : ((attentionPage - 1) * pageSize) + 1;
    const end = pageSize === Infinity ? totalCount : Math.min(totalCount, attentionPage * pageSize);
    if (counterEl) counterEl.textContent = `${start}-${end} / ${totalCount} hosts with issues shown`;

    const html = [];
    html.push('<div style="overflow:auto;max-width:100%;"><table class="process-table" style="width:100%;table-layout:fixed;"><thead><tr><th style="width:24%;">Host</th><th style="width:46%;">Issues</th><th style="width:30%;">Last seen</th></tr></thead><tbody>');
    for (const it of pageRows) {
      const agentId = String(it.agent_id || '');
      const hostName = String(it.hostname || it.agent_id || '');
      const host = w.escapeHtml(hostName);
      const last = it.last_seen ? w.escapeHtml(formatShortTimeSafe(ctx, it.last_seen)) : '–';
      const issuesHtml = (it.issues || []).map((x, index, issues) => {
        const kind = String(x.kind || '');
        const msg = String(x.message || '');
        const separator = index === 0 ? '' : (kind === 'updates' && issues[index - 1]?.kind === 'security_updates' ? ' / ' : ', ');
        return `${separator}<a href="#" class="attention-issue" data-agent-id="${w.escapeHtml(agentId)}" data-hostname="${w.escapeHtml(hostName)}" data-kind="${w.escapeHtml(kind)}" style="text-decoration:underline;">${w.escapeHtml(msg)}</a>`;
      }).join('');
      html.push(`<tr><td style="font-family:monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${host}</td><td style="white-space:normal;overflow-wrap:anywhere;word-break:break-word;line-height:1.35;">${issuesHtml || ''}</td><td style="color:var(--muted-2);white-space:normal;overflow-wrap:anywhere;">${last}</td></tr>`);
    }
    html.push('</tbody></table></div>');
    attentionEl.innerHTML = html.join('');
    wireAttentionIssueLinks(ctx, attentionEl);
  }

  function moveAttentionPage(ctx, delta) {
    setAttentionPage(attentionPage + Number(delta || 0));
    renderAttentionRows(ctx);
  }

  let overviewLoadPromise = null;
  let maintenanceLoadPromise = null;
  let renderedMaintenance = '';
  const maintenanceChecks = new Set();

  function maintenanceItemCopy(item, maintenanceWindow) {
    const jobName = {
      'agent-update': 'Agent update', 'cve-auto-patch': 'Scheduled CVE patch', 'cve-upgrade': 'CVE patch', 'disk-cleanup': 'Disk cleanup',
      'dist-upgrade': 'Distribution upgrade', 'pkg-install': 'Package install', 'pkg-reinstall': 'Package reinstall',
      'pkg-remove': 'Package removal', 'pkg-upgrade': 'Package upgrade', reboot: 'Restart',
    }[item.job_type];
    const when = item.since ? formatDateSafe(item.since) : '';
    switch (item.kind) {
      case 'offline_job':
        return [`${jobName} blocked`, `Host offline · ${item.since ? `Waiting since ${when}` : 'Waiting for the host'}`];
      case 'stalled_job':
        return [`${jobName} stalled`, `Waiting since ${when}`];
      case 'failed_job':
        return [`${jobName} failed`, `Failed at ${when}`];
      case 'reboot_required': {
        const observation = when ? `First observed ${when}` : 'First observed time unavailable';
        const schedule = maintenanceWindow.open ? 'Maintenance window open'
          : maintenanceWindow.next_start ? `Next maintenance window ${formatDateSafe(maintenanceWindow.next_start)}` : 'Plan a restart';
        const check = item.host.reboot_state === 'unknown' ? ' · Latest check inconclusive' : '';
        return ['Restart required', `${observation}${check} · ${schedule}`];
      }
      default: {
        const checked = when ? `Last successful check ${when}` : 'No successful check recorded';
        return ['Update check due', item.host.is_online ? checked : `${checked} · Host offline`];
      }
    }
  }

  async function checkMaintenanceUpdates(ctx, agentId) {
    if (maintenanceChecks.has(agentId)) return;
    maintenanceChecks.add(agentId);
    try {
      const response = await fetch(`/hosts/${encodeURIComponent(agentId)}/packages/check-updates?refresh=true&wait=false`, {
        method: 'POST', credentials: 'include',
      });
      if (!response.ok) throw await buildHttpError(response, 'Update check failed');
      const queued = await response.json();
      const result = await w.pollJob(queued.job_id, null, 200000);
      if (!result.runs?.some(run => run.agent_id === agentId && run.status === 'success')) {
        throw new Error('The agent could not check for updates');
      }
      w.showToast('Update check completed', 'success');
    } catch (error) {
      w.showToast(error.message, 'error');
    } finally {
      maintenanceChecks.delete(agentId);
      // A previous background refresh may have captured the state before completion.
      await maintenanceLoadPromise;
      await loadMaintenanceBacklog(ctx);
      const button = document.getElementById('maintenance-backlog-items')?.querySelector(
        `[data-update-agent="${CSS.escape(agentId)}"]`
      );
      w.setButtonBusy(button, false);
    }
  }

  function renderMaintenanceBacklog(ctx, data, list, status) {
    const items = (Array.isArray(data.items) ? data.items : []).slice(0, 5);
    status.textContent = items.length
      ? `${items.length} of ${data.total} actions shown`
      : 'No maintenance actions need attention.';
    const rows = items.map(item => {
      const host = item.host;
      const [title, description] = maintenanceItemCopy(item, data.maintenance_window || {});
      const row = document.createElement('li');
      row.className = 'maintenance-backlog-item';
      row.dataset.kind = item.kind;
      row.dataset.agentId = host.agent_id;

      const copy = document.createElement('div');
      copy.className = 'maintenance-backlog-copy';
      const name = document.createElement('strong');
      name.textContent = `${host.hostname || host.agent_id} · ${title}`;
      const detail = document.createElement('div');
      detail.className = 'status-muted';
      detail.textContent = description;
      copy.append(name, detail);

      const actions = document.createElement('div');
      actions.className = 'maintenance-backlog-actions';
      const hostButton = document.createElement('button');
      hostButton.className = 'btn';
      hostButton.type = 'button';
      hostButton.textContent = 'View host';
      hostButton.addEventListener('click', () => ctx.selectHost(host.agent_id, host.hostname, host));
      actions.append(hostButton);

      if (item.job_id || (item.kind === 'update_check_due' && host.is_online)) {
        const action = document.createElement('button');
        action.className = 'btn';
        action.type = 'button';
        if (item.job_id) {
          action.textContent = 'View job';
          action.addEventListener('click', () => ctx.openJobDetailModal(item.job_id));
        } else {
          action.textContent = 'Check updates';
          action.dataset.updateAgent = host.agent_id;
          if (maintenanceChecks.has(host.agent_id)) w.setButtonBusy(action, true, 'Checking…');
          w.wireBusyClick(action, 'Checking…', () => checkMaintenanceUpdates(ctx, host.agent_id));
        }
        actions.append(action);
      }
      row.append(copy, actions);
      return row;
    });
    list.replaceChildren(...rows);
  }

  function renderRecovery(state) {
    const header = document.getElementById('guardian-last-updated')?.parentElement?.parentElement?.parentElement;
    if (!header) return;
    let card = document.getElementById('recovery-card');
    if (!state) { card?.remove(); return; }
    if (!card) {
      card = document.createElement('section');
      card.id = 'recovery-card';
      card.className = 'admin-card';
      card.setAttribute('aria-label', 'Portal recovery');
      header.after(card);
    }
    const time = stamp => stamp ? new Date(stamp * 1000).toLocaleString() : 'Never';
    const age = Math.floor((Date.now() / 1000 - state.saved) / 3600);
    const fields = [
      ['Portal backup', state.status + (state.status === 'failed' ? ' · ' + state.stage : '')],
      ['Last saved', time(state.saved) + (age >= 0 ? ' · ' + age + 'h ago' : '')],
      ['Restore tested', time(state.verified)],
      ['Destination at last check', (state.destination || '').toUpperCase() + ' · ' +
        (state.available == null ? 'Unknown' : state.available ? 'Available' : 'Unavailable')],
    ];
    card.replaceChildren(...fields.map(([name, value], i) => {
      const field = document.createElement('div');
      const label = document.createElement('div');
      label.className = 'status-muted';
      label.textContent = name;
      const text = document.createElement('strong');
      if (!i) text.className = state.status === 'verified' ? 'status-ok' : 'status-warn';
      text.textContent = value;
      field.append(label, text);
      return field;
    }));
  }

  async function loadMaintenanceBacklog(ctx, backgroundRefresh = false) {
    if (maintenanceLoadPromise) return maintenanceLoadPromise;
    const list = document.getElementById('maintenance-backlog-items');
    const status = document.getElementById('maintenance-backlog-status');
    if (!list || !status) return;
    maintenanceLoadPromise = (async () => {
      try {
        const response = await fetch('/dashboard/maintenance-backlog', { credentials: 'include', cache: 'no-store' });
        if (!response.ok) throw await buildHttpError(response, 'Maintenance backlog unavailable');
        const data = await response.json();
        renderRecovery(data.recovery);
        const signature = JSON.stringify(data);
        if (signature === renderedMaintenance) return;
        renderMaintenanceBacklog(ctx, data, list, status);
        renderedMaintenance = signature;
      } catch (error) {
        if (!backgroundRefresh || !renderedMaintenance) status.textContent = error.message;
        // Let the next successful refresh restore the status text.
        if (!backgroundRefresh) renderedMaintenance = '';
      }
    })();
    try {
      await maintenanceLoadPromise;
    } finally {
      maintenanceLoadPromise = null;
    }
  }

  function renderWatchOverview(ctx, data) {
    const card = document.getElementById('watch-dashboard');
    if (!card) return;
    card.hidden = !data?.items?.length;
    if (card.hidden) return;
    const counts = data.counts;
    const critical = data.items.filter(item => item.critical && item.state === 'available').length;
    const metrics = [['Fix available', counts.available], ['Critical fixes ready', critical],
      ['Awaiting assessment', counts.awaiting_assessment], ['Awaiting vendor fix', counts.awaiting_vendor],
      ['Awaiting repository', counts.awaiting_repository], ['Scheduled', counts.scheduled],
      ['Reboot required', counts.reboot_required], ['Patched', counts.resolved]];
    const open = card.querySelector('details')?.open;
    card.innerHTML = `<div class="admin-card-title">CVE Watchlist · Host findings</div>
      <div class="admin-card-body"><div class="policy-grid">${metrics.map(([label, count]) =>
        '<div>' + label + '<br><strong>' + Number(count) + '</strong></div>').join('')}</div>
      <details ${open ? 'open' : ''}><summary>View ${data.items.length} host and CVE matches</summary></details></div>`;
    const list = card.querySelector('details');
    for (const item of data.items) {
      const row = document.createElement('div');
      row.className = 'watch-host';
      row.textContent = [item.hostname, item.cve, item.label].join(' · ');
      if (item.state !== 'resolved') {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn';
        button.textContent = 'View packages';
        button.addEventListener('click', () => {
          ctx.selectHost(item.agent_id, item.hostname);
          ctx.showPackages({ cveSeverity: item.state });
        });
        row.append(button);
      }
      list.append(row);
    }
  }

  function renderPatchOverview(data) {
    const title = document.getElementById('guardian-last-updated')?.parentElement?.parentElement?.parentElement;
    if (!title?.after) return;
    let card = document.getElementById('patch-digest');
    if (!data) { card?.remove(); return; }
    if (!card) {
      card = document.createElement('section');
      card.className = 'admin-card';
      card.id = 'patch-digest';
      card.innerHTML = `<div class="admin-card-title">Automatic patching · Last 24 hours
        <a class="btn" href="/cve-patch-policy/daily.pdf">Daily PDF</a></div>
        <div class="admin-card-body">
          <div class="policy-grid" data-counts></div><div data-issues></div>
          <details><summary>30-day trends &amp; report delivery</summary>
          <p class="status-muted">Daily snapshots from 07:00 in the policy time zone. A dash means there was insufficient evidence. Compliance counts scoped, scanned hosts without outstanding policy work.</p>
          <div data-trends></div><p data-delivery></p></details>
        </div>`;
      title.after(card);
    }
    const cells = card.querySelector('[data-counts]');
    cells.replaceChildren();
    for (const [label, value, warn] of [
      ['Hosts scanned', data.ready + ' / ' + data.total],
      ['Critical findings', data.critical, data.critical > 0],
      ['Hosts patched', data.patched], ['CVE fixes by host', data.resolved],
      ['Reboots verified', data.verified], ['Runs needing attention', data.failed, data.failed > 0],
      ['Past target', data.overdue, data.overdue > 0],
    ]) {
      const cell = document.createElement('div');
      const count = document.createElement('strong');
      count.className = warn ? 'status-warn' : '';
      count.textContent = value ?? '–';
      cell.append(count,document.createTextNode(label));
      cells.append(cell);
    }
    const issues = card.querySelector('[data-issues]');
    issues.replaceChildren();
    const status = document.createElement('p');
    status.className = 'status-muted';
    status.textContent = 'Mode · ' + data.mode + '   /   Last scan · ' + formatDateSafe(data.scanned)
      + '   /   Services restarted · ' + data.services + (data.complete ? '' : '   /   Scan incomplete');
    issues.append(status);
    for (const item of data.issues) {
      const line = document.createElement('p');
      line.className = 'status-warn';
      line.textContent = [item.host, item.cve, item.error].join(' · ');
      issues.append(line);
    }
    const trends = card.querySelector('[data-trends]');
    trends.replaceChildren();
    for (const [name, title] of Object.entries({findings:'Open findings',resolved:'Verified fixes',compliance:'Compliance %',success_rate:'Success %',mean_seconds:'Mean run time (s)'})) {
      const line = document.createElement('div');
      const scale = name.endsWith('rate') || name === 'compliance' ? 100 : Math.max(1,...data.days.map(d => d[name] || 0));
      const bars = document.createElement('div');
      for (const day of data.days) {
        const bar = document.createElement('span');
        bar.title = day.day + ' · ' + (day[name] ?? '–');
        bar.setAttribute('aria-label',bar.title);
        bar.style.height = (day[name] == null ? 0 : Math.max(2, day[name]*100/scale)) + '%';
        bars.append(bar);
      }
      line.append(document.createTextNode(title),bars,document.createTextNode(data.days.at(-1)?.[name] ?? '–'));
      trends.append(line);
    }
    const last = data.days.at(-1);
    card.querySelector('[data-delivery]').textContent = last ? last.day + ' · ' +
      (Object.entries(last.delivery).map(pair => pair.join(' ')).join(' · ') || 'Local report only') : 'Waiting for first daily snapshot';
  }

  async function loadFleetOverview(ctx, forceLive, backgroundRefresh) {
    if (overviewLoadPromise) return overviewLoadPromise;
    if (backgroundRefresh && (document.hidden || ctx.getCurrentAgentId?.()
      || !document.getElementById('server-info-tab')?.classList.contains('active'))) return;
    overviewLoadPromise = Promise.resolve().then(() => refreshFleetOverview(ctx, forceLive, backgroundRefresh));
    try {
      return await overviewLoadPromise;
    } finally {
      overviewLoadPromise = null;
    }
  }

  async function refreshFleetOverview(ctx, forceLive, backgroundRefresh) {
    const isBackgroundRefresh = !!backgroundRefresh;
    window.guardianUpdates?.dashboard(isBackgroundRefresh);
    const maintenanceLoad = loadMaintenanceBacklog(ctx, isBackgroundRefresh);
    const onlineEl = document.getElementById('kpi-online');
    const onlineDetailsEl = document.getElementById('kpi-online-details');
    const secEl = document.getElementById('kpi-sec');
    const secDetailsEl = document.getElementById('kpi-sec-details');
    const failEl = document.getElementById('kpi-fail');
    const freshEl = document.getElementById('kpi-fresh');
    const attentionEl = document.getElementById('overview-attention');
    const operationalQualityEl = document.getElementById('overview-operational-quality');
    const nextCronEl = document.getElementById('overview-next-cronjobs');
    const maintenanceEl = document.getElementById('maintenance-window-status');

    try {
      const r = await fetch('/dashboard/summary', { credentials: 'include', cache: 'no-store' });
      if (!r.ok) {
        if (r.status === 403) {
          // Expected transient state during MFA gating.
          // MFA/login transient; refresh auth state but continue with report-based fallbacks.
          if (typeof w.loadAuthInfo === 'function') {
            try { await w.loadAuthInfo(); } catch (_) {}
          }
        }
        throw await buildHttpError(r, 'dashboard summary failed');
      }
      const d = await r.json();

      renderPatchOverview(d?.patch_overview);
      renderWatchOverview(ctx, d?.watch_overview);
      const hostsTotal = d?.hosts?.total ?? 0;
      const hostsOnline = d?.hosts?.online ?? 0;
      const hostsOffline = d?.hosts?.offline ?? Math.max(0, hostsTotal - hostsOnline);
      const lastUpdatedEl = document.getElementById('guardian-last-updated');
      if (lastUpdatedEl) lastUpdatedEl.textContent = formatDateSafe(d?.ts);
      const secHosts = d?.updates?.hosts_with_security_updates ?? 0;
      const secPkgs = d?.updates?.security_total ?? 0;
      const failed24h = d?.jobs?.failed_runs_last_24h ?? 0;
      const freshest = d?.updates?.freshest_checked_at;

      const tfEl = document.getElementById('kpi-timeframe');
      const kpiHours = parseInt((tfEl?.value || '24').trim(), 10) || 24;
      const sr = await fetch(`/dashboard/slo?hours=${encodeURIComponent(kpiHours)}`, { credentials: 'include' });
      if (!sr.ok) throw await buildHttpError(sr, 'dashboard slo failed');
      const slo = await sr.json();
      const k = slo?.kpis || {};

      const fmtNum = (v, digits = 1, suffix = '') => (v == null || Number.isNaN(Number(v))) ? '–' : `${Number(v).toFixed(digits)}${suffix}`;
      const trend = (v, p, invert = false) => {
        if (v == null || p == null || Number.isNaN(Number(v)) || Number.isNaN(Number(p))) return 'n/a';
        const delta = Number(v) - Number(p);
        const good = invert ? delta < 0 : delta >= 0;
        const arrow = delta === 0 ? '→' : (good ? '↑' : '↓');
        return `${arrow} ${delta >= 0 ? '+' : ''}${delta.toFixed(1)}`;
      };

      const offline = k.offline_host_ratio || {};
      const succ = k.job_success_rate || {};
      const auth = k.auth_error_rate || {};

      if (onlineEl) onlineEl.textContent = `${hostsOffline}/${hostsTotal}`;
      if (onlineDetailsEl) onlineDetailsEl.textContent = `${fmtNum(offline.value, 1, '%')} offline • ${trend(offline.value, offline.previous, true)} • n=${offline.sample_count ?? 0}`;
      if (secEl) secEl.textContent = fmtNum(succ.value, 1, '%');
      if (secDetailsEl) secDetailsEl.textContent = `Using SLO window ${kpiHours}h`;
      if (failEl) failEl.textContent = fmtNum(succ.value, 1, '%');
      const slaDetail = !succ.sample_count ? 'no data in window' : `${trend(succ.value, succ.previous)} • n=${succ.sample_count ?? 0}`;
      const failDetailsEl = document.getElementById('kpi-fail-details');
      if (failDetailsEl) failDetailsEl.textContent = slaDetail;
      if (freshEl) freshEl.textContent = formatDateSafe(freshest);

      if (maintenanceEl) {
        try {
          const mw = await fetch('/dashboard/maintenance-window', { credentials: 'include' });
          if (mw.ok) {
            const md = await mw.json();
            if (!md.enabled) {
              maintenanceEl.className = 'status-muted';
              maintenanceEl.textContent = 'Maintenance window: disabled';
              if (secEl) secEl.textContent = 'Disabled';
              if (secDetailsEl) secDetailsEl.textContent = 'No active maintenance policy';
            } else if (md.within_window_now) {
              maintenanceEl.className = 'status-ok';
              maintenanceEl.textContent = `Maintenance window: ACTIVE (${md.start}-${md.end} ${md.timezone})`;
              if (secEl) secEl.textContent = `${md.start}-${md.end}`;
              if (secDetailsEl) secDetailsEl.textContent = `${md.timezone} · currently active`;
            } else {
              maintenanceEl.className = 'status-warn';
              maintenanceEl.textContent = `Maintenance window: outside allowed hours (${md.start}-${md.end} ${md.timezone})`;
              if (secEl) secEl.textContent = `${md.start}-${md.end}`;
              if (secDetailsEl) secDetailsEl.textContent = `${md.timezone} · outside window`;
            }
          }
        } catch (_) { }
      }

      if (operationalQualityEl) {
        const onlineRatio = hostsTotal > 0 ? (hostsOnline / hostsTotal) * 100 : 0;
        const patchHygiene = hostsTotal > 0 ? ((hostsTotal - secHosts) / hostsTotal) * 100 : 0;
        const successRate = Number(succ.value || 0);

        const qualityRow = (label, score, detail) => {
          const s = Math.max(0, Math.min(100, Number(score || 0)));
          const cls = s >= 95 ? 'status-ok' : s >= 85 ? 'status-warn' : 'status-error';
          return `<div style="display:flex;flex-direction:column;gap:.2rem;">
            <div style="display:flex;justify-content:space-between;gap:.6rem;"><span>${label}</span><b class="${cls}">${s.toFixed(1)}%</b></div>
            <div style="height:6px;border-radius:6px;background:var(--panel-2);overflow:hidden;"><div style="height:100%;width:${s}%;background:linear-gradient(90deg,${cssVar('--quality-bar-start', 'var(--primary)')},${cssVar('--quality-bar-end', 'var(--success)')});"></div></div>
            <div class="status-muted" style="font-size:.78rem;">${detail}</div>
          </div>`;
        };

        operationalQualityEl.innerHTML = `<div style="display:flex;flex-direction:column;gap:.55rem;">
          ${qualityRow('Online host ratio', onlineRatio, `${hostsOnline}/${hostsTotal} hosts online`) }
          ${qualityRow('Patch hygiene', patchHygiene, `${secHosts} hosts with security updates`) }
          ${qualityRow('Job success rate', successRate, `SLO window ${kpiHours}h`) }
        </div>`;
      }

      if (nextCronEl) {
        if (!isBackgroundRefresh) nextCronEl.innerHTML = w.activityNotice('Loading cronjobs…', 'Upcoming scheduled jobs will appear here.');
        try {
          const rc = await fetch('/cronjobs', { credentials: 'include' });
          if (!rc.ok) throw await buildHttpError(rc, 'cronjobs failed');
          const cron = await rc.json();
          const items = Array.isArray(cron?.items) ? cron.items : [];
          const upcoming = items
            .filter((it) => (it?.status || '') === 'scheduled' && !!it?.run_at)
            .sort((a, b) => {
              const ta = Date.parse(a.run_at || '') || 0;
              const tb = Date.parse(b.run_at || '') || 0;
              return ta - tb;
            })
            .slice(0, 5);

          if (!upcoming.length) {
            nextCronEl.innerHTML = '<div class="status-muted">No scheduled cronjobs.</div>';
          } else {
            nextCronEl.innerHTML = `<div style="display:flex;flex-direction:column;gap:0.3rem;">${upcoming.map((it, idx) => {
              const when = formatDateSafe(it?.run_at);
              const action = w.escapeHtml(String(it?.action || 'job'));
              const name = w.escapeHtml(String(it?.name || action));
              return `<div><b>${idx + 1}.</b> ${name} <span style="color:var(--muted-2);">(${action})</span><br/><span style="color:var(--muted-2);font-size:0.9rem;">${w.escapeHtml(when)}</span></div>`;
            }).join('')}</div>`;
          }
        } catch (ec) {
          nextCronEl.innerHTML = `<div class="error">Cronjobs unavailable: ${w.escapeHtml(ec.message || String(ec))}</div>`;
        }
      }

      if (attentionEl) {
        if (!isBackgroundRefresh) attentionEl.innerHTML = w.activityNotice('Checking hosts…', 'Hosts requiring attention will appear here.');
        try {
          const r2 = await fetch(`/dashboard/attention?limit=200&include_live=true&force_live=${forceLive ? 'true' : 'false'}`, { credentials: 'include' });
          if (!r2.ok) throw await buildHttpError(r2, 'attention failed');
          const a = await r2.json();
          const rows = a?.items || [];
          attentionItemsCache = Array.isArray(rows) ? rows : [];
          if (!isBackgroundRefresh) setAttentionPage(1);
          renderAttentionRows(ctx);
        } catch (e2) {
          attentionEl.innerHTML = `<div class="error">Attention list error: ${w.escapeHtml(e2.message || String(e2))}</div>`;
        }
      }
    } catch (e) {
      // Fallback: keep KPI cards populated even if summary endpoint fails.
      try {
        const rf = await fetch('/reports/hosts-updates?only_pending=false&online_only=false&sort=hostname&order=asc&limit=500', { credentials: 'include', cache: 'no-store' });
        if (rf.ok) {
          const dd = await rf.json();
          const items = Array.isArray(dd?.items) ? dd.items : [];
          const hostsTotal = items.length;
          const hostsOnline = items.filter((it) => !!it.is_online).length;
          const hostsOffline = Math.max(0, hostsTotal - hostsOnline);
          const secHosts = items.filter((it) => Number(it.security_updates || 0) > 0).length;
          const secPkgs = items.reduce((n, it) => n + Number(it.security_updates || 0), 0);

          if (onlineEl) onlineEl.textContent = `${hostsOnline} / ${hostsTotal}`;
          if (onlineDetailsEl) onlineDetailsEl.textContent = `${hostsOffline} offline`;
          if (secEl) secEl.textContent = `${secHosts} hosts`;
          if (secDetailsEl) secDetailsEl.textContent = `${secPkgs} packages`;
        }
      } catch (_) { }

      if (attentionEl && !isBackgroundRefresh) attentionEl.textContent = `Overview error: ${e.message}`;
    }

    await Promise.allSettled([
      maintenanceLoad,
      ctx.loadPendingUpdatesReport(false, isBackgroundRefresh),
      loadUrgentUpdates(ctx, isBackgroundRefresh, !!forceLive),
    ]);
  }

  let hostsTableItemsCache = [];
  let hostsMatchingItems = [];
  let hostsPageItems = [];
  let hostsTableRequest = 0;
  let hostsTableReady = false;
  let hostsTablePage = 1;

  function getHostsTablePageSize() {
    const raw = String(document.getElementById('hosts-page-size')?.value || '10').trim().toLowerCase();
    if (raw === 'all') return Infinity;
    const n = Number(raw);
    return n === 50 ? 50 : 10;
  }

  function setHostsTablePage(page) {
    const n = Number(page);
    hostsTablePage = Number.isFinite(n) && n > 0 ? Math.floor(n) : 1;
  }

  function updateHostsTablePagination(filteredCount) {
    const pageSize = getHostsTablePageSize();
    const totalPages = pageSize === Infinity ? 1 : Math.max(1, Math.ceil(filteredCount / pageSize));
    if (hostsTablePage > totalPages) hostsTablePage = totalPages;
    if (hostsTablePage < 1) hostsTablePage = 1;

    const prevBtn = document.getElementById('hosts-page-prev');
    const nextBtn = document.getElementById('hosts-page-next');
    const labelEl = document.getElementById('hosts-page-label');
    if (prevBtn) prevBtn.disabled = hostsTablePage <= 1 || totalPages <= 1;
    if (nextBtn) nextBtn.disabled = hostsTablePage >= totalPages || totalPages <= 1;
    if (labelEl) labelEl.textContent = pageSize === Infinity ? 'All hosts' : `Page ${hostsTablePage} / ${totalPages}`;
    return { pageSize, totalPages };
  }

  function moveHostsTablePage(ctx, delta) {
    setHostsTablePage(hostsTablePage + Number(delta || 0));
    applyHostsTableFilters(ctx);
  }

  function filterHostsTableItems(ctx, items, includeVulnerability = true) {
    const terms = String(ctx.getHostSearchQuery?.() || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
    const labelEnv = String(ctx.getLabelEnvFilter?.() || '').trim();
    const labelRole = String(ctx.getLabelRoleFilter?.() || '').trim();
    const labelOwner = String(ctx.getLabelOwnerFilter?.() || '').trim();
    const team = document.getElementById('label-team')?.value;
    const distro = document.getElementById('host-distribution')?.value;
    const status = document.getElementById('host-status')?.value;
    const attention = document.getElementById('host-attention')?.value;
    const vulnSet = includeVulnerability ? ctx.getVulnFilteredAgentIds?.() : null;

    return items.filter((it) => {
      if (vulnSet instanceof Set && !vulnSet.has(it.agent_id)) return false;
      const labels = it.labels || {};
      if (labelEnv && String(labels.env || '').trim() !== labelEnv) return false;
      if (labelRole && String(labels.role || '').trim() !== labelRole) return false;
      if (labelOwner && String(labels.owner || '').trim() !== labelOwner) return false;
      if (team && String(labels.team || '').trim() !== team) return false;
      if (distro && w.phase3HostList.distributionKey(it) !== distro) return false;
      if (status && !!it.is_online !== (status === 'online')) return false;
      if (attention === 'security' && !(it.security_updates > 0)) return false;
      if (attention === 'updates' && !(it.updates > 0)) return false;
      if (attention === 'reboot' && !it.reboot_required) return false;
      if (attention === 'check' && it.update_check_state === 'fresh') return false;
      const hay = `${it.hostname || ''} ${it.agent_id || ''} ${it.ip_address || ''} ${it.fqdn || ''} ${it.os_id || ''} ${it.os_version || ''}`.toLowerCase();
      return terms.every((word) => hay.includes(word));
    });
  }

  function getInventoryHosts() {
    return hostsTableReady ? hostsTableItemsCache : null;
  }

  function getLiveTargets(ctx) {
    if (!hostsTableReady) return [];
    return filterHostsTableItems(ctx, hostsTableItemsCache, false).filter((host) => host.is_online).map((host) => host.agent_id);
  }

  function getSelectedInventoryIds(ctx) {
    if (!hostsTableReady) return [];
    const selected = ctx.getSelectedAgentIds?.();
    return hostsTableItemsCache.filter((host) => selected?.has(host.agent_id)).map((host) => host.agent_id);
  }

  function updateInventorySelection(ctx) {
    const ids = new Set(getSelectedInventoryIds(ctx));
    const matching = hostsMatchingItems.filter((host) => ids.has(host.agent_id)).length;
    const hidden = ids.size - matching;
    const summary = document.getElementById('hosts-selection-status');
    if (summary) summary.textContent = `${ids.size} selected${hidden ? ` · ${hidden} hidden by filters` : ''}`;
    const selectAll = document.getElementById('hosts-select-all');
    if (selectAll) {
      const onPage = hostsPageItems.filter((host) => ids.has(host.agent_id)).length;
      selectAll.checked = !!hostsPageItems.length && onPage === hostsPageItems.length;
      selectAll.indeterminate = onPage > 0 && onPage < hostsPageItems.length;
      selectAll.disabled = !hostsTableReady || !hostsPageItems.length;
    }
    const pageButton = document.getElementById('hosts-select-page');
    const matchingButton = document.getElementById('hosts-select-matching');
    if (pageButton) pageButton.disabled = !hostsTableReady || !hostsPageItems.length;
    if (matchingButton) matchingButton.disabled = !hostsTableReady || !hostsMatchingItems.length;
    const role = ctx.getCurrentPermissions?.()?.role;
    const controlsDisabled = {
      'hosts-clear-selection': !ids.size,
      'hosts-maintenance-review': !ids.size || role === 'readonly',
      'hosts-bulk-owner': role !== 'admin' || !hostsTableReady || !hostsPageItems.length,
      'hosts-remove-selected': role !== 'admin' || !ids.size,
      'hosts-cleanup-offline': role !== 'admin',
    };
    for (const [id, disabled] of Object.entries(controlsDisabled)) {
      const button = document.getElementById(id);
      if (button) button.disabled = disabled;
    }
    const adminNote = document.getElementById('hosts-inventory-admin-note');
    if (adminNote) adminNote.hidden = role === 'admin';
    ctx.updateAnsibleSelection?.();
  }

  function changeInventorySelection(ctx, scope, checked = true) {
    if (!hostsTableReady) return;
    const selected = ctx.getSelectedAgentIds();
    if (scope === 'clear') selected.clear();
    else {
      for (const host of (scope === 'matching' ? hostsMatchingItems : hostsPageItems)) {
        if (checked) selected.add(host.agent_id);
        else selected.delete(host.agent_id);
      }
    }
    applyHostsTableFilters(ctx);
  }

  function reviewHostTargets(agentIds, action) {
    const dialog = document.getElementById('hosts-target-dialog');
    if (!hostsTableReady || dialog.open || !agentIds.length) return Promise.resolve(false);
    const ids = new Set(agentIds);
    const matchingIds = new Set(hostsMatchingItems.map((host) => host.agent_id));
    const targets = hostsTableItemsCache.filter((host) => ids.has(host.agent_id));
    if (targets.length !== ids.size) return Promise.resolve(false);
    const hidden = targets.filter((host) => !matchingIds.has(host.agent_id)).length;
    document.getElementById('hosts-target-title').textContent = action;
    document.getElementById('hosts-target-summary').textContent =
      `${targets.length} target ${targets.length === 1 ? 'host' : 'hosts'}${hidden ? ` · ${hidden} hidden by filters` : ''}`;
    const list = document.createDocumentFragment();
    for (const host of targets) {
      const item = document.createElement('li');
      item.dataset.agentId = host.agent_id;
      item.textContent = [host.hostname || host.agent_id, host.ip_address || (host.hostname !== host.agent_id ? host.agent_id : ''),
        host.is_online ? 'Online' : 'Offline', matchingIds.has(host.agent_id) ? '' : 'Hidden by filters']
        .filter(Boolean).join(' · ');
      list.appendChild(item);
    }
    document.getElementById('hosts-target-list').replaceChildren(list);
    dialog.returnValue = '';
    dialog.showModal();
    return new Promise((resolve) => {
      dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
    });
  }

  function initInventoryOwner(ctx) {
    const button = document.getElementById('hosts-bulk-owner');
    if (!button) return;
    const dialog = document.getElementById('hosts-owner-dialog');
    const form = document.getElementById('hosts-owner-form');
    const scope = document.getElementById('hosts-owner-scope');
    const username = document.getElementById('hosts-owner-name');
    const submit = form.querySelector('button[type="submit"]');
    let targets;

    button.addEventListener('click', () => {
      if (form.hasAttribute('aria-busy') || !hostsTableReady) return;
      targets = { selected: getSelectedInventoryIds(ctx), page: hostsPageItems.map((host) => host.agent_id) };
      username.value = '';
      username.setCustomValidity('');
      for (const [key, label] of [['selected', 'Selected hosts'], ['page', 'This page']]) {
        const option = scope.querySelector(`option[value="${key}"]`);
        option.disabled = !targets[key].length;
        option.textContent = `${label} (${targets[key].length})`;
      }
      scope.value = targets.selected.length ? 'selected' : '';
      dialog.showModal();
    });
    username.addEventListener('input', () => username.setCustomValidity(''));
    document.getElementById('hosts-owner-cancel').addEventListener('click', () => dialog.close());
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (form.hasAttribute('aria-busy')) return;
      const owner = username.value.trim();
      if (!owner) {
        username.setCustomValidity('Enter a username.');
        username.reportValidity();
        return;
      }
      const agentIds = targets[scope.value];
      if (!agentIds?.length) return;

      form.setAttribute('aria-busy', 'true');
      submit.disabled = true;
      dialog.close();
      try {
        if (!await ctx.reviewHostTargets(agentIds, 'Set owner to ' + owner)) return;
        const failures = [];
        for (const agentId of agentIds) {
          try {
            const response = await fetch(`/hosts/${encodeURIComponent(agentId)}/metadata`, {
              method: 'PATCH', credentials: 'include',
              headers: { 'content-type': 'application/json', 'X-CSRF-Token': w.getCookie('fleet_csrf') || '' },
              body: JSON.stringify({ owner }),
            });
            if (!response.ok) failures.push(agentId);
          } catch (_) {
            failures.push(agentId);
          }
        }

        if (failures.length) {
          w.showToast(`Owner update failed for ${failures.length} hosts: ${failures.slice(0, 3).join(', ')}`, 'error', 6000);
        } else {
          w.showToast(`Updated owner on ${agentIds.length} hosts`, 'success');
        }
        await Promise.allSettled([ctx.loadHostsTable(), ctx.loadHosts(), ctx.loadPendingUpdatesReport(false), ctx.loadFleetOverview(true)]);
      } finally {
        form.removeAttribute('aria-busy');
        submit.disabled = false;
      }
    });
  }

  // Keep disclosures open across sorting/refreshes, but never across searches.
  const packagePanels = new WeakMap();

  function appendCvePackages(cell, check, agentId) {
    if (!check || !cell) return;
    const live = Object.hasOwn(check.resultsByAgentId, agentId) ? check.resultsByAgentId[agentId] : null;
    const watch = check.watchByAgent?.get(agentId);
    if (!check.cve && watch instanceof Map) {
      for (const [id, label] of watch) {
        const status = document.createElement('div');
        status.className = 'host-cve-packages';
        status.textContent = id + ' · ' + label;
        cell.append(status);
      }
      return;
    }
    const reported = live ? live.packages : check.savedPackagesByAgent?.get(agentId);
    const names = [...new Set([...(reported || []), ...(watch?.packages || [])])];
    if (!names?.length && !live && !check.savedAffectedAgentIds?.includes(agentId)) return;
    if (!packagePanels.has(check)) packagePanels.set(check, new Map());
    const panels = packagePanels.get(check);
    if (panels.has(agentId)) {
      cell.append(panels.get(agentId));
      return;
    }
    const panel = document.createElement('div');
    panel.className = 'host-cve-packages';
    panel.addEventListener('click', event => event.stopPropagation());
    if (!names?.length) panel.textContent = 'Package names unavailable for this check.';
    if (watch) {
      const status = document.createElement('div');
      const pending = ['awaiting_assessment', 'awaiting_vendor'].includes(watch.state);
      status.textContent = 'Watchlist · ' + watch.label + (pending ? ' · Source match only · Exposure not confirmed' : '');
      panel.append(status);
    }
    for (const name of names) {
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      const token = document.createElement('code');
      token.textContent = name;
      const label = document.createElement('span');
      label.textContent = 'Related CVEs';
      summary.append(token, ' ', label);
      const content = document.createElement('div');
      content.setAttribute('role', 'status');
      details.append(summary, content);
      panel.append(details);
      details.addEventListener('toggle', async () => {
        if (!details.open || content.classList.contains('is-busy') || content.dataset.loaded) return;
        w.showActivity(content, 'Loading related CVEs…', `Checking advisories for ${name}.`);
        try {
          const params = new URLSearchParams({ package_token: name });
          const response = await fetch('/hosts/' + encodeURIComponent(agentId) + '/packages?' + params);
          if (!response.ok) throw new Error(response.statusText);
          const data = await response.json();
          const ids = data.packages.flatMap(pkg => pkg.cves || []);
          const related = [...new Set(ids.filter(id => /^CVE-\d{4}-\d{4,}$/.test(id) && id !== check.cve))].sort();
          if (!data.packages.length) {
            content.textContent = 'Package missing from the current inventory.';
          } else if (!related.length && data.package_manager === 'rpm' && !data.rpm_cves_checked_at) {
            content.textContent = 'No recent DNF advisory scan available.';
          } else {
            label.textContent = 'Related CVEs (' + related.length + ')';
            content.textContent = related.length ? '' : 'No other CVEs recorded for this package.';
            if (related.length) {
              const list = document.createElement('ul');
              for (const id of related) {
                const item = document.createElement('li');
                item.textContent = id;
                list.append(item);
              }
              content.append(list);
            }
          }
          content.dataset.loaded = 'true';
        } catch (_) {
          content.textContent = 'Could not load related CVEs. Close and reopen to retry.';
        } finally {
          content.classList.remove('is-busy');
        }
      });
    }
    panels.set(agentId, panel);
    cell.append(panel);
  }

  function renderHostsTableRows(ctx, tbody, items) {
    if (!tbody) return;
    w.fleetMenus?.closeWithin(tbody);
    const counterEl = document.getElementById('hosts-visible-counter');
    const total = Array.isArray(hostsTableItemsCache) ? hostsTableItemsCache.length : 0;
    const filteredItems = Array.isArray(items) ? items : [];
    const filteredCount = filteredItems.length;
    const { pageSize } = updateHostsTablePagination(filteredCount);
    const pageItems = pageSize === Infinity
      ? filteredItems
      : filteredItems.slice((hostsTablePage - 1) * pageSize, hostsTablePage * pageSize);

    hostsMatchingItems = filteredItems;
    hostsPageItems = pageItems;

    if (!filteredCount) {
      if (counterEl) counterEl.textContent = `0 of ${total} hosts match`;
      w.setTableState(tbody, 12, 'empty', total ? 'No hosts match current filters' : 'No hosts');
      ctx.setLastRenderedAgentIds?.([]);
      updateInventorySelection(ctx);
      ctx.updateUpgradeControls?.();
      return;
    }

    if (counterEl) {
      const onlineCount = filteredItems.filter((it) => !!it.is_online).length;
      const offlineCount = filteredCount - onlineCount;
      const start = pageSize === Infinity ? 1 : ((hostsTablePage - 1) * pageSize) + 1;
      const end = pageSize === Infinity ? filteredCount : Math.min(filteredCount, hostsTablePage * pageSize);
      const rangeText = filteredCount ? `${start}-${end}` : '0';
      counterEl.textContent = `${rangeText} of ${filteredCount} matching · ${total} total · ${onlineCount} online · ${offlineCount} offline`;
    }

    if (ctx && typeof ctx.setLastRenderedAgentIds === 'function') {
      ctx.setLastRenderedAgentIds(pageItems.map((it) => String(it.agent_id || '')).filter(Boolean));
    }

    tbody.innerHTML = '';
    for (const it of pageItems) {
      const hostName = it.hostname || it.agent_id;
      const owner = String(it?.labels?.owner || '').trim();
      const os = `${it.os_id || ''} ${it.os_version || ''}`.trim() || '–';
      const kernel = it.kernel || '–';
      const agentVersion = it.agent_version || 'unknown';
      const sec = Number(it.security_updates || 0);
      const all = Number(it.updates || 0);
      const checkState = it.update_check_state || 'not_checked';
      const checkedAt = it.updates_checked_at;
      const repo = it.repository?.state;
      const checkLabel = checkState === 'fresh' ? 'Current' : (checkState === 'stale' ? 'Stale' : 'Not checked');
      const online = it.is_online ? '<span class="status-ok">online</span>' : '<span class="status-error">offline</span>';
      const rebootLabels = { required: 'Required', not_required: 'No', unknown: it.reboot_required ? 'Unknown · previously required' : 'Unknown' };
      const rebootLabel = rebootLabels[it.reboot_state] || (it.reboot_required ? 'Required' : 'Unknown');
      const hostActionsMenu = `
        <div class="host-actions-wrap" style="position:relative;display:inline-block;text-align:left;">
          <button type="button" class="btn host-actions-toggle" aria-haspopup="menu" aria-expanded="false" data-agent-id="${w.escapeHtml(it.agent_id || '')}" data-hostname="${w.escapeHtml(hostName)}" style="padding:0.15rem 0.4rem;font-size:0.78rem;">Actions ▾</button>
          <div class="host-actions-menu" hidden>
            <div class="host-actions-section-label" style="font-size:0.72rem;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:var(--muted-2);padding:0.05rem 0.35rem 0;">Remediate</div>
            <button type="button" class="btn host-upgrade-reboot-action" data-agent-id="${w.escapeHtml(it.agent_id || '')}" data-hostname="${w.escapeHtml(hostName)}" style="justify-content:flex-start;">Install all updates and reboot</button>
            <button type="button" class="btn host-reboot-btn host-reboot-action" data-agent-id="${w.escapeHtml(it.agent_id || '')}" data-hostname="${w.escapeHtml(hostName)}" style="justify-content:flex-start;">Reboot</button>
            <div style="height:1px;background:var(--border);margin:0.2rem 0;"></div>
            <div class="host-actions-section-label" style="font-size:0.72rem;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:var(--muted-2);padding:0.05rem 0.35rem 0;">Destructive</div>
            <button type="button" class="btn btn-danger host-remove-action" data-agent-id="${w.escapeHtml(it.agent_id || '')}" data-hostname="${w.escapeHtml(hostName)}" style="justify-content:flex-start;">Remove host</button>
          </div>
        </div>`;
      const lastSeen = formatShortTimeSafe(ctx, it.last_seen);

      const tr = document.createElement('tr');
      tr.style.cursor = 'pointer';
      const activeAgentId = (ctx.getCurrentAgentId && ctx.getCurrentAgentId()) || '';
      if (activeAgentId && String(it.agent_id || '') === String(activeAgentId)) {
        tr.classList.add('host-row-active');
      }
      const selectedAgentIds = (ctx.getSelectedAgentIds && ctx.getSelectedAgentIds()) || new Set();
      tr.innerHTML = `
        <td class="host-col-select"><input type="checkbox" class="hosts-row-select" data-agent-id="${w.escapeHtml(it.agent_id || '')}" aria-label="Select ${w.escapeHtml(hostName)}" ${selectedAgentIds.has(String(it.agent_id || '')) ? 'checked' : ''} /></td>
        <td class="host-col-name">
          <b>${w.escapeHtml(hostName)}</b>
          <div class="host-identity-meta">
            <span class="host-agent-id">${w.escapeHtml(it.agent_id || '')}</span>
            ${it.ip_address ? `<span>${w.escapeHtml(it.ip_address)}</span>` : ''}
            <span>agent ${w.escapeHtml(agentVersion)}</span>
          </div>
        </td>
        <td class="host-col-owner">${owner ? `<code>${w.escapeHtml(owner)}</code>` : '<span class="status-muted">—</span>'}</td>
        <td class="host-col-os">${w.escapeHtml(os)}</td>
        <td class="host-col-kernel"><code>${w.escapeHtml(kernel)}</code></td>
        <td class="host-col-count"><b>${(checkState !== 'fresh' || (repo && repo !== 'current')) && !sec ? '—' : sec}</b></td>
        <td class="host-col-count"><b>${(checkState !== 'fresh' || (repo && repo !== 'current')) && !all ? '—' : all}</b></td>
        <td class="host-col-update-check" data-state="${w.escapeHtml(checkState)}">
          <span class="${checkState === 'fresh' ? 'status-muted' : 'status-warn'}">${checkLabel}</span>
          ${repo && repo !== 'current' && (repo !== 'unknown' || checkState !== 'not_checked') ? `<div class="status-warn">Repos: ${w.escapeHtml(repo.replaceAll('_', ' '))}</div>` : ''}
          ${checkedAt ? `<time datetime="${w.escapeHtml(checkedAt)}">${w.escapeHtml(formatDateSafe(checkedAt))}</time>` : ''}
        </td>
        <td class="host-col-state ${it.reboot_required ? 'status-warn' : 'status-muted'}">${rebootLabel}</td>
        <td class="host-col-state">${online}</td>
        <td class="host-col-time status-muted">${w.escapeHtml(lastSeen)}</td>
        <td class="host-col-actions">${hostActionsMenu}</td>
      `;

      if (ctx.getVulnFilteredAgentIds?.()?.has(it.agent_id)) {
        appendCvePackages(tr.querySelector('.host-col-name'), ctx.getLastCveCheck?.(), it.agent_id);
      }
      tr.addEventListener('click', () => {
        const aid = String(it.agent_id || '');
        if (!aid) return;
        ctx.selectHost(aid, hostName, it);
      });

      const cb = tr.querySelector('.hosts-row-select');
      if (cb) {
        cb.addEventListener('click', (e) => e.stopPropagation());
        cb.addEventListener('change', (e) => {
          e.stopPropagation();
          const aid = String(cb.getAttribute('data-agent-id') || '').trim();
          if (!aid || !ctx.getSelectedAgentIds) return;
          const selected = ctx.getSelectedAgentIds();
          if (!(selected instanceof Set)) return;
          if (cb.checked) selected.add(aid);
          else selected.delete(aid);
          updateInventorySelection(ctx);
          if (typeof ctx.updateUpgradeControls === 'function') ctx.updateUpgradeControls();
        });
      }

      const actionsWrap = tr.querySelector('.host-actions-wrap');
      const actionsToggle = tr.querySelector('.host-actions-toggle');
      const actionsMenu = tr.querySelector('.host-actions-menu');
      const closeActionsMenu = w.fleetMenus.bind(actionsToggle, actionsMenu, open => {
        actionsMenu.hidden = !open;
        actionsMenu.style.display = open ? 'grid' : 'none';
      }, w.fleetMenus.positionByTrigger);
      actionsWrap?.addEventListener('click', (e) => e.stopPropagation());

      const removeBtn = tr.querySelector('.host-remove-action');
      if (removeBtn) {
        removeBtn.addEventListener('click', async (e) => {
          e.preventDefault();
          e.stopPropagation();
          closeActionsMenu();
          const agentId = String(removeBtn.getAttribute('data-agent-id') || '').trim();
          const hostnameLabel = String(removeBtn.getAttribute('data-hostname') || '').trim() || agentId;
          if (!agentId) return;

          try {
            const previewResp = await fetch('/hosts/remove', {
              method: 'POST',
              credentials: 'include',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ agent_ids: [agentId], dry_run: true })
            });
            if (!previewResp.ok) throw new Error(`preview failed (${previewResp.status})`);
            const preview = await previewResp.json();
            const found = Array.isArray(preview?.found_agent_ids) ? preview.found_agent_ids : [];
            const blockedLocal = Array.isArray(preview?.blocked_local_agent_ids) ? preview.blocked_local_agent_ids : [];
            if (!found.length) {
              if (blockedLocal.includes(agentId)) {
                const force = confirm('Host is protected (srv-001 local agent).\n\nForce remove it from inventory?');
                if (!force) return;
                const forceResp = await fetch('/hosts/remove', {
                  method: 'POST',
                  credentials: 'include',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({ agent_ids: [agentId], include_local: true })
                });
                if (!forceResp.ok) throw new Error(`force remove failed (${forceResp.status})`);
                w.showToast(`Removed host ${hostnameLabel}`, 'success');
                if (ctx && typeof ctx.loadHostsTable === 'function') await ctx.loadHostsTable();
                else await loadHostsTable(ctx);
                if (ctx && typeof ctx.loadHosts === 'function') await ctx.loadHosts();
                return;
              }
              else w.showToast('Host no longer exists', 'error');
              return;
            }

            if (!confirm(`Remove host "${hostnameLabel}" (${agentId}) from inventory?`)) return;

            const resp = await fetch('/hosts/remove', {
              method: 'POST',
              credentials: 'include',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ agent_ids: [agentId] })
            });
            if (!resp.ok) throw new Error(`remove failed (${resp.status})`);

            w.showToast(`Removed host ${hostnameLabel}`, 'success');
            if (ctx && typeof ctx.loadHostsTable === 'function') await ctx.loadHostsTable();
            else await loadHostsTable(ctx);
            if (ctx && typeof ctx.loadHosts === 'function') await ctx.loadHosts();
          } catch (err) {
            w.showToast(err?.message || String(err), 'error');
          }
        });
      }

      const rebootBtn = tr.querySelector('.host-reboot-action');
      if (rebootBtn) {
        rebootBtn.addEventListener('click', async (e) => {
          e.preventDefault();
          e.stopPropagation();
          closeActionsMenu();
          const agentId = String(rebootBtn.getAttribute('data-agent-id') || '').trim();
          const hostnameLabel = String(rebootBtn.getAttribute('data-hostname') || '').trim() || agentId;
          if (!agentId) return;
          if (!confirm(`Reboot host "${hostnameLabel}" (${agentId})?`)) return;
          try {
            const resp = await fetch(`/hosts/${encodeURIComponent(agentId)}/reboot`, {
              method: 'POST',
              credentials: 'include',
            });
            let data = null;
            try { data = await resp.json(); } catch (_) { data = null; }
            if (!resp.ok) {
              throw new Error((data && (data.detail || data.error)) || `reboot failed (${resp.status})`);
            }
            w.showToast(`Reboot queued for ${hostnameLabel}`, 'success');
          } catch (err) {
            w.showToast(err?.message || String(err), 'error');
          }
        });
      }

      const upgradeRebootBtn = tr.querySelector('.host-upgrade-reboot-action');
      if (upgradeRebootBtn) {
        upgradeRebootBtn.addEventListener('click', async (e) => {
          e.preventDefault();
          e.stopPropagation();
          closeActionsMenu();
          const agentId = String(upgradeRebootBtn.getAttribute('data-agent-id') || '').trim();
          const hostnameLabel = String(upgradeRebootBtn.getAttribute('data-hostname') || '').trim() || agentId;
          if (!agentId) return;
          try {
            const preflightResp = await fetch('/jobs/preflight', {
              method: 'POST',
              credentials: 'include',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ action: 'dist-upgrade', agent_ids: [agentId] }),
            });
            const preflightText = await preflightResp.text();
            let preflightData = null; try { preflightData = preflightText ? JSON.parse(preflightText) : null; } catch {}
            if (preflightResp.ok && preflightData) {
              const preflightMsg = summarizePreflight(preflightData);
              w.showToast(preflightMsg, preflightData?.has_blockers ? 'error' : (preflightData?.has_warnings ? 'info' : 'success'), 7000);
              if (typeof w.openPreflightResultsModal === 'function') {
                w.openPreflightResultsModal(preflightData, `host full-upgrade+reboot dry run · ${hostnameLabel}`);
              }
              if (preflightData?.has_blockers) return;
            }
          } catch (_) {
            // continue to explicit confirm if preflight lookup itself fails
          }
          if (!confirm(`Install all updates on host "${hostnameLabel}" (${agentId}) and then queue a reboot?`)) return;
          try {
            const upgradeResp = await fetch('/jobs/dist-upgrade', {
              method: 'POST',
              credentials: 'include',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ agent_ids: [agentId] }),
            });
            const raw = await upgradeResp.text();
            let data = null; try { data = raw ? JSON.parse(raw) : null; } catch {}
            if (!upgradeResp.ok) {
              throw new Error((data && (data.detail || data.error)) || `dist-upgrade failed (${upgradeResp.status})`);
            }
            if (data && data.approval_required) {
              w.showToast(`Approval required (dist-upgrade): ${data.request_id}`, 'info', 5000);
              return;
            }
            const rebootResp = await fetch(`/hosts/${encodeURIComponent(agentId)}/reboot`, {
              method: 'POST',
              credentials: 'include',
            });
            const rebootRaw = await rebootResp.text();
            let rebootData = null; try { rebootData = rebootRaw ? JSON.parse(rebootRaw) : null; } catch {}
            if (!rebootResp.ok) {
              throw new Error((rebootData && (rebootData.detail || rebootData.error)) || `reboot queue failed (${rebootResp.status})`);
            }
            w.showToast(`Queued full upgrade and reboot for ${hostnameLabel}`, 'success');
          } catch (err) {
            w.showToast(err?.message || String(err), 'error');
          }
        });
      }

      tbody.appendChild(tr);
    }

    updateInventorySelection(ctx);
    ctx.updateUpgradeControls?.();
  }

  function applyHostsTableFilters(ctx) {
    const tbody = document.getElementById('hosts-table-body');
    if (!tbody || !hostsTableReady) return;
    const filtered = filterHostsTableItems(ctx, hostsTableItemsCache);
    renderHostsTableRows(ctx, tbody, filtered);
  }

  async function loadHostsTable(ctx) {
    const tbody = document.getElementById('hosts-table-body');
    if (!tbody) return;
    const sort = document.getElementById('hosts-sort')?.value || 'hostname';
    const order = document.getElementById('hosts-order')?.value || 'asc';
    const request = ++hostsTableRequest;
    hostsTableReady = false;
    ctx.setLastRenderedAgentIds?.([]);
    updateInventorySelection(ctx);

    try {
      w.setTableState(tbody, 12, 'loading', 'Loading…');
      const effectiveSort = sort === 'owner' ? 'hostname' : sort;
      const query = new URLSearchParams({
        only_pending: 'false', online_only: 'false', sort: effectiveSort, order, limit: '500',
      });
      const items = new Map();
      for (let offset = 0; ; ) {
        query.set('offset', String(offset));
        const r = await fetch('/reports/hosts-updates?' + query, { credentials: 'include', cache: 'no-store' });
        if (request !== hostsTableRequest) return;
        if (!r.ok) throw await buildHttpError(r, 'hosts report failed');
        const d = await r.json();
        if (request !== hostsTableRequest) return;
        for (const host of d.items) items.set(host.agent_id, host);
        offset += d.items.length;
        if (items.size !== offset || (!d.items.length && offset < d.total)) {
          throw new Error('Host list changed while loading. Reload to try again.');
        }
        if (offset >= d.total) break;
      }
      hostsTableItemsCache = Array.from(items.values());
      hostsTableReady = true;
      setHostsTablePage(1);
      const currentAgentId = ctx.getCurrentAgentId?.();
      if (currentAgentId && !items.has(currentAgentId)) ctx.clearCurrentHostSelection?.();
      const selected = ctx.getSelectedAgentIds?.();
      for (const id of selected || []) if (!items.has(id)) selected.delete(id);
      if (sort === 'owner') {
        const dir = order === 'desc' ? -1 : 1;
        hostsTableItemsCache.sort((a, b) => {
          const ao = String(a?.labels?.owner || '').trim();
          const bo = String(b?.labels?.owner || '').trim();
          const ownerCmp = ao.localeCompare(bo, undefined, { sensitivity: 'base' });
          if (ownerCmp !== 0) return ownerCmp * dir;
          return String(a?.hostname || a?.agent_id || '').localeCompare(String(b?.hostname || b?.agent_id || ''), undefined, { sensitivity: 'base' }) * dir;
        });
      }
      ctx.setAllHosts?.(hostsTableItemsCache);
      applyHostsTableFilters(ctx);
      ctx.renderHostFilterChips?.();
    } catch (e) {
      if (request !== hostsTableRequest) return;
      hostsTableReady = false;
      w.setTableState(tbody, 12, 'error', `Hosts table error: ${e.message || String(e)}`);
    }
  }

  async function loadPendingUpdatesReport(ctx, showToastOnManual, backgroundRefresh) {
    const tbody = document.getElementById('overview-updates-report');
    if (!tbody) return;
    const isBackgroundRefresh = !!backgroundRefresh;

    const sortSel = document.getElementById('report-sort');
    const orderSel = document.getElementById('report-order');
    const sort = sortSel?.value || 'security_updates';
    const order = orderSel?.value || 'desc';
    w.updateReportSortIndicators(sort, order);
    if (!isBackgroundRefresh) w.setTableState(tbody, 7, 'loading', 'Loading…');

    try {
      const url = `/reports/hosts-updates?only_pending=true&online_only=false&sort=${encodeURIComponent(sort)}&order=${encodeURIComponent(order)}&limit=100`;
      const r = await fetch(url, { credentials: 'include', cache: 'no-store' });
      if (!r.ok) throw await buildHttpError(r, 'report failed');
      const d = await r.json();
      const items = d?.items || [];
      if (showToastOnManual) w.showToast('Report refreshed', 'success');
      if (!items.length) return w.setTableState(tbody, 7, 'empty', 'No pending updates 🎯');

      tbody.innerHTML = '';
      for (const it of items) {
        const hostName = it.hostname || it.agent_id;
        const os = `${it.os_id || ''} ${it.os_version || ''}`.trim() || '–';
        const kernel = it.kernel || '–';
        const sec = Number(it.security_updates || 0);
        const all = Number(it.updates || 0);
        const online = it.is_online ? '<span class="status-ok">online</span>' : '<span class="status-error">offline</span>';
        const lastSeen = formatShortTimeSafe(ctx, it.last_seen);

        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><b>${w.escapeHtml(hostName)}</b><div style="color:var(--muted-2);font-size:0.85rem;">${w.escapeHtml(it.agent_id || '')} ${it.ip_address ? '• ' + w.escapeHtml(it.ip_address) : ''}</div></td>
          <td>${w.escapeHtml(os)}</td>
          <td><code>${w.escapeHtml(kernel)}</code></td>
          <td><b>${sec}</b></td>
          <td><b>${all}</b></td>
          <td>${online}</td>
          <td class="status-muted">${w.escapeHtml(lastSeen)}</td>
        `;
        tbody.appendChild(tr);
      }
    } catch (e) {
      if (showToastOnManual) w.showToast(`Report refresh failed: ${e.message}`, 'error');
      w.setTableState(tbody, 7, 'error', `Report error: ${e.message}`);
    }
  }

  function renderUrgentUpdates(ctx, tbody, items) {
    if (!items.length) return w.setTableState(tbody, 7, 'empty', 'No urgent update backlog found.');

    tbody.innerHTML = '';
    for (const it of items) {
      const agentId = String(it.agent_id || '');
      const hostName = String(it.hostname || agentId || '–');
      const critical = Number(it.critical_cves || 0);
      const high = Number(it.high_cves || 0);
      const security = Number(it.security_updates || 0);
      const severity = Number(it.max_cve_severity || 0);
      const urgentClass = critical > 0 ? 'status-error' : (high > 0 || security > 0 ? 'status-warn' : 'status-muted');
      const reason = String(it.reason || 'Updates pending');
      const online = it.online ? '<span class="status-ok">online</span>' : '<span class="status-error">offline</span>';
      const lastSeen = formatShortTimeSafe(ctx, it.last_seen);
      const detail = severity > 0
        ? `${reason}; max CVE severity ${severity.toFixed(1)}`
        : reason;
      const hasUrgentCves = critical > 0 || high > 0;
      const cveLabels = [];
      if (critical) cveLabels.push(`${critical} critical CVE${critical === 1 ? '' : 's'}`);
      if (high) cveLabels.push(`${high} high CVE${high === 1 ? '' : 's'}`);
      const securityLabel = security ? ` · ${security} security update${security === 1 ? '' : 's'}` : '';
      const urgency = hasUrgentCves
        ? `<a href="#" class="urgent-cves">${w.escapeHtml(cveLabels.join(', '))}</a>${severity > 0 ? ` · max CVE severity ${severity.toFixed(1)}` : ''}${securityLabel}`
        : w.escapeHtml(detail);

      const tr = document.createElement('tr');
      tr.innerHTML = `
          <td><a href="#" class="urgent-host" data-agent-id="${w.escapeHtml(agentId)}" style="font-weight:700;text-decoration:underline;">${w.escapeHtml(hostName)}</a><div style="color:var(--muted-2);font-size:0.85rem;">${w.escapeHtml(agentId)}</div></td>
          <td class="${urgentClass}" style="white-space:normal;overflow-wrap:anywhere;">${urgency}</td>
          <td style="text-align:right;"><b>${critical}</b></td>
          <td style="text-align:right;"><b>${high}</b></td>
          <td style="text-align:right;"><b>${security}</b></td>
          <td>${online}</td>
          <td class="status-muted">${w.escapeHtml(lastSeen)}</td>
        `;
      const openPackages = (event) => {
        event.preventDefault();
        if (!agentId) return;
        ctx.selectHost(agentId, hostName);
        ctx.showPackages(hasUrgentCves ? { cveSeverity: 'urgent' } : { updateFilter: 'all' });
      };
      tr.querySelector('.urgent-host').addEventListener('click', openPackages);
      tr.querySelector('.urgent-cves')?.addEventListener('click', openPackages);
      tbody.appendChild(tr);
    }
  }

  async function loadUrgentUpdates(ctx, backgroundRefresh, forceRefresh) {
    const tbody = document.getElementById('overview-urgent-updates');
    if (!tbody) return;
    const isBackgroundRefresh = !!backgroundRefresh;

    if (!isBackgroundRefresh) w.setTableState(tbody, 7, 'loading', 'Loading…');

    try {
      const r = await fetch('/dashboard/urgent-updates?limit=10', { credentials: 'include', cache: 'no-store' });
      if (!r.ok) throw await buildHttpError(r, 'urgent updates failed');
      const d = await r.json();
      const items = Array.isArray(d?.items) ? d.items : [];
      renderUrgentUpdates(ctx, tbody, items);
    } catch (e) {
      if (!isBackgroundRefresh) w.setTableState(tbody, 7, 'error', `Urgent updates error: ${e.message || String(e)}`);
    }
  }

  async function loadNotifications(ctx, showToastOnManual) {
    const wrap = document.getElementById('overview-active-alerts') || document.getElementById('overview-notifications');
    const card = document.getElementById('notifications-card');
    const badge = document.getElementById('notifications-badge');
    if (!wrap) return;
    try {
      const compactMode = wrap.id === 'overview-active-alerts';
      wrap.innerHTML = w.activityNotice('Loading alerts…', 'The latest notifications will appear here.');
      const url = `/dashboard/notifications?limit=${compactMode ? 8 : 30}`;
      let r = null;
      try {
        r = await fetch(url, { credentials: 'include' });
      } catch (err) {
        await new Promise((resolve) => setTimeout(resolve, 600));
        try {
          r = await fetch(url, { credentials: 'include' });
        } catch (_) {
          throw new Error('alerts feed unavailable');
        }
      }
      if (!r.ok) {
        if (r.status === 403) return; // MFA transient
        throw await buildHttpError(r, 'notifications failed');
      }
      const d = await r.json();
      const itemsRaw = Array.isArray(d?.items) ? d.items : [];
      const suppressedCount = Number(d?.suppressed || 0);

      let seen = [];
      try { seen = JSON.parse(localStorage.getItem('fleet_notifications_seen_v1') || '[]'); } catch (_) { seen = []; }
      const seenSet = new Set(Array.isArray(seen) ? seen : []);

      let snoozed = {};
      try { snoozed = JSON.parse(localStorage.getItem('fleet_notifications_snooze_v1') || '{}') || {}; } catch (_) { snoozed = {}; }
      const nowMs = Date.now();
      const isSnoozed = (kind) => {
        const until = Number((snoozed && snoozed[kind]) || 0);
        return Number.isFinite(until) && until > nowMs;
      };

      const kinds = Array.from(new Set(itemsRaw.map((it) => String(it.kind || '')).filter(Boolean)));
      const items = itemsRaw.filter((it) => !isSnoozed(String(it.kind || '')));
      const unread = items.filter((it) => !seenSet.has(String(it.id || '')));

      if (badge) badge.style.display = unread.length ? 'inline' : 'none';

      if (!items.length) {
        if (card) card.style.display = 'none';
        wrap.innerHTML = '<div class="status-ok">No active alerts.</div>';
      } else {
        if (card && !compactMode) card.style.display = '';
        wrap.innerHTML = compactMode
          ? `<div style="display:flex;flex-direction:column;gap:0.4rem;">${items.map((it) => `<div style="border:1px solid var(--border);border-radius:8px;padding:0.38rem 0.5rem;background:var(--panel-2);">
              <div style="display:flex;justify-content:space-between;gap:0.45rem;align-items:center;">
                <b>${w.escapeHtml(it.title || '')}</b>
                <span style="font-size:0.72rem;" class="${it.severity==='high' ? 'status-error' : 'status-warn'}">${w.escapeHtml(it.severity || 'info')}</span>
              </div>
              <div class="status-muted" style="font-size:0.8rem;">${w.escapeHtml(it.detail || '')}</div>
            </div>`).join('')}</div>`
          : `
          <div style="display:flex;gap:0.5rem;justify-content:space-between;align-items:center;margin-bottom:0.5rem;flex-wrap:wrap;">
            <div style="color:var(--muted-2);display:flex;gap:0.6rem;flex-wrap:wrap;align-items:center;">
              <span>Unread: <b>${unread.length}</b> / ${items.length}</span>
              ${suppressedCount > 0 ? `<span title="Suppressed by server cooldown" class="status-warn">Suppressed: ${suppressedCount}</span>` : ''}
            </div>
            <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
              <button class="btn" id="notifications-mark-read" type="button">Mark all read</button>
              <button class="btn" id="notifications-unsnooze-all" type="button">Unsnooze all</button>
            </div>
          </div>
          <div id="notifications-snooze-summary" style="color:var(--muted-2);font-size:0.85rem;margin-bottom:0.4rem;"></div>
          <div style="display:flex;flex-direction:column;gap:0.45rem;">
            ${items.map((it) => `<div style="border:1px solid var(--border);border-radius:10px;padding:0.45rem 0.6rem;background:var(--panel-2);${seenSet.has(String(it.id||'')) ? 'opacity:0.75;' : ''}">
              <div style="display:flex;justify-content:space-between;gap:0.5rem;align-items:center;">
                <b>${w.escapeHtml(it.title || '')}</b>
                <span style="font-size:0.75rem;" class="${it.severity==='high' ? 'status-error' : 'status-warn'}">${w.escapeHtml(it.severity || 'info')}</span>
              </div>
              <div class="status-muted" style="font-size:0.88rem;">${w.escapeHtml(it.detail || '')}</div>
              <div style="display:flex;gap:0.35rem;flex-wrap:wrap;margin-top:0.45rem;">
                <button class="btn" data-notif-action="open" data-notif-kind="${w.escapeHtml(it.kind || '')}" type="button" style="padding:0.18rem 0.45rem;">Open</button>
                <button class="btn" data-notif-action="snooze" data-notif-kind="${w.escapeHtml(it.kind || '')}" data-snooze-ms="3600000" type="button" style="padding:0.18rem 0.45rem;">Snooze 1h</button>
                <button class="btn" data-notif-action="snooze" data-notif-kind="${w.escapeHtml(it.kind || '')}" data-snooze-ms="28800000" type="button" style="padding:0.18rem 0.45rem;">Snooze 8h</button>
                <button class="btn" data-notif-action="snooze" data-notif-kind="${w.escapeHtml(it.kind || '')}" data-snooze-ms="86400000" type="button" style="padding:0.18rem 0.45rem;">Snooze 24h</button>
              </div>
            </div>`).join('')}
          </div>
        `;

        function fmtRemain(ms) {
          const total = Math.max(0, Math.floor(ms / 1000));
          const h = Math.floor(total / 3600);
          const m = Math.floor((total % 3600) / 60);
          if (h > 0) return `${h}h ${m}m`;
          return `${m}m`;
        }

        const snoozeSummaryEl = document.getElementById('notifications-snooze-summary');
        if (snoozeSummaryEl) {
          const activeKinds = kinds
            .map((k) => ({ kind: k, until: Number((snoozed && snoozed[k]) || 0) }))
            .filter((x) => Number.isFinite(x.until) && x.until > nowMs)
            .sort((a, b) => a.until - b.until);
          if (!activeKinds.length) {
            snoozeSummaryEl.textContent = 'No active snoozes.';
          } else {
            snoozeSummaryEl.textContent = 'Snoozed: ' + activeKinds.map((x) => `${x.kind} (${fmtRemain(x.until - nowMs)})`).join(' • ');
          }
        }

        document.getElementById('notifications-mark-read')?.addEventListener('click', () => {
          try {
            const ids = items.map((it) => String(it.id || '')).filter(Boolean);
            localStorage.setItem('fleet_notifications_seen_v1', JSON.stringify(ids));
          } catch (_) { }
          loadNotifications(ctx, false);
        });

        document.getElementById('notifications-unsnooze-all')?.addEventListener('click', () => {
          try {
            localStorage.setItem('fleet_notifications_snooze_v1', JSON.stringify({}));
          } catch (_) { }
          loadNotifications(ctx, false);
        });

        wrap.querySelectorAll('[data-notif-action]').forEach((btn) => {
          btn.addEventListener('click', (e) => {
            e.preventDefault();
            const action = btn.getAttribute('data-notif-action') || '';
            const kind = btn.getAttribute('data-notif-kind') || '';
            if (!kind) return;

            if (action === 'snooze') {
              const ms = Number(btn.getAttribute('data-snooze-ms') || 0);
              if (ms > 0) {
                try {
                  snoozed[kind] = Date.now() + ms;
                  localStorage.setItem('fleet_notifications_snooze_v1', JSON.stringify(snoozed));
                } catch (_) { }
                loadNotifications(ctx, false);
              }
              return;
            }

            // Open action by notification kind
            if (kind === 'failed_run') {
              const el = document.getElementById('failed-runs-card');
              if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
              return;
            }

            document.getElementById('nav-hosts')?.click();
            if (kind === 'manual_reboot_required') {
              const attention = document.getElementById('host-attention');
              if (attention) {
                attention.value = 'reboot';
                attention.dispatchEvent(new Event('change'));
              }
              return;
            }
            const sortSel = document.getElementById('hosts-sort');
            const orderSel = document.getElementById('hosts-order');
            if (kind === 'offline') {
              if (sortSel) sortSel.value = 'last_seen';
              if (orderSel) orderSel.value = 'asc';
            } else if (kind === 'security_backlog') {
              if (sortSel) sortSel.value = 'security_updates';
              if (orderSel) orderSel.value = 'desc';
            }
            sortSel?.dispatchEvent(new Event('change'));
          });
        });
      }
      if (showToastOnManual) w.showToast('Notifications refreshed', 'success');
    } catch (e) {
      if (card) card.style.display = '';
      const msg = e.message || String(e);
      if (msg === 'alerts feed unavailable') {
        if (badge) badge.style.display = 'none';
        wrap.innerHTML = '<div class="status-warn">Alerts feed unavailable. <button class="btn" id="notifications-inline-retry" type="button" style="padding:0.15rem 0.45rem;margin-left:0.35rem;">Reload</button></div>';
        document.getElementById('notifications-inline-retry')?.addEventListener('click', (ev) => {
          ev.preventDefault();
          loadNotifications(ctx, true);
        });
      } else {
        wrap.innerHTML = `<div class="error">Notifications error: ${w.escapeHtml(msg)}</div>`;
      }
      if (showToastOnManual) w.showToast(`Notifications failed: ${e.message || String(e)}`, 'error');
    }
  }

  function initFleetOverviewControls(ctx) {
    const navOverview = document.getElementById('nav-overview');
    const navHosts = document.getElementById('nav-hosts');
    const navUserManagement = document.getElementById('nav-user-management');
    const navServiceManagement = document.getElementById('nav-service-management');
    const navFirewallManagement = document.getElementById('nav-firewall-management');
    const navCronjobs = document.getElementById('nav-cronjobs');
    const navSshKeys = document.getElementById('nav-sshkeys');
    const navReports = document.getElementById('nav-reports');
    const nextCronjobsOpenBtn = document.getElementById('overview-next-cronjobs-open');
    const workLog = document.getElementById('queue-health-card');
    const workLogButton = document.getElementById('maintenance-worklog-open');

  function setGuardedButtonState(btn, blocked, message) {
    if (!btn) return;
    const original = btn.dataset.originalText || btn.textContent || '';
    if (!btn.dataset.originalText) btn.dataset.originalText = original;
    if (blocked) {
      btn.disabled = true;
      btn.textContent = original.startsWith('🔒 ') ? original : `🔒 ${original}`;
      btn.title = message || 'Blocked by maintenance window';
    } else {
      btn.disabled = false;
      btn.textContent = original;
      btn.title = '';
    }
  }

  function formatMaintenanceWindowBlockMessage(payload, fallback) {
    const data = payload && typeof payload === 'object' ? payload : {};
    const detail = String(data.detail || data.error || fallback || 'Blocked by maintenance window').trim();
    const matched = Array.isArray(data.matched_windows) ? data.matched_windows : [];
    if (!matched.length) return detail;
    const names = matched.map((w) => String(w?.name || '').trim()).filter(Boolean);
    if (!names.length) return detail;
    const preview = names.slice(0, 2).join(', ');
    const suffix = names.length > 2 ? ` (+${names.length - 2} more)` : '';
    return `${detail} [${preview}${suffix}]`;
  }

  function summarizePreflight(preflight) {
    const p = preflight && typeof preflight === 'object' ? preflight : {};
    const blockers = Number(p.blocker_count || 0);
    const warnings = Number(p.warning_count || 0);
    const failed = Array.isArray(p.failed_checks) ? p.failed_checks : [];
    const preview = failed.slice(0, 2).map((item) => String(item?.detail || item?.reason_code || item?.kind || '').trim()).filter(Boolean).join('; ');
    let summary = `Preflight: ${blockers} blocker(s), ${warnings} warning(s)`;
    if (preview) summary += ` — ${preview}`;
    return summary;
  }

    async function refreshMaintenanceGuardButtons() {
      try {
        const agentIds = (ctx.getLastRenderedAgentIds && ctx.getLastRenderedAgentIds()) ? (ctx.getLastRenderedAgentIds() || []).slice().filter(Boolean) : [];
        const actions = [
          { action: 'security-campaign', buttonIds: ['overview-security-campaign'] },
          { action: 'dist-upgrade', buttonIds: ['overview-dist-upgrade'] },
        ];

        for (const entry of actions) {
          let blocked = false;
          let msg = '';
          try {
            const r = await fetch('/maintenance-windows/evaluate', {
              method: 'POST',
              credentials: 'include',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ action: entry.action, agent_ids: agentIds }),
            });
            if (r.ok) {
              const decision = await r.json();
              blocked = decision?.decision === 'block';
              msg = blocked ? formatMaintenanceWindowBlockMessage({
                detail: `Blocked before execution for ${entry.action}`,
                matched_windows: decision?.matched_windows || [],
              }, 'Blocked by maintenance window') : '';
            } else {
              const fallback = await fetch('/dashboard/maintenance-window', { credentials: 'include' });
              if (fallback.ok) {
                const m = await fallback.json();
                blocked = !!m.enabled && !m.within_window_now;
                msg = blocked ? `Blocked outside maintenance window (${m.start}-${m.end} ${m.timezone})` : '';
              }
            }
          } catch (_) { }

          for (const id of entry.buttonIds) {
            setGuardedButtonState(document.getElementById(id), blocked, msg);
          }
        }
      } catch (_) { }
    }

    function showOverviewTab() {
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('server-info-tab')?.classList.add('active');
      ctx.loadFleetOverview();
      ctx.loadFailedRuns(24, false);
      if (workLog && !workLog.hidden) ctx.loadQueueHealth(false);
      loadNotifications(ctx, false);
      refreshMaintenanceGuardButtons();
    }

    function showHostsTab() {
      ctx.stopMetricsPolling();
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('hosts-table-tab')?.classList.add('active');
      ctx.loadHostsTable();
    }

    function showCronjobsTab() {
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('cronjobs-tab')?.classList.add('active');
      ctx.loadCronjobs();
    }

    function showUserManagementTab() {
      ctx.stopMetricsPolling();
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('user-management-tab')?.classList.add('active');
    }

    function showServiceManagementTab() {
      ctx.stopMetricsPolling();
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('service-management-tab')?.classList.add('active');
    }

    function showFirewallManagementTab() {
      ctx.stopMetricsPolling();
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('firewall-management-tab')?.classList.add('active');
    }

    function showSshKeysTab() {
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('sshkeys-tab')?.classList.add('active');
      ctx.loadSshKeys();
      ctx.loadSshKeyRequests();
      ctx.maybeLoadSshKeyAdminQueue();
      ctx.loadAdminSshKeys();
    }

    function showReportsTab() {
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('reports-tab')?.classList.add('active');
    }

    navOverview?.addEventListener('click', (e) => { e.preventDefault(); showOverviewTab(); });
    navHosts?.addEventListener('click', (e) => { e.preventDefault(); showHostsTab(); });
    navUserManagement?.addEventListener('click', (e) => { e.preventDefault(); showUserManagementTab(); });
    navServiceManagement?.addEventListener('click', (e) => { e.preventDefault(); showServiceManagementTab(); });
    navFirewallManagement?.addEventListener('click', (e) => { e.preventDefault(); showFirewallManagementTab(); });
    navCronjobs?.addEventListener('click', (e) => { e.preventDefault(); showCronjobsTab(); });
    navSshKeys?.addEventListener('click', (e) => { e.preventDefault(); showSshKeysTab(); });
    document.getElementById('nav-compliance')?.addEventListener('click', () => {
      ctx.clearCurrentHostSelection();
      document.querySelectorAll('.tab-content-custom, .tab-content').forEach(c => c.classList.remove('active'));
      document.getElementById('compliance-tab')?.classList.add('active');
      window.guardianCompliance.open();
    });
    navReports?.addEventListener('click', (e) => { e.preventDefault(); showReportsTab(); });
    nextCronjobsOpenBtn?.addEventListener('click', (e) => { e.preventDefault(); showCronjobsTab(); });

    showOverviewTab();

    const refreshBtn = document.getElementById('overview-refresh');
    const kpiTimeframeEl = document.getElementById('kpi-timeframe');
    const invBtn = document.getElementById('overview-inventory-now');
    const secBtn = document.getElementById('overview-security-campaign');
    const distBtn = document.getElementById('overview-dist-upgrade');
    initInventoryOwner(ctx);
    const failedRunsRefreshBtn = document.getElementById('failed-runs-refresh');
    workLogButton?.addEventListener('click', () => {
      if (!workLog) return;
      workLog.hidden = !workLog.hidden;
      workLogButton.setAttribute('aria-expanded', String(!workLog.hidden));
      workLogButton.textContent = workLog.hidden ? 'Work log' : 'Hide work log';
      if (!workLog.hidden) void ctx.loadQueueHealth(false);
    });
    const queueHealthRefreshBtn = document.getElementById('queue-health-refresh');
    const queueHealthStatusEl = document.getElementById('queue-health-status');
    const queueHealthTypeEl = document.getElementById('queue-health-type');
    const queueHealthAgentEl = document.getElementById('queue-health-agent');
    const queueHealthOwnerEl = document.getElementById('queue-health-owner');
    const queueHealthAttentionEl = document.getElementById('queue-health-attention');
    const queueHealthLimitEl = document.getElementById('queue-health-limit');
    const queueHealthPrevBtn = document.getElementById('queue-health-prev');
    const queueHealthNextBtn = document.getElementById('queue-health-next');
    const queueHealthCancelOldBtn = document.getElementById('queue-health-cancel-old');
    const queueHealthRequeueFailedBtn = document.getElementById('queue-health-requeue-failed');
    const notificationsRefreshBtn = document.getElementById('notifications-refresh');
    const teamsTestBtn = document.getElementById('teams-test-alert');
    const teamsBriefBtn = document.getElementById('teams-send-brief');
    document.getElementById('overview-attention-page-size')?.addEventListener('change', () => {
      setAttentionPage(1);
      renderAttentionRows(ctx);
    });
    document.getElementById('overview-attention-page-prev')?.addEventListener('click', (e) => {
      e.preventDefault();
      moveAttentionPage(ctx, -1);
    });
    document.getElementById('overview-attention-page-next')?.addEventListener('click', (e) => {
      e.preventDefault();
      moveAttentionPage(ctx, 1);
    });
    w.wireBusyClick(failedRunsRefreshBtn, 'Refreshing…', async () => { await ctx.loadFailedRuns(24, true); });
    w.wireBusyClick(queueHealthRefreshBtn, 'Refreshing…', async () => { await ctx.loadQueueHealth(true); });
    const reloadQueueHealthFromFirstPage = () => {
      if (typeof ctx.resetQueueHealthPagination === 'function') ctx.resetQueueHealthPagination();
      ctx.loadQueueHealth(false);
    };
    [queueHealthStatusEl, queueHealthTypeEl, queueHealthAttentionEl, queueHealthLimitEl].forEach((el) => {
      el?.addEventListener('change', reloadQueueHealthFromFirstPage);
    });
    [queueHealthAgentEl, queueHealthOwnerEl].forEach((el) => {
      el?.addEventListener('change', reloadQueueHealthFromFirstPage);
      el?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          reloadQueueHealthFromFirstPage();
        }
      });
    });
    queueHealthPrevBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      if (typeof ctx.moveQueueHealthPage === 'function') ctx.moveQueueHealthPage(-1);
    });
    queueHealthNextBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      if (typeof ctx.moveQueueHealthPage === 'function') ctx.moveQueueHealthPage(1);
    });
    w.wireBusyClick(queueHealthCancelOldBtn, 'Cancelling…', async () => {
      if (typeof ctx.cancelVisibleOldQueuedJobs === 'function') await ctx.cancelVisibleOldQueuedJobs();
    });
    w.wireBusyClick(queueHealthRequeueFailedBtn, 'Requeueing…', async () => {
      if (typeof ctx.requeueVisibleFailedJobs === 'function') await ctx.requeueVisibleFailedJobs();
    });
    w.wireBusyClick(notificationsRefreshBtn, 'Refreshing…', async () => { await loadNotifications(ctx, true); });
    w.wireBusyClick(teamsTestBtn, 'Sending…', async () => {
      const r = await fetch('/dashboard/alerts/teams/test', { method: 'POST', credentials: 'include' });
      if (!r.ok) {
        const t = await r.text();
        throw new Error(`Teams test failed (${r.status}): ${t}`);
      }
      w.showToast('Teams test alert sent', 'success');
    });
    w.wireBusyClick(teamsBriefBtn, 'Sending…', async () => {
      const r = await fetch('/dashboard/alerts/teams/morning-brief', { method: 'POST', credentials: 'include' });
      if (!r.ok) {
        const t = await r.text();
        throw new Error(`Teams brief failed (${r.status}): ${t}`);
      }
      w.showToast('Teams morning brief sent', 'success');
    });

    w.wireBusyClick(refreshBtn, 'Refreshing…', async () => {
      const refreshes = [ctx.loadFleetOverview(true), ctx.loadPendingUpdatesReport(), ctx.loadHosts(), ctx.loadFailedRuns(24, false)];
      if (workLog && !workLog.hidden) refreshes.push(ctx.loadQueueHealth(false));
      await Promise.allSettled(refreshes);
    });
    kpiTimeframeEl?.addEventListener('change', () => {
      ctx.loadFleetOverview(true);
    });

    w.wireBusyClick(invBtn, 'Queueing…', async () => {
      const agentIds = (ctx.getLastRenderedAgentIds() || []).slice();
      if (!agentIds.length) return w.showToast('No visible hosts to inventory', 'error');
      const r = await fetch('/jobs/inventory-now', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agent_ids: agentIds }) });
      if (!r.ok) return w.showToast('Inventory-now failed', 'error');
      w.showToast(`Triggered inventory for ${agentIds.length} hosts`, 'success');
      setTimeout(ctx.loadPendingUpdatesReport, 1500);
    });

    w.wireBusyClick(secBtn, 'Scheduling…', async () => {
      const agentIds = (ctx.getLastRenderedAgentIds() || []).slice();
      if (!agentIds.length) return w.showToast('No visible hosts selected', 'error');
      const now = new Date();
      const end = new Date(now.getTime() + 60 * 60 * 1000);
      const payload = { agent_ids: agentIds, window_start: now.toISOString(), window_end: end.toISOString(), concurrency: 5, reboot_if_needed: true, include_kernel: false };
      try {
        const preflightResp = await fetch('/jobs/preflight', {
          method: 'POST',
          credentials: 'include',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'security-campaign', agent_ids: agentIds }),
        });
        const preflightText = await preflightResp.text();
        let preflightData = null; try { preflightData = preflightText ? JSON.parse(preflightText) : null; } catch {}
        if (preflightResp.ok && preflightData) {
          const preflightMsg = summarizePreflight(preflightData);
          w.showToast(preflightMsg, preflightData?.has_blockers ? 'error' : (preflightData?.has_warnings ? 'info' : 'success'), 7000);
          if (typeof w.openPreflightResultsModal === 'function') {
            w.openPreflightResultsModal(preflightData, `security-campaign dry run · ${agentIds.length} host(s)`);
          }
        }
      } catch (_) {
        // Additive only; proceed with the existing create flow.
      }
      const r = await fetch('/patching/campaigns/security-updates', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
      if (!r.ok) {
        const t = await r.text();
        let msg = 'Campaign creation failed';
        try {
          const j = t ? JSON.parse(t) : null;
          msg = formatMaintenanceWindowBlockMessage(j, msg);
        } catch (_) { }
        return w.showToast(msg, 'error');
      }
      const d = await r.json();
      if (d && d.approval_required) {
        return w.showToast(`Approval required (security-campaign): ${d.request_id}`, 'info', 5000);
      }
      w.showToast(`Security campaign scheduled: ${d.campaign_id}`, 'success');
    });

    w.wireBusyClick(distBtn, 'Queueing…', async () => {
      const agentIds = (ctx.getLastRenderedAgentIds() || []).slice();
      if (!agentIds.length) return w.showToast('No visible hosts selected', 'error');
      const r = await fetch('/jobs/dist-upgrade', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agent_ids: agentIds }) });
      if (!r.ok) {
        const t = await r.text();
        let msg = 'dist-upgrade job creation failed';
        try {
          const j = t ? JSON.parse(t) : null;
          msg = formatMaintenanceWindowBlockMessage(j, msg);
        } catch (_) { }
        return w.showToast(msg, 'error');
      }
      const d = await r.json();
      const preflightMsg = summarizePreflight(d?.preflight);
      if (d && d.approval_required) {
        w.showToast(`Approval required (dist-upgrade): ${d.request_id}`, 'info', 5000);
        w.showToast(preflightMsg, d?.preflight?.has_blockers ? 'error' : (d?.preflight?.has_warnings ? 'info' : 'success'), 7000);
        if (d?.preflight && typeof w.openPreflightResultsModal === 'function') {
          w.openPreflightResultsModal(d.preflight, `dist-upgrade · approval ${d.request_id}`);
        }
        return;
      }
      w.showToast(`dist-upgrade queued: ${d.job_id}`, 'success');
      if (d?.preflight) {
        w.showToast(preflightMsg, d?.preflight?.has_blockers ? 'error' : (d?.preflight?.has_warnings ? 'info' : 'success'), 7000);
        if (typeof w.openPreflightResultsModal === 'function') {
          w.openPreflightResultsModal(d.preflight, `dist-upgrade · job ${d.job_id}`);
        }
      }
    });

    const reportRefresh = document.getElementById('report-refresh');
    w.wireBusyClick(reportRefresh, 'Refreshing…', async () => { await ctx.loadPendingUpdatesReport(true); });
    document.getElementById('report-sort')?.addEventListener('change', ctx.loadPendingUpdatesReport);
    document.getElementById('report-order')?.addEventListener('change', ctx.loadPendingUpdatesReport);

    w.setupReportSortHandlers(ctx.loadPendingUpdatesReport);
    w.setupKpiHandlers(showHostsTab, showOverviewTab, ctx.loadFailedRuns);

    try {
      if (window.__fleetNotifInterval) clearInterval(window.__fleetNotifInterval);
      window.__fleetNotifInterval = setInterval(() => {
        if (document.hidden) return;
        // Alert badges remain current across views; only Dashboard controls need its policy refresh.
        loadNotifications(ctx, false);
        const isOverview = document.getElementById('server-info-tab')?.classList.contains('active') && !ctx.getCurrentAgentId?.();
        if (isOverview) refreshMaintenanceGuardButtons();
      }, 60000);
    } catch (_) { }
  }

  w.phase3Overview = { loadFleetOverview, loadHostsTable, applyHostsTableFilters, setHostsTablePage, moveHostsTablePage, getInventoryHosts, getLiveTargets, getSelectedInventoryIds, changeInventorySelection, reviewHostTargets, loadPendingUpdatesReport, initFleetOverviewControls };
})(window);
