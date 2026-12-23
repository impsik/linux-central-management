(function () {
  'use strict';

  function browserTimezone() {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  }

  function localDatetimeValue(date) {
    const offsetMs = date.getTimezoneOffset() * 60 * 1000;
    return new Date(date.getTime() - offsetMs).toISOString().slice(0, 16);
  }

  function formatInTimezone(value, timezone) {
    if (!value) return '–';
    try {
      return new Intl.DateTimeFormat(undefined, {
        dateStyle: 'medium', timeStyle: 'medium', timeZone: timezone,
      }).format(new Date(value));
    } catch (_) {
      return new Date(value).toLocaleString();
    }
  }

  function scheduleLabel(item) {
    const schedule = item?.schedule || {};
    const timezone = String(schedule.timezone || 'UTC');
    const local = formatInTimezone(item?.run_at, timezone);
    const browserTz = browserTimezone();
    const browser = formatInTimezone(item?.run_at, browserTz);
    return {
      primary: `${local} ${timezone}`,
      secondary: browserTz === timezone ? '' : `${browser} ${browserTz}`,
      utc: formatInTimezone(item?.run_at, 'UTC') + ' UTC',
    };
  }

  const maintenanceRebootLabels = {
    pending: 'Waiting for the maintenance reboot',
    queued: 'Waiting for reboot confirmation',
    verified: 'Reboot and service health verified',
    agent_update_required: 'Agent update required for automatic reboot',
    expired: 'Maintenance window ended before reboot',
    canceled: 'Maintenance reboot canceled',
    failed: 'Reboot verification failed',
    superseded: 'Covered by a newer maintenance check',
  };

  const cvePolicyLabels = {
    below_minimum: 'Below minimum threshold',
    immediate: 'Immediate', scheduled: 'Scheduled', excluded: 'Excluded',
    dispatch_pending: 'Awaiting dispatch', missed_window: 'Dispatch window missed',
    dispatched: 'Dispatched', retry_held: 'Retry deferred',
    awaiting_fix: 'Waiting for an available fix', review: 'Manual review', report: 'Report only',
    awaiting_fresh_metadata: 'Waiting for current package metadata', owner_unavailable: 'Policy owner unavailable',
    outside_apply_scope: 'Host outside apply scope',
    deferred: 'Waiting for next planning pass', ready: 'Ready', offline: 'Offline', unsupported: 'Unsupported OS',
    discovery_failed: 'Repository check failed', awaiting_repository_scan: 'Waiting for repository scan',
    awaiting_package_metadata: 'Waiting for package metadata', awaiting_advisory_feed: 'Waiting for advisory data',
    awaiting_inventory: 'Waiting for package inventory',
  };

  const planLabels = {
    immediate: 'Immediate', nightly: 'Nightly', weekly: 'Weekly', report: 'Report only',
    below_minimum: 'Below minimum threshold', review: 'Manual review', window: 'Maintenance window',
  };

  function planGroup(row) {
    if (row.decision === 'scheduled') {
      if (row.action === 'immediate') return 'window';
      return row.action === 'weekly' ? 'weekly' : 'nightly';
    }
    return row.decision;
  }

  function decisionLabel(row, mode) {
    if (mode === 'dry-run') {
      const label = {
        immediate: 'Would install immediately', nightly: 'Would install nightly',
        weekly: 'Would install weekly', window: 'Would install during maintenance',
      }[planGroup(row)];
      if (label) return label;
    }
    return cvePolicyLabels[row.decision] || row.decision;
  }

  function initCveCronPreview(ctx) {
    const panel = document.getElementById('cve-cron-preview');
    if (!panel) return () => {};
    const field = suffix => panel.querySelector('#cve-cron-preview-' + suffix);
    const search = field('search');
    const summary = field('summary');
    const table = field('rows');
    const previous = field('prev');
    const next = field('next');
    const esc = ctx.escapeHtml;
    const pageSize = 25;
    let page = 0;
    let plans = [];
    let snapshot = {};
    let timezone;

    function draw() {
      const term = search.value.trim().toLowerCase();
      const matches = term ? plans.filter(row =>
        [row.cve, row.hostname, row.ip_address].some(value => value.toLowerCase().includes(term))
      ) : plans;
      const lastPage = Math.max(0, Math.ceil(matches.length / pageSize) - 1);
      page = Math.max(0, Math.min(page, lastPage));
      field('pages').hidden = lastPage === 0;
      previous.disabled = page === 0;
      next.disabled = page === lastPage;

      if (!matches.length) {
        const message = !snapshot.generated_at ? 'Waiting for a dry-run scan. Select Scan now to refresh the plan.'
          : term ? 'No planned patches match the filter.' : 'No installations proposed in the latest dry run.';
        summary.textContent = '';
        ctx.setTableState(table, 3, 'empty', message);
        return;
      }

      const offset = page * pageSize;
      const batch = matches.slice(offset, offset + pageSize);
      const total = (snapshot.counts?.immediate || 0) + (snapshot.counts?.scheduled || 0);
      const limited = total > plans.length ? ` · Preview includes ${plans.length} of ${total} planned patches` : '';
      summary.textContent = `${offset + 1}–${offset + batch.length} of ${matches.length} · ${timezone}${limited}`;
      table.innerHTML = batch.map(row => `<tr>
        <td><code>${esc(row.cve)}</code></td>
        <td>${esc(row.hostname)}${row.ip_address ? `<div class="status-muted">${esc(row.ip_address)}</div>` : ''}</td>
        <td><time datetime="${esc(row.run_at)}">${esc(formatInTimezone(row.run_at, timezone))}</time>
          <div class="status-muted">${esc(decisionLabel(row, snapshot.mode))}</div></td>
      </tr>`).join('');
    }

    search.addEventListener('input', () => { page = 0; draw(); });
    previous.addEventListener('click', () => { page--; draw(); });
    next.addEventListener('click', () => { page++; draw(); });

    return (report, hosts, config) => {
      panel.hidden = config.mode !== 'dry-run';
      if (panel.hidden) return;
      timezone = config.timezone;
      snapshot = report.mode === 'dry-run' ? report : {};
      const inventory = new Map(hosts.map(host => [host.agent_id, host]));
      plans = (snapshot.findings || []).filter(row =>
        row.run_at && ['immediate', 'scheduled'].includes(row.decision)
      ).map(row => {
        const host = inventory.get(row.agent_id);
        return { ...row, hostname: host?.hostname || row.agent_id, ip_address: host?.ip_address || '' };
      }).sort((left, right) => Date.parse(left.run_at) - Date.parse(right.run_at));
      draw();
    };
  }

  function initCveDecisions(ctx) {
    const root = document.getElementById('cve-policy-report');
    if (!root) return () => {};
    root.insertAdjacentHTML('afterend', `<section class="cve-cron-preview" id="cve-policy-decisions" aria-labelledby="cve-policy-decisions-title" hidden>
        <h3 id="cve-policy-decisions-title">Scan findings</h3>
        <p class="status-muted" id="cve-policy-decision-hint"></p>
        <div class="policy-totals" id="cve-policy-decision-totals" role="group" aria-label="Filter findings by decision"></div>
        <div class="automation-list-controls">
          <label>Show
            <select class="host-search" id="cve-policy-decision-filter">
              <option value="upcoming">Upcoming and due</option>
              <option value="attention">Needs attention</option>
              <option value="history">Recently processed</option>
              <option value="all">All findings</option>
            </select>
          </label>
          <label>Find CVE or host
            <input class="host-search" id="cve-policy-decision-search" type="search" placeholder="CVE, package, host, IP or KEV">
          </label>
        </div>
        <div class="automation-table-scroll">
          <table class="process-table" aria-labelledby="cve-policy-decisions-title">
            <thead><tr><th scope="col">CVE</th><th scope="col">Host</th><th scope="col">Risk</th><th scope="col">Packages</th><th scope="col">Decision</th><th scope="col">Planned time</th></tr></thead>
            <tbody id="cve-policy-decision-rows"></tbody>
          </table>
        </div>
        <div class="automation-list-footer">
          <span class="status-muted" id="cve-policy-decision-summary" role="status"></span>
          <div class="automation-page-buttons" id="cve-policy-decision-pages" hidden>
            <button class="btn" id="cve-policy-decision-prev" type="button">Previous</button>
            <button class="btn" id="cve-policy-decision-next" type="button">Next</button>
          </div>
        </div>
      </section>`);
    const panel = document.getElementById('cve-policy-decisions');
    const field = suffix => panel.querySelector('#cve-policy-decision-' + suffix);
    const filter = field('filter');
    const search = field('search');
    const previous = field('prev');
    const next = field('next');
    const upcoming = new Set(['scheduled', 'immediate', 'dispatch_pending']);
    const history = new Set(['dispatched', 'retry_held']);
    const attention = new Set(['review', 'awaiting_fix', 'awaiting_fresh_metadata', 'owner_unavailable', 'missed_window', 'deferred']);
    const groups = { upcoming, history, attention };
    const totals = field('totals');
    for (const [key,label] of Object.entries(planLabels)) {
      filter.add(new Option(label, key));
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.dataset.plan = key;
      tile.className = 'btn';
      tile.innerHTML = '<strong></strong><span></span>';
      tile.querySelector('span').textContent = label;
      tile.onclick = () => {
        filter.value = filter.value === key ? 'all' : key;
        page = 0;
        draw();
      };
      totals.append(tile);
    }
    const esc = ctx.escapeHtml;
    const pageSize = 10;
    let page = 0;
    let report = {};
    let hosts = new Map();
    let timezone;
    let signature;

    function draw() {
      const term = search.value.trim().toLowerCase();
      const group = groups[filter.value];
      const matches = (report.findings || []).filter(row => {
        const host = hosts.get(row.agent_id);
        return !term || [row.cve, ...(row.packages || []), row.kev ? 'KEV' : '', host?.hostname, host?.ip_address, row.agent_id]
          .some(value => String(value || '').toLowerCase().includes(term));
      });
      const counts = new Map();
      for (const row of matches) {
        const key = planGroup(row);
        counts.set(key, (counts.get(key) || 0) + 1);
      }
      for (const tile of totals.children) {
        const key = tile.dataset.plan;
        const count = counts.get(key) || 0;
        const selected = filter.value === key;
        tile.hidden = !selected && !count && ['window','review','below_minimum'].includes(key);
        tile.setAttribute('aria-pressed', String(selected));
        tile.querySelector('strong').textContent = count;
      }
      const rows = matches.filter(row => group ? group.has(row.decision)
        : filter.value === 'all' || planGroup(row) === filter.value);
      if (filter.value === 'upcoming') {
        rows.sort((a, b) => (Date.parse(a.run_at) || 0) - (Date.parse(b.run_at) || 0));
      }
      const lastPage = Math.max(0, Math.ceil(rows.length / pageSize) - 1);
      page = Math.min(page, lastPage);
      const offset = page * pageSize;
      const batch = rows.slice(offset, offset + pageSize);
      field('pages').hidden = lastPage === 0;
      previous.disabled = page === 0;
      next.disabled = page === lastPage;
      const loaded = (report.findings || []).length;
      const truncated = report.total > loaded ? ` · ${loaded} of ${report.total} findings loaded` : '';
      field('summary').textContent = rows.length ? `${offset + 1}–${offset + batch.length} of ${rows.length} · ${timezone}${truncated}`
        : `0 matching findings${truncated}`;
      if (!batch.length) {
        ctx.setTableState(field('rows'), 6, 'empty', 'No findings match these filters.');
        return;
      }
      field('rows').innerHTML = batch.map(row => {
        const host = hosts.get(row.agent_id);
        const decision = decisionLabel(row, report.mode);
        const time = upcoming.has(row.decision) && row.run_at
          ? `<time datetime="${esc(row.run_at)}">${esc(formatInTimezone(row.run_at, timezone))}</time>` : '—';
        const url = row.source === 'RPM repository' ? 'https://access.redhat.com/security/cve/' : 'https://www.cve.org/CVERecord?id=';
        const risk = row.severity == null ? '' : 'CVSS ' + row.severity;
        const threat = [
          row.kev === true ? 'CISA KEV' : '',
          row.epss != null ? 'EPSS ' + (row.epss * 100).toFixed(2) + '%' : '',
        ].filter(Boolean).join(' · ');
        const related = (row.grouped_cves || []).filter(id => id !== row.cve);
        const packages = row.packages || [];
        const packageList = packages.length > 1
          ? `<details class="patch-members"><summary>${esc(packages[0])} (+${packages.length - 1})</summary>
            ${packages.slice(1).map(name => `<div>${esc(name)}</div>`).join('')}</details>`
          : esc(packages[0] || '—');
        const why = row.reason ? `<details class="patch-reason"><summary>Why?</summary>
          <div>${esc(row.reason)}</div>
          <div>KEV · ${row.kev == null ? 'Unknown' : (row.kev ? 'Listed' : 'Not listed')} ${esc(row.kev_date || '')}</div>
          <div>EPSS · ${esc(row.epss_date || 'Unavailable')}</div>
          ${Number.isInteger(row.wave) ? '<div>Rollout wave ' + (row.wave + 1) + '</div>' : ''}
          ${row.deadline ? '<div>Target · ' + esc(formatInTimezone(row.deadline, timezone)) + '</div>' : ''}<div>${esc(row.source || '')}</div>
          ${related.length ? '<div>Same transaction · ' + esc(related.join(', ')) + '</div>' : ''}</details>` : '';
        return `<tr data-decision="${esc(row.decision)}">
          <td><a href="${url}${encodeURIComponent(row.cve)}" target="_blank" rel="noopener noreferrer"><code>${esc(row.cve)}</code></a></td><td>${esc(host?.hostname || row.agent_id)}</td>
          <td>${esc([risk, row.vendor_severity].filter(Boolean).join(' · ') || 'Unrated')}<div class="${row.kev ? 'status-warn':'status-muted'}">${esc(threat)}</div></td>
          <td>${packageList}</td><td>${esc(decision)}${why}</td><td>${time}</td>
        </tr>`;
      }).join('');
    }

    filter.addEventListener('change', () => { page = 0; draw(); });
    search.addEventListener('input', () => { page = 0; draw(); });
    previous.addEventListener('click', () => { if (page > 0) page--; draw(); });
    next.addEventListener('click', () => { page++; draw(); });

    return (nextReport, nextHosts, nextTimezone) => {
      panel.hidden = !nextReport.generated_at || !nextReport.findings?.length;
      if (panel.hidden) return;
      const nextSignature = JSON.stringify([nextReport.mode, nextReport.findings, nextReport.total, nextHosts, nextTimezone]);
      if (nextSignature === signature) return;
      signature = nextSignature;
      if (report.mode !== nextReport.mode) {
        filter.value = nextReport.mode === 'dry-run' ? 'all' : 'upcoming';
        page = 0;
      }
      report = nextReport;
      const preview = report.mode === 'dry-run';
      field('hint').textContent = (preview ? 'Dry run · No install jobs created by this policy. ' : '') +
        'Select a count to filter loaded CVE and host pairs. Select it again to show all.';
      filter.querySelector('[value=upcoming]').textContent = preview ? 'Proposed installs' : 'Upcoming and due';
      hosts = new Map(nextHosts.map(host => [host.agent_id, host]));
      timezone = nextTimezone;
      draw();
    };
  }

  function pausedActivity(mode, approved) {
    if (mode === 'apply' && approved) return ['warning', 'Ready to resume automatic patching.',
      'Click Save and resume patching. The CVE list and My cronjobs will update after the scan.'];
    if (mode === 'dry-run') return ['idle', 'The policy is paused.',
      'Save to start a dry run. No patches will be installed.'];
    return ['idle', 'Automatic patching and policy scans are paused.', approved
      ? 'Review the approved hosts, then click Resume patching to start a new scan.'
      : 'Tick Allow patching on a host, then save to resume automatic patching.'];
  }

  function policyActivity(data, pending, now = Date.now()) {
    const { config, report, scanner_enabled: enabled, next_scan_at: next } = data;
    if (!enabled) return ['warning', 'Policy scanning is disabled by the server configuration.'];
    if (config.mode === 'disabled') return pausedActivity(config.mode, config.apply_agent_ids?.length);
    const first = !report.generated_at;
    const queued = first || next === null || (pending && pending.previous === report.generated_at);
    const hosts = report.hosts || [];
    const checking = hosts.filter(h => ['awaiting_repository_scan', 'awaiting_package_metadata'].includes(h.state));
    const discovering = report.discovery_pending ?? (checking.length > 0);
    const deferred = report.counts?.deferred || 0;
    const deadline = next ? Date.parse(next) : pending?.since;
    if ((queued || discovering || deferred) && now > deadline + 90000) {
      return ['warning', 'Scan results are delayed', 'The portal will keep checking. You can also refresh the report.'];
    }
    if (queued) {
      const title = first ? 'Waiting for the first policy scan' : 'Policy scan queued';
      const detail = config.mode === 'dry-run'
        ? 'The preview will update automatically. No patches will be installed.'
        : 'The report and My cronjobs will update automatically.';
      return ['busy', title, detail];
    }
    if (discovering) {
      const names = checking.slice(0, 3).map(h => h.hostname || h.agent_id).join(', ');
      return ['busy', 'Waiting for host scan results', names
        ? `Checking repositories and package data on ${names}${checking.length > 3 ? ' and ' + (checking.length - 3) + ' more' : ''}.`
        : 'Refreshing package data. The report will update automatically.'];
    }
    const failed = hosts.filter(h => h.state === 'discovery_failed');
    if (failed.length) return ['warning', 'Scan report updated with errors.', 'Open Host coverage to review failed repository checks.'];
    if (deferred) {
      const retry = next ? ` Next planning pass at ${formatInTimezone(next, config.timezone)} ${config.timezone}.` : '';
      return ['idle', 'Scan report updated. Scheduling continues.', `${deferred} decisions waiting for the next planning pass.${retry}`];
    }
    if (pending) return ['success', 'Scan report updated.', 'Review the latest results below.'];
    return ['idle', ''];
  }

  function initWatchlist(ctx) {
    const card = document.getElementById('watch-card');
    if (!card || card.dataset.ready) return;
    card.dataset.ready = '1';
    const esc = ctx.escapeHtml;
    const field = name => card.querySelector('#watch-' + name);
    const form = field('form');
    const status = field('status');
    const rows = field('rows');
    const date = value => value ? new Date(value).toLocaleString() : '–';
    const checked = name => Array.from(form.querySelectorAll('input[name="'+name+'"]:checked'), el => el.value);
    const buttons = (item) => (item.enabled ? ['check', 'pause'] : ['resume', 'delete']).map(action =>
      `<button type="button" class="btn" data-action="${action}" data-id="${item.id}">${action === 'check' ? 'Check now' : action[0].toUpperCase()+action.slice(1)}</button>`).join(' ');
    let last = '', busy = false;
    async function load(path = '', data) {
      if (busy && !path && !data) return;
      busy = true;
      try {
        if (path || data) {
          status.textContent = 'Saving…';
          const r = await fetch('/cve-watches'+path, {method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify(data || {})});
          if (!r.ok) {
            const error = (await r.json()).detail;
            throw new Error(typeof error === 'string' ? error : 'Check the CVE ID and selected hosts.');
          }
          if (data) form.reset();
          status.textContent = 'Saved. Results update automatically.';
        }
        const response = await fetch('/cve-watches', {credentials:'include',signal:AbortSignal.timeout(15000)});
        if (!response.ok) throw new Error('Unable to refresh the watchlist.');
        const result = await response.json();
        if (!result.enabled) status.textContent = 'The server scanner is disabled.';
        if (!field('channels').children.length) {
          field('channels').innerHTML = result.channels.map(c => `<label><input type="checkbox" name="channel" value="${esc(c)}"> ${esc(c)}</label>`).join(' ');
        }
        const signature = JSON.stringify(result.items);
        if (signature === last) return;
        last = signature;
        rows.innerHTML = result.items.map(item => {
          const url = '/cve-watches/'+item.id+'/report';
          const items = item.agent_ids.map(id => {
            const r = item.states[id] || {};
            const state = r.label || (r.state || 'checking').replaceAll('_',' ');
            const active = item.enabled && (!r.state || ['checking','queued','installing','verifying'].includes(r.state) || (r.job && r.state !== 'reboot_required'));
            const extra = [r.kernel, ...(r.packages||[]), ...(r.notices||[]), r.oval ? 'OVAL entry available' : ''].filter(Boolean);
            return `<tr><td><strong>${esc(r.hostname || id)}</strong><div class="status-muted">${esc(r.source || '')}</div></td>
              <td><div class="${active ? 'scan-notice is-busy' : ''}"><div>
              <strong class="${r.state === 'failed' ? 'status-error' : ''}">${esc(state)}</strong>
              <div>${esc(r.detail || 'Checking vendor and package data…')}</div>
              ${r.state === 'reboot_required' ? '<a href="#rb-panel" data-rb-id="'+esc(id)+'">View reboot schedule</a>' : ''}
              <div class="status-muted">${esc(extra.join(' · '))}</div>
              ${r.installed_at ? '<div>Installed '+esc(date(r.installed_at))+' · '+esc((r.installed_packages || []).join(', '))+'</div>' : ''}
              </div></div></td>
              <td>${esc(date(r.checked_at))}</td><td>${!item.enabled ? 'Paused' : active ? 'In progress' : r.job ? 'Maintenance' : esc(date(r.next || item.next_at))}</td></tr>`;
          }).join('');
          return `<article style="border-top:1px solid var(--border,#555);margin-top:1rem;padding-top:1rem">
            <div style="display:flex;align-items:center;gap:.6rem;flex-wrap:wrap"><strong>${esc(item.cve)}</strong>
            <span>${item.enabled ? esc(item.mode) : 'Paused'} · ${item.minutes} min · Portal ${esc((item.channels||[]).join(' · '))}</span>${buttons(item)}
            <a href="${url}" target="_blank" rel="noopener">HTML report</a><a href="${url}?fmt=pdf">Download PDF</a></div>
            <div style="overflow:auto"><table class="process-table"><thead><tr><th>Host</th><th>Status and evidence</th><th>Last check</th><th>Next check</th></tr></thead><tbody>${items}</tbody></table></div></article>`;
        }).join('') || '<p class="status-muted">No CVEs watched yet.</p>';
      } catch (e) {status.textContent = e.message;} finally {busy = false;}
    }
    form.onsubmit = e => {
      e.preventDefault();
      const agent_ids = checked('agent');
      if (!agent_ids.length) {status.textContent = 'Select at least one host.'; return;}
      load('', {cve:field('id').value.trim().toUpperCase(), agent_ids, mode:field('mode').value,
                minutes:Number(field('minutes').value), channels:checked('channel')});
    };
    field('all').onclick = () => form.querySelectorAll('input[name=agent]').forEach(box => box.checked = true);
    rows.onclick = e => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      if (btn.dataset.action==='delete' && !confirm('Remove this watch and its status history? Reboots for installed patches will stay scheduled.')) return;
      load('/'+btn.dataset.id+'/'+btn.dataset.action);
    };
    card.updateTargets = hosts => {
      const selected = checked('agent');
      field('hosts').innerHTML = hosts.map(h => `<label><input type="checkbox" name="agent" value="${esc(h.agent_id)}" ${selected.includes(h.agent_id) ? 'checked' : ''}> ${esc(h.hostname)} · ${esc(h.ip_address || h.agent_id)}</label>`).join('');
    };
    load();
    setInterval(() => { if (!document.hidden && card.offsetParent) load(); }, 6000);
  }

  function initCvePolicy(card, ctx) {
    initWatchlist(ctx);
    const byId = id => card.querySelector('#cve-policy-' + id);
    const renderPreview = initCveCronPreview(ctx);
    const renderDecisions = initCveDecisions(ctx);
    const feedback = byId('feedback');
    const error = byId('error');
    const notice = (state, title, detail = '') => {
      if (feedback.dataset.state === state && byId('headline').textContent === title &&
          byId('detail').textContent === detail) return;
      feedback.dataset.state = state;
      feedback.classList.toggle('is-busy', state === 'busy');
      byId('headline').textContent = title;
      byId('detail').textContent = detail;
      feedback.hidden = !title;
    };
    const mode = byId('mode');
    const help = byId('mode-help');
    const activeModeNote = byId('active-mode');
    const hostList = byId('hosts');
    const form = byId('form');
    let readOptions;
    let revision;
    let generatedAt;
    let scannerEnabled = false;
    let savedMode;
    let pendingScan;
    let reportSignature;
    let saving = false;
    let requestingScan = false;
    let lastReport;
    let completedAt;
    let reportRequest;
    const saveButton = form.querySelector('button[type="submit"]');
    const scopeNote = byId('host-count');
    // A paused policy may already have approvals saved by a previous version.
    // Keep an explicit way to save edits without enabling installations.
    const resumeButton = document.createElement('button');
    resumeButton.type = 'button';
    resumeButton.id = 'cve-policy-resume';
    resumeButton.className = 'btn btn-primary';
    resumeButton.hidden = true;
    saveButton.after(resumeButton);
    let explicitPause = false;
    const updateHelp = () => {
      help.textContent = {
        'dry-run': 'Preview only. This policy checks all supported hosts except exclusions. Separate watches and manual schedules can still install fixes.',
        apply: 'Tick Allow patching for each host to update automatically. Restarts affected services and verifies required host reboots during maintenance.',
        disabled: 'Pauses policy scans and cancels pending automatic patch jobs.',
      }[mode.value];
      activeModeNote.hidden = mode.value === savedMode;
      if (!activeModeNote.hidden) {
        const label = Array.from(mode.options).find(option => option.value === savedMode).textContent;
        activeModeNote.textContent = savedMode === 'disabled'
          ? 'The policy is paused until you save the new mode.'
          : `${label} is still active. Save policy to switch modes.`;
      }
    };
    const updatePolicyActions = () => {
      const approved = hostList.querySelectorAll('[name="apply_agent_ids"]:checked').length;
      const excluded = hostList.querySelectorAll('[name="excluded_agent_ids"]:checked').length;
      const pause = mode.value === 'apply' && !approved;
      const count = lastReport?.report.pending_cronjobs;
      const pending = Number.isInteger(count) ? `${count} scheduled policy job${count === 1 ? '' : 's'}` : 'scheduled policy jobs';
      scopeNote.classList.toggle('status-warn', pause);
      scopeNote.classList.toggle('status-muted', !pause);
      scopeNote.textContent = pause
        ? `No hosts approved. Saving will pause automatic patching and scans, and cancel ${pending}. Running and manual jobs will be kept.`
        : `${approved} approved for Apply mode · ${excluded} excluded`;
      const paused = savedMode === 'disabled' && scannerEnabled;
      const resume = paused && mode.value === 'apply' && approved > 0;
      const savedApprovals = paused && mode.value === 'disabled' && approved > 0;
      const targets = `${approved} host${approved === 1 ? '' : 's'}`;
      resumeButton.hidden = !savedApprovals;
      resumeButton.textContent = `Resume patching (${targets})`;
      saveButton.classList.toggle('btn-primary', !savedApprovals);
      saveButton.textContent = pause ? 'Save and pause policy' : resume ? 'Save and resume patching'
        : savedApprovals ? 'Save as paused' : 'Save policy';
      if (paused) notice(...pausedActivity(mode.value, approved));
      if (resume || savedApprovals) {
        scopeNote.textContent = `${targets} approved · ${excluded} excluded. Resuming starts a new scan and allows automatic installation, including immediate critical fixes.`;
      }
    };
    const renderHostChoices = (hosts, config) => {
      const fragment = document.createDocumentFragment();
      const approved = new Set(config.apply_agent_ids);
      const excluded = new Set(config.excluded_agent_ids);
      for (const host of hosts) {
        const row = byId('host-row').content.cloneNode(true);
        const address = host.ip_address || host.agent_id;
        const identity = `${host.hostname} (${address})`;
        row.querySelector('strong').textContent = host.hostname;
        row.querySelector('.cve-policy-host-identity span').textContent = address;
        const allow = row.querySelector('[name="apply_agent_ids"]');
        const exclude = row.querySelector('[name="excluded_agent_ids"]');
        allow.value = exclude.value = host.agent_id;
        exclude.checked = excluded.has(host.agent_id);
        allow.checked = approved.has(host.agent_id) && !exclude.checked;
        allow.setAttribute('aria-label', `Allow patching for ${identity}`);
        exclude.setAttribute('aria-label', `Exclude ${identity}`);
        fragment.appendChild(row);
      }
      if (!hosts.length) {
        const empty = document.createElement('li');
        empty.className = 'cve-policy-host-row status-muted';
        empty.textContent = 'No hosts enrolled';
        fragment.appendChild(empty);
      }
      hostList.replaceChildren(fragment);
    };
    hostList.addEventListener('change', event => {
      const choice = event.target;
      const row = choice.closest('.cve-policy-host-row');
      if (choice.checked) {
        row.querySelectorAll('input[type="checkbox"]').forEach(input => {
          if (input !== choice) input.checked = false;
        });
      }
      // Only a deliberate first approval after a saved pause changes the draft.
      // Loading a policy, editing Dry run or explicitly choosing Disabled never does.
      if (choice.checked && choice.name === 'apply_agent_ids' && savedMode === 'disabled'
          && mode.value === 'disabled' && !explicitPause && scannerEnabled
          && hostList.querySelectorAll('[name="apply_agent_ids"]:checked').length === 1) {
        mode.value = 'apply';
        updateHelp();
      }
      updatePolicyActions();
    });
    const request = async (path = '', options = {}) => {
      const response = await fetch('/cve-patch-policy' + path, {
        credentials: 'include', signal: AbortSignal.timeout(30000), ...options,
      });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : data.detail?.[0]?.msg || `Policy request failed (${response.status})`);
      return data;
    };
    const renderReport = (report, hosts, timezone) => {
      const root = byId('report');
      const signature = JSON.stringify([report, hosts, timezone]);
      if (signature === reportSignature) return;
      reportSignature = signature;
      const openSections = new Set(Array.from(root.querySelectorAll('details[open]'), section => section.id));
      const hostnames = new Map(hosts.map(host => [host.agent_id, host.hostname]));
      const esc = ctx.escapeHtml;
      const label = value => cvePolicyLabels[value] || value;
      const counts = report.mode === 'dry-run'
        ? [`Dry run · ${report.total ?? report.findings?.length ?? 0} findings`]
        : Object.entries(report.counts || {}).map(([key, count]) => `${count} ${label(key).toLowerCase()}`);
      const issues = (report.hosts || []).filter(host => host.state !== 'ready');
      const waiting = issues.some(host => host.state.startsWith('awaiting_') || host.state === 'discovery_failed');
      const reboots = report.reboot_required || [];
      const recent = report.recent_runs || [];
      const cleanup = report.recent_cleanup || [];
      const previousFilter = byId('cleanup-filter')?.value || '';
      const summary = report.generated_at
        ? `<p>Last scan ${esc(formatInTimezone(report.generated_at, timezone))} ${esc(timezone)}${counts.length ? ' · ' + esc(counts.join(' · ')) : waiting ? '' : ' · No confirmed matching CVEs'}</p>`
        : '';
      const absent = report.absent_cronjobs;
      const review = Number.isInteger(absent) && absent > 0
        ? `<p class="status-warn">${absent} scheduled but no longer listed in the latest scan.
            <button type="button" class="btn" id="cron-review-absent">Review jobs</button></p>` : '';
      const jobs = (report.mode !== 'dry-run' || report.pending_cronjobs > 0) && Number.isInteger(report.pending_cronjobs)
        ? `<p id="cve-policy-pending"><b>${report.pending_cronjobs}</b> scheduled policy job${report.pending_cronjobs === 1 ? '' : 's'} across all scans</p>` : '';
      root.innerHTML = `${jobs}${summary}${review}
        ${reboots.length ? `<p><b>${reboots.length} hosts require a reboot</b> · ${esc(reboots.map(host => host.hostname).join(', '))}</p>` : ''}
        ${issues.length ? `<details id="cve-policy-coverage"><summary>Host coverage (${issues.length} need attention)</summary><ul>${issues.map(host =>
          `<li>${esc(host.hostname)} · ${esc(label(host.state))}${host.detail ? ` · ${esc(host.detail)}` : ''}</li>`).join('')}</ul></details>` : ''}
        ${cleanup.length ? `<details id="cve-policy-cleanup" style="margin-top:0.75rem;">
          <summary>Automatic schedule cleanup · ${cleanup.length} recent changes</summary>
          <p class="status-muted">Package history and inventory confirmed the fix after a new scan. Only verified targets were removed. All changes are recorded in the audit log under <code>cve_policy.cleanup</code>.</p>
          <div class="automation-list-controls">
            <label>Find CVE or host<input type="search" class="host-search" id="cve-policy-cleanup-filter" placeholder="CVE ID or hostname"></label>
            <span class="status-muted" id="cve-policy-cleanup-count" role="status"></span>
          </div>
          <div class="automation-table-scroll" style="max-height:20rem;">
            <table class="process-table" aria-label="Automatic schedule cleanup">
              <thead><tr><th scope="col">CVE</th><th scope="col">Verified hosts</th><th scope="col">Result</th>
                <th scope="col">Removed at</th><th scope="col">Originally scheduled</th></tr></thead>
              <tbody>${cleanup.map(item => `<tr>
                <td><code>${esc(item.cve)}</code></td><td>${esc(item.hosts.join(', '))}</td>
                <td>${item.canceled ? 'Schedule canceled' : 'Other hosts kept'}</td>
                <td>${esc(formatInTimezone(item.at, timezone))}</td>
                <td>${esc(formatInTimezone(item.scheduled_at, timezone))}</td>
              </tr>`).join('')}</tbody>
            </table>
          </div>
        </details>` : ''}
        ${recent.length ? `<details id="cve-policy-recent" style="margin-top:0.75rem;"><summary>Recent patch results</summary><ul>${recent.slice(0, 5).map(run =>
          `<li>${esc(run.cve)} · ${esc(hostnames.get(run.agent_id) || run.agent_id)} · ${esc(run.result?.outcome || run.status)}
            · <a href="/jobs/${encodeURIComponent(run.job_id)}/logs.zip">Logs</a>
            ${run.result?.maintenance_reboot?.status
              ? ` · ${esc(maintenanceRebootLabels[run.result.maintenance_reboot.status] || '')}`
              : run.result?.reboot_check?.reboot_required ? ' · reboot required' : ''}
            ${run.result?.manual_services?.length ? ` · check ${esc(run.result.manual_services.join(', '))}` : ''}</li>`).join('')}</ul></details>` : ''}
      `;
      root.querySelector('#cron-review-absent')?.addEventListener('click', () => {
        const filter = document.getElementById('cron-filter-status');
        document.getElementById('cron-filter-search').value = '';
        filter.value = 'absent';
        filter.dispatchEvent(new Event('change'));
        filter.focus();
        filter.scrollIntoView({ block: 'center' });
      });
      const filterCleanup = byId('cleanup-filter');
      if (filterCleanup) {
        const filterChanges = () => {
          const term = filterCleanup.value.trim().toLowerCase();
          let count = 0;
          byId('cleanup').querySelectorAll('tbody tr').forEach((row, i) => {
            row.hidden = ![cleanup[i].cve, ...cleanup[i].hosts].some(value => value.toLowerCase().includes(term));
            if (!row.hidden) count++;
          });
          byId('cleanup-count').textContent = `${count} of ${cleanup.length}`;
        };
        filterCleanup.value = previousFilter;
        filterCleanup.addEventListener('input', filterChanges);
        filterChanges();
      }
      root.hidden = !cleanup.length && !jobs && !summary && !recent.length && !reboots.length && !issues.length;
      root.querySelectorAll('details').forEach(section => {
        section.open = openSections.has(section.id);
      });
    };
    const update = data => {
      const config = data.config;
      if (revision > config.revision) return;
      const nextScan = data.report.generated_at;
      if (revision === config.revision && generatedAt && (!nextScan || nextScan < generatedAt)) return;
      scannerEnabled = data.scanner_enabled;
      savedMode = config.mode;
      generatedAt = nextScan;
      if (revision !== config.revision) {
        if (revision != null) pendingScan = null;
        explicitPause = false;
        revision = config.revision;
        mode.value = config.mode;
        byId('threshold').value = config.immediate_score;
        byId('time').value = config.night_time;
        byId('zone').value = config.timezone;
        byId('excluded-cves').value = config.excluded_cves.join('\n');
        renderHostChoices(data.hosts, config);
        document.getElementById("watch-card")?.updateTargets?.(data.hosts);
        readOptions = window.guardianPolicyOptions?.(byId("options"), data.hosts, config.options, data.public_feeds);
        updateHelp();
      }
      byId('fields').disabled = saving;
      lastReport = data;
      updatePolicyActions();
      if (!scannerEnabled || savedMode === 'disabled') pendingScan = null;
      else if (!pendingScan && (!nextScan || data.next_scan_at === null)) {
        pendingScan = { previous: nextScan, since: Date.now() };
      }
      byId('scan').disabled = requestingScan || !scannerEnabled || savedMode === 'disabled' ||
        !nextScan || data.next_scan_at === null;
      const nightlyHint = byId('next-nightly');
      const nextNightly = data.next_nightly_run_at;
      nightlyHint.hidden = !nextNightly;
      if (nextNightly) {
        const time = nightlyHint.querySelector('time');
        time.dateTime = nextNightly;
        time.textContent = `${formatInTimezone(nextNightly, config.timezone)} ${config.timezone}`;
      }
      renderReport(data.report, data.hosts, config.timezone);
      renderDecisions(data.report, data.hosts, config.timezone);
      renderPreview(data.report, data.hosts, config);
      if (savedMode === 'disabled' && scannerEnabled) return; // Draft feedback is shown by updatePolicyActions.
      const activity = policyActivity(data, pendingScan);
      if (pendingScan && generatedAt && generatedAt !== pendingScan.previous && activity[0] !== 'busy') {
        pendingScan = null;
        if (activity[0] === 'success') completedAt = generatedAt;
      }
      if (!activity[1] && completedAt && completedAt === generatedAt) {
        notice('success', 'Scan report updated.', 'Review the latest results below.');
      } else {
        notice(...activity);
      }
    };
    const load = () => {
      if (!reportRequest) {
        reportRequest = request().then(data => {
          if (!saving && !requestingScan && (revision == null || data.config.revision >= revision)) update(data);
        }).finally(() => { reportRequest = null; });
      }
      return reportRequest;
    };
    const showError = err => {
      error.textContent = err.message;
      error.hidden = false;
      if (lastReport) update(lastReport);
      else feedback.hidden = true;
    };
    const refresh = () => load().catch(() => {
      if (!saving && !requestingScan) notice('error', 'Could not refresh the scan status.', 'Use Refresh report to try again.');
    });
    mode.addEventListener('change', () => {
      explicitPause = mode.value === 'disabled';
      updateHelp();
      updatePolicyActions();
    });
    resumeButton.addEventListener('click', () => {
      if (resumeButton.hidden || saving || requestingScan) return;
      mode.value = 'apply';
      mode.dispatchEvent(new Event('change'));
      form.requestSubmit();
    });
    form.addEventListener('invalid', event => {
      const section = event.target.closest('details');
      if (section) section.open = true;
    }, true);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (saving || requestingScan) return;
      const choices = new FormData(form);
      const body = {
        options: readOptions?.(), revision, mode: mode.value, immediate_score: Number(byId('threshold').value),
        night_time: byId('time').value, timezone: byId('zone').value.trim(),
        apply_agent_ids: choices.getAll('apply_agent_ids'), excluded_agent_ids: choices.getAll('excluded_agent_ids'),
        excluded_cves: byId('excluded-cves').value.trim().split(/\s+/).filter(Boolean),
      };
      const pausing = body.mode === 'disabled' || (body.mode === 'apply' && !body.apply_agent_ids.length);
      try {
        saving = true;
        error.hidden = true;
        notice('busy', 'Saving patch policy…', pausing
          ? 'Pausing scans and canceling pending policy jobs.' : 'The next scan will use the saved settings.');
        byId('fields').disabled = true;
        const data = await request('', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        const awaitingScan = data.scanner_enabled && data.config.mode !== 'disabled' && !data.report.generated_at;
        update(data);
        if (data.config.mode === 'disabled') {
          // A no-op save while already paused keeps the same revision.
          mode.value = data.config.mode;
          updateHelp();
          updatePolicyActions();
          ctx.showToast(`Policy paused. Scheduled jobs canceled: ${data.canceled_cronjobs}.`, 'success');
        } else {
          ctx.showToast(awaitingScan ? 'Policy saved. Scan queued.' : 'Policy saved.', 'success');
        }
        // A background poll started before the save may still contain the old
        // schedule. Always fetch again after it, even when polling has stopped.
        void loadCronjobs(ctx);
      } catch (err) {
        showError(err);
      } finally {
        saving = false;
        byId('fields').disabled = false;
      }
    });
    byId('refresh').addEventListener('click', refresh);
    byId('scan').addEventListener('click', async () => {
      if (requestingScan || saving) return;
      requestingScan = true;
      error.hidden = true;
      byId('fields').disabled = true;
      notice('busy', 'Requesting a policy scan…', 'The report and My cronjobs will update automatically.');
      try {
        await request('/scan', { method: 'POST' });
        pendingScan = { previous: generatedAt, since: Date.now() };
        byId('scan').disabled = true;
        notice('busy', 'Policy scan queued', 'The report will update automatically.');
      } catch (err) {
        showError(err);
      } finally {
        requestingScan = false;
        byId('fields').disabled = false;
      }
      await refresh();
    });
    notice('busy', 'Loading patch policy…', 'Retrieving the current rules and the latest scan results.');
    void refresh();
    setInterval(() => {
      if (document.hidden || !card.closest('#cronjobs-tab')?.classList.contains('active') || card.hidden) return;
      if (scannerEnabled && savedMode !== 'disabled') {
        void loadCronjobs(ctx, false, true);
      } else if (feedback.dataset.state === 'error') {
        void refresh();
      }
    }, 5000);
    return refresh;
  }

  let cronjobsRequest;
  function loadCronjobs(ctx, showToastOnManual = false, background = false) {
    if (cronjobsRequest) {
      return background ? cronjobsRequest : cronjobsRequest.then(() => loadCronjobs(ctx, showToastOnManual));
    }
    cronjobsRequest = refreshCronjobs(ctx, showToastOnManual, background).finally(() => { cronjobsRequest = null; });
    return cronjobsRequest;
  }

  function cronTargetProgress(item) {
    if (!['cve-auto-patch', 'dist-upgrade'].includes(item.action)) return '';
    const counts = item.target_status_counts || {};
    const [queued, running, success, failed, warnings] = [
      'queued', 'running', 'success', 'failed', 'applied_with_warnings',
    ].map(key => Number(counts[key]) || 0);
    const reboots = item.maintenance_status_counts || {};
    const pendingReboots = (reboots.pending || 0) + (reboots.queued || 0);
    const finished = success + warnings + failed;
    const total = queued + running + finished;
    if (!total) return '';
    const active = running || queued || pendingReboots;
    const status = running ? 'Running' : queued ? 'Queued' : reboots.queued ? 'Waiting for reboot confirmation'
      : reboots.pending ? 'Waiting for the maintenance reboot' : failed ? 'Finished with failures'
      : warnings ? 'Installed with warnings' : 'Finished';
    const prefix = item.status === 'scheduled' && !active ? 'Scheduled · Last run: ' : '';
    const label = [
      prefix + status, `${Math.max(0, finished - pendingReboots)}/${total} hosts finished`,
      warnings && `${warnings} with warnings`, failed && `${failed} failed`,
      ...Object.entries(reboots).filter(([key]) => !['pending', 'queued'].includes(key))
        .map(([key, count]) => `${count} ${String(maintenanceRebootLabels[key] || '').toLowerCase()}`),
    ].filter(Boolean).join(' · ');
    const outcome = active ? 'active' : failed || reboots.failed ? 'failed' : warnings ? 'warning' : 'success';
    return `<div class="cron-target-progress" data-outcome="${outcome}">
      <span>${label}</span>
      <div class="job-progress-track"><progress aria-label="CVE patch host progress" aria-valuetext="${label}" max="${total}" value="${Math.max(0, finished - pendingReboots)}"></progress></div>
    </div>`;
  }

  const cronListPageSize = 15;
  let cronItems = [];
  let cronPage = 0;
  const cronSelection = new Set();
  let selectableIds = [];
  let canceling = false;

  function updateCronSelection() {
    const button = document.getElementById('cron-cancel-selected');
    button.disabled = canceling || !cronSelection.size;
    button.textContent = canceling ? 'Canceling…' : `Cancel selected (${cronSelection.size})`;
    const select = document.getElementById('cron-select-matching');
    select.disabled = canceling || !selectableIds.length;
    const all = cronSelection.size && cronSelection.size === selectableIds.length;
    select.textContent = all ? 'Clear selection' : `Select all matching scheduled (${selectableIds.length})`;
    for (const box of document.querySelectorAll('#cronjobs-table [data-cron-select]')) {
      box.checked = cronSelection.has(box.dataset.cronSelect);
      box.disabled = canceling;
    }
  }

  async function cancelSelected(ctx) {
    if (canceling || !cronSelection.size) return;
    const ids = [...cronSelection];
    const chosen = cronItems.filter(item => cronSelection.has(item.id));
    const absentOnly = chosen.every(item => item.policy_evidence === 'absent');
    const message = [`Cancel ${ids.length} scheduled job(s) across all selected pages?`,
      'Running jobs and past results will be kept.'].concat(
      chosen.some(it => it.schedule?.kind && it.schedule.kind !== 'once') ? ['Recurring schedules will stop.'] : [],
      chosen.some(it => it.policy_evidence) ? ['The policy remains active and may schedule these CVEs again.'] : []);
    if (!window.confirm(message.join('\n'))) return;
    canceling = true;
    updateCronSelection();
    try {
      const response = await fetch('/cronjobs/cancel-selected', {
        method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids, absent_only: absentOnly }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(typeof result.detail === 'string' ? result.detail : 'Cancellation failed');
      ctx.showToast(`Scheduled jobs canceled: ${result.canceled}.`, 'success');
    } catch (error) {
      ctx.showToast(error.message, 'error');
    } finally {
      cronSelection.clear();
      await loadCronjobs(ctx);
      canceling = false;
      updateCronSelection();
    }
  }

  function cronListGroup(item) {
    const counts = item.target_status_counts || {};
    if (item.status === 'running' || counts.queued || counts.running
        || item.maintenance_status_counts?.pending || item.maintenance_status_counts?.queued) return 'active';
    return item.status === 'scheduled' ? 'scheduled' : 'history';
  }

  function initCronList(ctx, tbody) {
    if (document.getElementById('cron-filter-status')) return;
    const table = tbody.closest('.automation-table-scroll');
    table.insertAdjacentHTML('beforebegin', `<div class="automation-list-controls">
        <label>Show
          <select class="host-search" id="cron-filter-status">
            <option value="all">All cronjobs</option>
            <option value="scheduled">Upcoming and due</option>
            <option value="matched">Scheduled · in latest scan</option>
            <option value="absent">Scheduled · absent from latest scan</option>
            <option value="active">In progress</option>
            <option value="history">Completed</option>
          </select>
        </label>
        <label>Find cronjob
          <input class="host-search" id="cron-filter-search" type="search" placeholder="Name, CVE ID, owner or host">
        </label>
        <button class="btn" type="button" id="cron-select-matching"></button>
        <button class="btn" type="button" id="cron-cancel-selected" disabled>Cancel selected</button>
      </div>
      <p class="status-muted" id="cron-absent-help" hidden>These jobs were scheduled by an earlier scan. The latest scan did not list the CVE on any target. Check patch history before canceling.</p>`);
    table.insertAdjacentHTML('afterend', `<div class="automation-list-footer">
        <span class="status-muted" id="cron-list-summary" role="status"></span>
        <div class="automation-page-buttons" id="cron-list-pages" hidden>
          <button class="btn" id="cron-list-prev" type="button">Previous</button>
          <button class="btn" id="cron-list-next" type="button">Next</button>
        </div>
      </div>`);
    const resetCronPage = () => { cronSelection.clear(); cronPage = 0; drawCronjobs(ctx); };
    tbody.addEventListener('change', event => {
      const id = event.target.dataset.cronSelect;
      if (!id || !selectableIds.includes(id)) return;
      if (event.target.checked) cronSelection.add(id);
      else cronSelection.delete(id);
      updateCronSelection();
    });
    document.getElementById('cron-select-matching').addEventListener('click', () => {
      if (cronSelection.size === selectableIds.length) cronSelection.clear();
      else selectableIds.forEach(id => cronSelection.add(id));
      updateCronSelection();
    });
    document.getElementById('cron-cancel-selected').addEventListener('click', () => cancelSelected(ctx));
    document.getElementById('cron-filter-status').addEventListener('change', resetCronPage);
    document.getElementById('cron-filter-search').addEventListener('input', resetCronPage);
    document.getElementById('cron-list-prev').addEventListener('click', () => {
      if (cronPage > 0) cronPage--;
      drawCronjobs(ctx);
    });
    document.getElementById('cron-list-next').addEventListener('click', () => {
      cronPage++;
      drawCronjobs(ctx);
    });
  }

  function drawCronjobs(ctx) {
    const tbody = document.getElementById('cronjobs-table');
    initCronList(ctx, tbody);
    const status = document.getElementById('cron-filter-status').value;
    const term = document.getElementById('cron-filter-search').value.trim().toLowerCase();
    const hosts = new Map((ctx.getAllHosts() || []).map(host => [host.agent_id, host]));
    const matching = cronItems.filter(item => {
      if (status !== 'all' && status !== cronListGroup(item) && status !== item.policy_evidence) return false;
      const targets = (item.selector?.agent_ids || []).flatMap(id => [id, hosts.get(id)?.hostname, hosts.get(id)?.ip_address]);
      return !term || [item.name, item.cve, ...(item.related_cves || []), item.owner_username, ...targets]
        .some(value => String(value || '').toLowerCase().includes(term));
    });
    if (status === 'scheduled') matching.sort((a, b) => Date.parse(a.run_at) - Date.parse(b.run_at));
    document.getElementById('cron-absent-help').hidden = status !== 'absent';
    const selectable = item => cronListGroup(item) === 'scheduled' && item.can_cancel !== false;
    selectableIds = matching.filter(selectable).map(item => item.id);
    for (const id of cronSelection) if (!selectableIds.includes(id)) cronSelection.delete(id);
    updateCronSelection();
    const lastPage = Math.max(0, Math.ceil(matching.length / cronListPageSize) - 1);
    cronPage = Math.min(cronPage, lastPage);
    const offset = cronPage * cronListPageSize;
    const items = matching.slice(offset, offset + cronListPageSize);
    const summary = document.getElementById('cron-list-summary');
    const cap = cronItems.length === 200 ? ' · Last 200 scheduled records loaded' : '';
    summary.textContent = items.length ? `${offset + 1}–${offset + items.length} of ${matching.length}${cap}`
      : `0 matching cronjobs${cap}`;
    document.getElementById('cron-list-pages').hidden = lastPage === 0;
    document.getElementById('cron-list-prev').disabled = cronPage === 0;
    document.getElementById('cron-list-next').disabled = cronPage === lastPage;
    const signature = JSON.stringify({ items, length: cronItems.length, names: items.map(item =>
      item.selector?.agent_ids?.map(id => hosts.get(id)?.hostname)) });
    if (signature === tbody.dataset.cronSignature) return;
    tbody.dataset.cronSignature = signature;
    if (!items.length) {
      ctx.setTableState(tbody, 8, 'empty', cronItems.length ? 'No cronjobs match these filters.' : 'No cronjobs yet');
      return;
    }
    const historyRows = new Map(Array.from(tbody.querySelectorAll('[data-cron-history-for]'),
      row => [row.dataset.cronHistoryFor, row]));
    tbody.replaceChildren();
    for (const it of items) {
      const tr = document.createElement('tr');
      tr.dataset.cronId = it.id;
      const when = scheduleLabel(it);
      const owner = String(it.owner_username || '').trim();
      const names = (it.selector?.agent_ids || []).map(id => hosts.get(id)?.hostname || id);
      const targets = it.policy_evidence && names.length
        ? names.slice(0, 2).join(', ') + (names.length > 2 ? ` +${names.length - 2}` : '')
        : Array.isArray(it.selector?.agent_ids) ? names.length : '–';
      const evidence = { matched: 'In latest scan', absent: 'Absent from latest scan', unverified: 'Scan not conclusive' }[it.policy_evidence];
      const status = it.status || '–';
      tr.innerHTML = `
        <td class="status-muted" title="${ctx.escapeHtml(when.utc)}">${ctx.escapeHtml(when.primary)}${when.secondary ? `<div style="font-size:0.78rem;">Local: ${ctx.escapeHtml(when.secondary)}</div>` : ''}</td>
        <td>${selectable(it) ? `<input type="checkbox" data-cron-select="${ctx.escapeHtml(it.id)}" aria-label="Select ${ctx.escapeHtml(it.name || it.action)}">` : ''}
          ${it.related_cves?.length
            ? `<details class="patch-members"><summary>${ctx.escapeHtml(it.cve)} (+${it.related_cves.length})</summary>
               ${it.related_cves.map(id => `<div>${ctx.escapeHtml(id)}</div>`).join('')}</details>`
            : ctx.escapeHtml(it.name || '')}</td>
        <td>${owner ? `<code>${ctx.escapeHtml(owner)}</code>` : '<span class="status-muted">—</span>'}</td>
        <td class="status-muted">${ctx.escapeHtml(ctx.formatShortTime(it.created_at))}</td>
        <td>${it.cve ? `Patch <code>${ctx.escapeHtml(it.cve)}</code>` : `<code>${ctx.escapeHtml(it.action || '')}</code>`}</td>
        <td title="${ctx.escapeHtml(names.join(', '))}">${ctx.escapeHtml(String(targets))}</td>
        <td>${cronTargetProgress(it) || ctx.escapeHtml(status)}
          ${it.last_error ? '<div class="status-warn">' + ctx.escapeHtml(it.last_error) + '</div>' : ''}
          ${evidence ? `<div class="${it.policy_evidence === 'absent' ? 'status-warn' : 'status-muted'}">${evidence}</div>` : ''}</td>
        <td style="text-align:right;">
          ${(() => {
            const jk = it.latest_run?.job_key || '';
            if (jk && !jk.startsWith('patch-campaign:')) {
              return `<a class="btn" href="/jobs/${encodeURIComponent(jk)}/logs.zip" target="_blank" rel="noopener">Download logs</a>`;
            }
            return '';
          })()}
          ${(it.can_cancel ?? status === 'scheduled') ? ` <button class="btn" data-cancel-id="${ctx.escapeHtml(it.id)}">Cancel</button>` : ''}
          ${it.latest_run ? `<button class="btn" data-history-id="${ctx.escapeHtml(it.id)}">History</button>` : ''}
        </td>
      `;
      tbody.appendChild(tr);
      if (historyRows.has(it.id)) tbody.appendChild(historyRows.get(it.id));
    }
    updateCronSelection();
    tbody.querySelectorAll('button[data-cancel-id]').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.preventDefault();
        const id = btn.getAttribute('data-cancel-id');
        if (!id) return;
        const r2 = await fetch(`/cronjobs/${encodeURIComponent(id)}/cancel`, { method: 'POST', credentials: 'include' });
        if (!r2.ok) return ctx.showToast('Cancel failed', 'error');
        ctx.showToast('Cronjob canceled', 'success');
        loadCronjobs(ctx);
      });
    });
    tbody.querySelectorAll('button[data-history-id]').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.preventDefault();
        const id = btn.getAttribute('data-history-id');
        const parent = btn.closest('tr');
        if (!id || !parent) return;
        const existing = parent.nextElementSibling;
        if (existing?.dataset?.cronHistoryFor === id) {
          existing.remove();
          return;
        }
        btn.disabled = true;
        try {
          const [runsResponse, auditResponse] = await Promise.all([
            fetch(`/cronjobs/${encodeURIComponent(id)}/runs`, { credentials: 'include' }),
            fetch(`/cronjobs/${encodeURIComponent(id)}/audit`, { credentials: 'include' }),
          ]);
          if (!runsResponse.ok || !auditResponse.ok) throw new Error('Cronjob history failed to load');
          const runs = (await runsResponse.json())?.items || [];
          const audit = (await auditResponse.json())?.items || [];
          const detail = document.createElement('tr');
          detail.dataset.cronHistoryFor = id;
          const resultLabels = {
            applied: 'patched', applied_with_warnings: 'patched with warnings', awaiting_fix: 'waiting for fix',
            no_change: 'no applicable upgrade', queued: 'queued', running: 'running',
            failed: 'failed', reboot_required: 'reboot required',
          };
          const runLines = runs.length ? runs.map(run => {
            const summary = Object.entries(resultLabels).filter(([key]) => run.targets?.[key])
              .map(([key, label]) => `${run.targets[key]} ${label}`).join(' · ');
            const status = summary || run.status || '–';
            return `<div><b>${ctx.escapeHtml(status)}</b> · ${ctx.escapeHtml(ctx.formatShortTime(run.started_at || run.finished_at))}${run.error ? ` · ${ctx.escapeHtml(run.error)}` : ''}</div>`;
          }).join('') : '<div class="status-muted">No runs yet</div>';
          const auditLines = audit.length ? audit.map(event => `<div><b>${ctx.escapeHtml(event.action || '–')}</b> · ${ctx.escapeHtml(event.actor_username || 'system')} · ${ctx.escapeHtml(ctx.formatShortTime(event.created_at))}${event.ip_address ? ` · ${ctx.escapeHtml(event.ip_address)}` : ''}</div>`).join('') : '<div class="status-muted">No lifecycle audit events (older cronjob)</div>';
          detail.innerHTML = `<td colspan="8"><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem;padding:0.5rem;"><div><b>Runs</b>${runLines}</div><div><b>Audit</b>${auditLines}</div></div></td>`;
          const currentRow = Array.from(tbody.querySelectorAll('[data-cron-id]'))
            .find(row => row.dataset.cronId === id);
          if (currentRow && currentRow.nextElementSibling?.dataset.cronHistoryFor !== id) currentRow.after(detail);
        } catch (err) {
          ctx.showToast(err.message || String(err), 'error');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  async function refreshCronjobs(ctx, showToastOnManual, background) {
    const tbody = document.getElementById('cronjobs-table');
    if (!tbody) return;
    try {
      const r = await fetch('/cronjobs', { credentials: 'include', signal: AbortSignal.timeout(20000) });
      if (!r.ok) throw new Error(`cronjobs failed (${r.status})`);
      const d = await r.json();
      const cveOption = document.getElementById('cron-cve-option');
      if (cveOption) cveOption.disabled = cveOption.hidden = !d?.can_schedule_cve_patch;
      window.guardianReboots?.refresh();
      const policyCard = document.getElementById('cve-policy-card');
      const preview = document.getElementById('cve-cron-preview');
      if (preview && !d?.can_schedule_cve_patch) preview.hidden = true;
      if (policyCard) {
        policyCard.hidden = !d?.can_schedule_cve_patch;
        const watches = document.getElementById('watch-card');
        if (watches) watches.hidden = policyCard.hidden;
        if (!policyCard.hidden) {
          if (policyCard.reloadPolicy) void policyCard.reloadPolicy();
          else policyCard.reloadPolicy = initCvePolicy(policyCard, ctx);
        }
      }
      cronItems = d?.items || [];
      drawCronjobs(ctx);
      if (showToastOnManual) ctx.showToast('Cronjobs refreshed', 'success');
    } catch (e) {
      // Keep scan feedback current even if the cron list request fails.
      if (background) void document.getElementById('cve-policy-card')?.reloadPolicy?.();
      if (!background || tbody.dataset.cronSignature === undefined) {
        cronSelection.clear();
        selectableIds = [];
        if (document.getElementById('cron-cancel-selected')) updateCronSelection();
        delete tbody.dataset.cronSignature;
        ctx.setTableState(tbody, 8, 'error', e.message || String(e));
      }
      if (showToastOnManual) ctx.showToast(e.message, 'error');
    }
  }

  function setCronHostsPanelVisible(visible) {
    const panel = document.getElementById('cron-hosts-panel');
    if (!panel) return;
    panel.style.display = visible ? 'block' : 'none';
  }

  function setupCronScheduleUiLocal() {
    const kindEl = document.getElementById('cron-schedule-kind');
    const wrapWeekday = document.getElementById('cron-weekday-wrap');
    const wrapDom = document.getElementById('cron-dom-wrap');
    const wrapTime = document.getElementById('cron-time-wrap');
    const runAtWrap = document.getElementById('cron-run-at')?.parentElement;
    const runAtEl = document.getElementById('cron-run-at');
    const actionEl = document.getElementById('cron-action');
    const nameEl = document.getElementById('cron-name');
    const timezoneHint = document.getElementById('cron-timezone-hint');
    if (timezoneHint) timezoneHint.textContent = `Timezone: ${browserTimezone()}`;
    if (runAtEl) {
      const updateMin = () => {
        const minute = 60 * 1000;
        const firstValidMinute = Math.ceil((Date.now() + minute) / minute) * minute;
        runAtEl.min = localDatetimeValue(new Date(firstValidMinute));
      };
      updateMin();
      runAtEl.addEventListener('focus', updateMin);
    }

    function apply() {
      const kind = kindEl?.value || 'once';
      if (wrapWeekday) wrapWeekday.style.display = kind === 'weekly' ? 'block' : 'none';
      if (wrapDom) wrapDom.style.display = kind === 'monthly' ? 'block' : 'none';
      if (wrapTime) wrapTime.style.display = ['daily', 'weekly', 'monthly'].includes(kind) ? 'block' : 'none';
      if (runAtWrap) runAtWrap.style.display = kind === 'once' ? 'block' : 'none';
    }

    function applyAction() {
      const nextAction = actionEl?.value || '';
      const automatic = nextAction === 'cve-auto-patch';
      const cveFields = document.getElementById('cron-cve-fields');
      const cveHelp = document.getElementById('cron-cve-help');
      if (cveFields) cveFields.hidden = !automatic;
      if (cveHelp) cveHelp.hidden = !automatic;
      const currentName = nameEl?.value.trim() || '';
      if (nameEl && (!currentName || ['dist-upgrade', 'inventory-now', 'security-campaign'].includes(currentName))) {
        nameEl.value = automatic ? '' : nextAction;
      }
    }

    kindEl?.addEventListener('change', apply);
    actionEl?.addEventListener('change', applyAction);
    apply();

  }

  function setupCronHostPickerControlsLocal(ctx) {
    const render = () => renderCronHostsList(ctx);
    document.getElementById('cron-hosts-open')?.addEventListener('click', (e) => {
      e.preventDefault();
      setCronHostsPanelVisible(true);
      render();
    });
    document.getElementById('cron-hosts-close')?.addEventListener('click', (e) => {
      e.preventDefault();
      setCronHostsPanelVisible(false);
    });
    document.getElementById('cron-hosts-search')?.addEventListener('input', render);
    document.getElementById('cron-hosts-search-clear')?.addEventListener('click', (e) => {
      e.preventDefault();
      const search = document.getElementById('cron-hosts-search');
      if (search) search.value = '';
      render();
    });
    document.getElementById('cron-hosts-select-all')?.addEventListener('click', (e) => {
      e.preventDefault();
      const selectedAgentIds = ctx.getCronSelectedAgentIds();
      document.querySelectorAll('#cron-hosts-list input[type="checkbox"]').forEach((checkbox) => {
        if (checkbox.value) selectedAgentIds.add(checkbox.value);
      });
      render();
    });
    document.getElementById('cron-hosts-select-none')?.addEventListener('click', (e) => {
      e.preventDefault();
      ctx.setCronSelectedAgentIds(new Set());
      render();
    });
  }

  function renderCronHostsList(ctx) {
    const listEl = document.getElementById('cron-hosts-list');
    const countEl = document.getElementById('cron-hosts-count');
    if (!listEl) return;

    const selectedAgentIds = ctx.getCronSelectedAgentIds();
    const q = (document.getElementById('cron-hosts-search')?.value || '').trim().toLowerCase();
    const hosts = (ctx.getAllHosts() || []).slice();

    listEl.innerHTML = '';
    if (!hosts.length) {
      listEl.innerHTML = '<div class="empty-state" style="padding:0.75rem;">No hosts loaded yet.</div>';
      if (countEl) countEl.textContent = String(selectedAgentIds.size);
      return;
    }

    for (const h of hosts) {
      const aid = h.agent_id || '';
      const name = h.hostname || aid;
      const ip = h.ip_address || '';
      const os = `${h.os_id || ''} ${h.os_version || ''}`.trim();
      const hay = `${name} ${aid} ${ip} ${os}`.toLowerCase();
      if (q && !hay.includes(q)) continue;

      const row = document.createElement('label');
      row.style.display = 'flex';
      row.style.alignItems = 'center';
      row.style.justifyContent = 'space-between';
      row.style.gap = '0.75rem';
      row.style.padding = '0.5rem 0.6rem';
      row.style.borderRadius = '8px';
      row.style.cursor = 'pointer';
      row.style.background = 'transparent';

      const left = document.createElement('div');
      left.style.display = 'flex';
      left.style.flexDirection = 'column';
      left.style.gap = '0.1rem';

      const title = document.createElement('div');
      title.innerHTML = `<b>${ctx.escapeHtml(name)}</b> <span class="status-muted" style="font-size:0.85rem;">${ctx.escapeHtml(aid)}</span>`;
      const sub = document.createElement('div');
      sub.style.color = 'var(--muted-2)';
      sub.style.fontSize = '0.85rem';
      sub.textContent = ip ? ip : '';

      left.appendChild(title);
      if (ip) left.appendChild(sub);

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = aid;
      cb.checked = selectedAgentIds.has(aid);
      cb.addEventListener('change', () => {
        if (cb.checked) selectedAgentIds.add(aid);
        else selectedAgentIds.delete(aid);
        if (countEl) countEl.textContent = String(selectedAgentIds.size);
      });

      row.appendChild(left);
      row.appendChild(cb);
      row.addEventListener('mouseenter', () => { row.style.background = 'color-mix(in srgb, var(--panel) 55%, transparent)'; });
      row.addEventListener('mouseleave', () => { row.style.background = 'transparent'; });

      listEl.appendChild(row);
    }

    if (countEl) countEl.textContent = String(selectedAgentIds.size);
  }

  async function runHostMaintenance(ctx, action, ids, statusEl) {
    try {
      statusEl.textContent = 'Submitting maintenance job…';
      let r = null;
      if (action === 'inventory-now') {
        r = await fetch('/jobs/inventory-now', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agent_ids: ids }) });
      } else if (action === 'security-campaign') {
        const now = new Date();
        const end = new Date(now.getTime() + 60 * 60 * 1000);
        r = await fetch('/patching/campaigns/security-updates', {
          method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ agent_ids: ids, window_start: now.toISOString(), window_end: end.toISOString(), concurrency: 5, reboot_if_needed: true, include_kernel: false })
        });
      } else {
        const check = await ctx.confirmBlastRadius(ids, 'dist-upgrade preflight');
        if (!check.ok) {
          if (statusEl) statusEl.textContent = 'Cancelled.';
          return;
        }
        r = await fetch('/jobs/dist-upgrade', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ agent_ids: ids }) });
      }

      if (!r || !r.ok) {
        const raw = r ? await r.text() : '';
        let detail = '';
        try { const j = raw ? JSON.parse(raw) : null; detail = j?.detail || j?.error || ''; } catch (_) { detail = ''; }
        throw new Error(detail || `request failed (${r ? r.status : 'n/a'})`);
      }

      let data = null;
      try { data = await r.json(); } catch (_) { data = null; }
      if (data && data.approval_required) {
        if (statusEl) statusEl.textContent = `Approval required: request ${data.request_id}`;
        ctx.showToast(`Approval required (${action}). Request: ${data.request_id}`, 'info', 5000);
        return;
      }

      const count = Array.isArray(data?.targets) ? data.targets.length : ids.length;
      const message = `Maintenance queued for ${count} ${count === 1 ? 'host' : 'hosts'}.`;
      statusEl.textContent = message;
      ctx.showToast(message, 'success');
    } catch (err) {
      const msg = (err && err.message) ? err.message : String(err);
      if (statusEl) statusEl.textContent = msg;
      ctx.showToast(msg, 'error');
    }
  }

  function initCronjobsControls(ctx) {
    // Do this first so an unrelated control-wiring error cannot leave the
    // server-rendered Loading row in place indefinitely.
    void loadCronjobs(ctx);


    setupCronScheduleUiLocal();
    setupCronHostPickerControlsLocal(ctx);

    const cronRefreshBtn = document.getElementById('cron-refresh');
    ctx.wireBusyClick(cronRefreshBtn, 'Refreshing…', async () => {
      await loadCronjobs(ctx, true);
    });

    const cronCreateBtn = document.getElementById('cron-create');
    cronCreateBtn?.addEventListener('click', async (e) => {
      e.preventDefault();
      await handleCronCreate({
        createBtn: cronCreateBtn,
        statusEl: document.getElementById('cron-create-status'),
        getSelectedAgentIds: () => Array.from(ctx.getCronSelectedAgentIds() || []),
        setPanelVisible: setCronHostsPanelVisible,
        renderList: () => renderCronHostsList(ctx),
        loadCronjobs: () => loadCronjobs(ctx),
        withBusyButton: ctx.withBusyButton,
      });
    });

    initHostMaintenance(ctx);
  }

  function initHostMaintenance(ctx) {
    const form = document.getElementById('hosts-maintenance-form');
    if (!form) return;
    const actionEl = document.getElementById('cron-from-filter-action');
    const timingEl = document.getElementById('hosts-maintenance-timing');
    const preset = document.getElementById('cron-from-filter-schedule');
    const review = document.getElementById('hosts-maintenance-review');
    const statusEl = document.getElementById('cron-from-filter-status');

    timingEl.addEventListener('change', () => {
      document.getElementById('hosts-maintenance-schedule').hidden = timingEl.value !== 'schedule';
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (review.disabled || form.hasAttribute('aria-busy')) return;
      const ids = ctx.getSelectedInventoryIds();
      if (!ids.length) return;
      const action = actionEl.value;
      const label = actionEl.selectedOptions[0].textContent;
      const scheduled = timingEl.value === 'schedule';
      const schedule = preset.value;
      form.setAttribute('aria-busy', 'true');
      statusEl.textContent = '';
      try {
        if (!await ctx.reviewHostTargets(ids, scheduled ? 'Schedule · ' + label : label)) return;
        if (scheduled) prefillHostMaintenance(ctx, action, schedule, ids);
        else await runHostMaintenance(ctx, action, ids, statusEl);
      } finally {
        form.removeAttribute('aria-busy');
      }
    });
  }

  function prefillHostMaintenance(ctx, action, schedule, ids) {
    document.getElementById('nav-cronjobs')?.click();

    ctx.setCronSelectedAgentIds(new Set(ids));
    const searchEl = document.getElementById('cron-hosts-search');
    if (searchEl) searchEl.value = '';
    setCronHostsPanelVisible(true);
    renderCronHostsList(ctx);

    const actionEl = document.getElementById('cron-action');
    if (actionEl) {
      actionEl.value = action;
      actionEl.dispatchEvent(new Event('change'));
    }

    const nameEl = document.getElementById('cron-name');
    const env = (document.getElementById('label-env')?.value || '').trim();
    const role = (document.getElementById('label-role')?.value || '').trim();
    const search = (document.getElementById('host-search')?.value || '').trim();
    const scopeBits = [env ? `env:${env}` : '', role ? `role:${role}` : '', search ? `q:${search}` : ''].filter(Boolean).join(' ');
    if (nameEl) nameEl.value = `${action} (${scopeBits || 'selected hosts'})`;

    const kindEl = document.getElementById('cron-schedule-kind');
    const runAtEl = document.getElementById('cron-run-at');
    const timeEl = document.getElementById('cron-time');
    const weekdayEl = document.getElementById('cron-weekday');

    if (schedule === 'once-30m') {
      if (kindEl) kindEl.value = 'once';
      const dt = new Date(Date.now() + 30 * 60 * 1000);
      const yyyy = dt.getFullYear();
      const mm = String(dt.getMonth() + 1).padStart(2, '0');
      const dd = String(dt.getDate()).padStart(2, '0');
      const hh = String(dt.getHours()).padStart(2, '0');
      const mi = String(dt.getMinutes()).padStart(2, '0');
      if (runAtEl) runAtEl.value = `${yyyy}-${mm}-${dd}T${hh}:${mi}`;
    } else if (schedule === 'daily-0600') {
      if (kindEl) kindEl.value = 'daily';
      if (timeEl) timeEl.value = '06:00';
    } else {
      if (kindEl) kindEl.value = 'weekly';
      if (weekdayEl) weekdayEl.value = '0'; // Sunday
      if (timeEl) timeEl.value = '02:00';
    }

    kindEl?.dispatchEvent(new Event('change'));
  }

  window.fleetCronjobsUi = {
    loadCronjobs,
    policyActivity,
    decisionLabel, planGroup,
    renderCronHostsList,
    initCronjobsControls,
  };
})();
