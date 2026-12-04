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
        dateStyle: 'short', timeStyle: 'medium', timeZone: timezone,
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

  async function loadCronjobs(ctx, showToastOnManual = false) {
    const tbody = document.getElementById('cronjobs-table');
    if (!tbody) return;
    try {
      ctx.setTableState(tbody, 8, 'loading', 'Loading…');
      const r = await fetch('/cronjobs', { credentials: 'include' });
      if (!r.ok) throw new Error(`cronjobs failed (${r.status})`);
      const d = await r.json();
      const cveOption = document.getElementById('cron-cve-option');
      if (cveOption) cveOption.disabled = cveOption.hidden = !d?.can_schedule_cve_patch;
      const items = d?.items || [];
      if (!items.length) {
        ctx.setTableState(tbody, 8, 'empty', 'No cronjobs yet');
        return;
      }
      tbody.innerHTML = '';
      for (const it of items) {
        const tr = document.createElement('tr');
        const when = scheduleLabel(it);
        const owner = String(it.owner_username || '').trim();
        const targets = Array.isArray(it.selector?.agent_ids) ? it.selector.agent_ids.length : '–';
        const status = it.status || '–';
        tr.innerHTML = `
          <td class="status-muted" title="${ctx.escapeHtml(when.utc)}">${ctx.escapeHtml(when.primary)}${when.secondary ? `<div style="font-size:0.78rem;">Local: ${ctx.escapeHtml(when.secondary)}</div>` : ''}</td>
          <td>${ctx.escapeHtml(it.name || '')}</td>
          <td>${owner ? `<code>${ctx.escapeHtml(owner)}</code>` : '<span class="status-muted">—</span>'}</td>
          <td class="status-muted">${ctx.escapeHtml(ctx.formatShortTime(it.created_at))}</td>
          <td>${it.cve ? `Patch <code>${ctx.escapeHtml(it.cve)}</code>` : `<code>${ctx.escapeHtml(it.action || '')}</code>`}</td>
          <td>${ctx.escapeHtml(String(targets))}</td>
          <td>${ctx.escapeHtml(status)}</td>
          <td style="text-align:right;">
            ${(() => {
              const jk = it.latest_run?.job_key || '';
              if (jk && !jk.startsWith('patch-campaign:')) {
                return `<a class="btn" href="/jobs/${encodeURIComponent(jk)}/logs.zip" target="_blank" rel="noopener">Download logs</a>`;
              }
              return '';
            })()}
            ${(it.can_cancel ?? status === 'scheduled') ? ` <button class="btn" data-cancel-id="${ctx.escapeHtml(it.id)}">Cancel</button>` : ''}
            <button class="btn" data-history-id="${ctx.escapeHtml(it.id)}">History</button>
          </td>
        `;
        tbody.appendChild(tr);
      }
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
              failed: 'failed', reboot_required: 'manual reboot required',
            };
            const runLines = runs.length ? runs.map(run => {
              const summary = Object.entries(resultLabels).filter(([key]) => run.targets?.[key])
                .map(([key, label]) => `${run.targets[key]} ${label}`).join(' · ');
              const status = summary || run.status || '–';
              return `<div><b>${ctx.escapeHtml(status)}</b> · ${ctx.escapeHtml(ctx.formatShortTime(run.started_at || run.finished_at))}${run.error ? ` · ${ctx.escapeHtml(run.error)}` : ''}</div>`;
            }).join('') : '<div class="status-muted">No runs yet</div>';
            const auditLines = audit.length ? audit.map(event => `<div><b>${ctx.escapeHtml(event.action || '–')}</b> · ${ctx.escapeHtml(event.actor_username || 'system')} · ${ctx.escapeHtml(ctx.formatShortTime(event.created_at))}${event.ip_address ? ` · ${ctx.escapeHtml(event.ip_address)}` : ''}</div>`).join('') : '<div class="status-muted">No lifecycle audit events (older cronjob)</div>';
            detail.innerHTML = `<td colspan="8"><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem;padding:0.5rem;"><div><b>Runs</b>${runLines}</div><div><b>Audit</b>${auditLines}</div></div></td>`;
            parent.after(detail);
          } catch (err) {
            ctx.showToast(err.message || String(err), 'error');
          } finally {
            btn.disabled = false;
          }
        });
      });
      if (showToastOnManual) ctx.showToast('Cronjobs refreshed', 'success');
    } catch (e) {
      ctx.setTableState(tbody, 8, 'error', e.message || String(e));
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
    if (runAtEl) runAtEl.min = localDatetimeValue(new Date(Date.now() + 60 * 1000));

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
    renderCronHostsList,
    initCronjobsControls,
  };
})();
