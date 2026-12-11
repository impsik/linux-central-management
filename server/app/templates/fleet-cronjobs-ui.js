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

  const cvePolicyLabels = {
    immediate: 'Immediate', scheduled: 'Nightly or maintenance window', excluded: 'Excluded',
    awaiting_fix: 'Waiting for an available fix', review: 'Risk rating needs review',
    awaiting_fresh_metadata: 'Waiting for current package metadata', owner_unavailable: 'Policy owner unavailable',
    outside_apply_scope: 'Host outside apply scope', previously_planned: 'Already planned',
    deferred: 'Waiting for next planning pass', ready: 'Ready', offline: 'Offline', unsupported: 'Unsupported OS',
    discovery_failed: 'Repository check failed', awaiting_repository_scan: 'Waiting for repository scan',
    awaiting_package_metadata: 'Waiting for package metadata', awaiting_advisory_feed: 'Waiting for advisory data',
    awaiting_inventory: 'Waiting for package inventory',
  };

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
          : term ? 'No planned patches match the filter.' : 'No confirmed fixes in the latest dry-run scan.';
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
          <div class="status-muted">${row.decision === 'immediate' ? 'Immediately on confirmation' : 'Scheduled window'}</div></td>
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

  function initCvePolicy(card, ctx) {
    const byId = id => card.querySelector('#cve-policy-' + id);
    const renderPreview = initCveCronPreview(ctx);
    const feedback = byId('feedback');
    const mode = byId('mode');
    const help = byId('mode-help');
    const activeModeNote = byId('active-mode');
    const hostList = byId('hosts');
    const form = byId('form');
    let revision;
    let generatedAt;
    let scannerEnabled = false;
    let savedMode;
    let pendingScan;
    let reportSignature;
    let saving = false;
    let reportRequest;
    const updateHelp = () => {
      help.textContent = {
        'dry-run': 'Plans patches for all supported hosts except exclusions. Only package metadata is refreshed.',
        apply: 'Tick Allow patching for each host to update automatically. Checks affected services and flags required reboots.',
        disabled: 'Pauses policy scans and cancels pending automatic patch jobs.',
      }[mode.value];
      activeModeNote.hidden = mode.value === savedMode;
      if (!activeModeNote.hidden) {
        const label = Array.from(mode.options).find(option => option.value === savedMode).textContent;
        activeModeNote.textContent = `${label} is still active. Save policy to switch modes.`;
      }
    };
    const updateHostCount = () => {
      const approved = hostList.querySelectorAll('[name="apply_agent_ids"]:checked').length;
      const excluded = hostList.querySelectorAll('[name="excluded_agent_ids"]:checked').length;
      byId('host-count').textContent = `${approved} approved for Apply mode · ${excluded} excluded`;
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
      updateHostCount();
    };
    hostList.addEventListener('change', event => {
      const choice = event.target;
      const row = choice.closest('.cve-policy-host-row');
      if (choice.checked) {
        row.querySelectorAll('input[type="checkbox"]').forEach(input => {
          if (input !== choice) input.checked = false;
        });
      }
      updateHostCount();
    });
    const request = async (path = '', options = {}) => {
      const response = await fetch('/cve-patch-policy' + path, { credentials: 'include', ...options });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Policy request failed (${response.status})`);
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
      const counts = Object.entries(report.counts || {}).map(([key, count]) => `${count} ${label(key).toLowerCase()}`);
      const rows = (report.findings || []).slice(0, 25);
      const issues = (report.hosts || []).filter(host => host.state !== 'ready');
      const waiting = issues.some(host => host.state.startsWith('awaiting_'));
      const reboots = report.reboot_required || [];
      const recent = report.recent_runs || [];
      root.innerHTML = `
        <p>${report.generated_at ? `Last scan ${esc(formatInTimezone(report.generated_at, timezone))} ${esc(timezone)}` : 'Waiting for the first policy scan'}
          ${counts.length ? ` · ${esc(counts.join(' · '))}` : report.generated_at && !waiting ? ' · No confirmed matching CVEs' : ''}
          ${waiting ? ' · Waiting for host scan results' : ''}</p>
        ${reboots.length ? `<p><b>${reboots.length} hosts need a manual reboot</b> · ${esc(reboots.map(host => host.hostname).join(', '))}</p>` : ''}
        ${issues.length ? `<details id="cve-policy-coverage"><summary>Host coverage (${issues.length} need attention)</summary><ul>${issues.map(host =>
          `<li>${esc(host.hostname)} · ${esc(label(host.state))}${host.detail ? ` · ${esc(host.detail)}` : ''}</li>`).join('')}</ul></details>` : ''}
        ${rows.length ? `<div style="overflow:auto;margin-top:0.75rem;">
          <table class="process-table">
            <caption>Latest decisions · showing ${rows.length} of ${esc(String(report.total))}</caption>
            <thead><tr><th>CVE</th><th>Host</th><th>Risk</th><th>Packages</th><th>Decision</th><th>Planned time</th></tr></thead>
            <tbody>${rows.map(row => `<tr>
              <td><code>${esc(row.cve)}</code></td><td>${esc(hostnames.get(row.agent_id) || row.agent_id)}</td>
              <td>${esc(String(row.vendor_severity || (row.severity ?? 'Unrated')))}</td>
              <td>${esc((row.packages || []).join(', '))}</td><td>${esc(label(row.decision))}</td>
              <td>${esc(formatInTimezone(row.run_at, timezone))}</td>
            </tr>`).join('')}</tbody>
          </table>
        </div>` : ''}
        ${recent.length ? `<details id="cve-policy-recent" style="margin-top:0.75rem;"><summary>Recent patch results (${recent.length})</summary><ul>${recent.map(run =>
          `<li>${esc(run.cve)} · ${esc(hostnames.get(run.agent_id) || run.agent_id)} · ${esc(run.result?.outcome || run.status)}
            · <a href="/jobs/${encodeURIComponent(run.job_id)}/logs.zip">Logs</a>
            ${run.result?.reboot_check?.reboot_required ? ' · manual reboot required' : ''}
            ${run.result?.manual_services?.length ? ` · check ${esc(run.result.manual_services.join(', '))}` : ''}</li>`).join('')}</ul></details>` : ''}
      `;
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
        revision = config.revision;
        mode.value = config.mode;
        byId('threshold').value = config.immediate_score;
        byId('time').value = config.night_time;
        byId('zone').value = config.timezone;
        byId('excluded-cves').value = config.excluded_cves.join('\n');
        renderHostChoices(data.hosts, config);
        updateHelp();
      }
      byId('fields').disabled = saving;
      byId('scan').disabled = !scannerEnabled || savedMode === 'disabled';
      if (!scannerEnabled) feedback.textContent = 'Policy scanning is disabled by the server configuration.';
      renderReport(data.report, data.hosts, config.timezone);
      renderPreview(data.report, data.hosts, config);
      if (pendingScan && generatedAt && generatedAt !== pendingScan.previous) {
        feedback.textContent = 'Scan report updated.';
        pendingScan = null;
      }
    };
    const load = () => {
      if (!reportRequest) {
        reportRequest = request().then(update).finally(() => { reportRequest = null; });
      }
      return reportRequest;
    };
    const showError = err => { feedback.textContent = err.message; };
    mode.addEventListener('change', updateHelp);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (saving) return;
      const choices = new FormData(form);
      const body = {
        revision, mode: mode.value, immediate_score: Number(byId('threshold').value),
        night_time: byId('time').value, timezone: byId('zone').value.trim(),
        apply_agent_ids: choices.getAll('apply_agent_ids'), excluded_agent_ids: choices.getAll('excluded_agent_ids'),
        excluded_cves: byId('excluded-cves').value.trim().split(/\s+/).filter(Boolean),
      };
      if (body.mode === 'apply' && !body.apply_agent_ids.length) {
        feedback.textContent = 'Tick Allow patching for at least one host before saving Apply mode.';
        return;
      }
      try {
        saving = true;
        byId('fields').disabled = true;
        const data = await request('', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        const awaitingScan = data.scanner_enabled && data.config.mode !== 'disabled' && !data.report.generated_at;
        pendingScan = awaitingScan ? { previous: undefined } : null;
        feedback.textContent = awaitingScan ? 'Policy saved. Waiting for the first scan.' : 'Policy saved.';
        update(data);
        void loadCronjobs(ctx, false, true);
      } catch (err) {
        showError(err);
      } finally {
        saving = false;
        byId('fields').disabled = false;
      }
    });
    byId('refresh').addEventListener('click', () => load().catch(showError));
    byId('scan').addEventListener('click', async () => {
      try {
        const previous = generatedAt;
        await request('/scan', { method: 'POST' });
        pendingScan = { previous };
        feedback.textContent = 'Scan queued. The report updates as hosts return results.';
        await load();
      } catch (err) {
        showError(err);
      }
    });
    load().catch(showError);
    setInterval(() => {
      if (document.hidden || !card.closest('#cronjobs-tab')?.classList.contains('active') || card.hidden) return;
      if (scannerEnabled && savedMode !== 'disabled') void loadCronjobs(ctx, false, true);
    }, 5000);
    return () => load().catch(showError);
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
    if (item.action !== 'cve-auto-patch') return '';
    const counts = item.target_status_counts || {};
    const [queued, running, success, failed, warnings] = [
      'queued', 'running', 'success', 'failed', 'applied_with_warnings',
    ].map(key => Number(counts[key]) || 0);
    const finished = success + warnings + failed;
    const total = queued + running + finished;
    if (!total) return '';
    const status = running ? 'Running' : queued ? 'Queued' : failed ? 'Finished with failures'
      : warnings ? 'Installed with warnings' : 'Finished';
    const prefix = item.status === 'scheduled' && !running && !queued ? 'Scheduled · Last run: ' : '';
    const label = [
      prefix + status, `${finished}/${total} hosts finished`, warnings && `${warnings} with warnings`,
      failed && `${failed} failed`,
    ].filter(Boolean).join(' · ');
    const outcome = running || queued ? 'active' : failed ? 'failed' : warnings ? 'warning' : 'success';
    return `<div class="cron-target-progress" data-outcome="${outcome}">
      <span>${label}</span>
      <div class="job-progress-track"><progress aria-label="CVE patch host progress" aria-valuetext="${label}" max="${total}" value="${finished}"></progress></div>
    </div>`;
  }

  async function refreshCronjobs(ctx, showToastOnManual, background) {
    const tbody = document.getElementById('cronjobs-table');
    if (!tbody) return;
    try {
      const r = await fetch('/cronjobs', { credentials: 'include' });
      if (!r.ok) throw new Error(`cronjobs failed (${r.status})`);
      const d = await r.json();
      const cveOption = document.getElementById('cron-cve-option');
      if (cveOption) cveOption.disabled = cveOption.hidden = !d?.can_schedule_cve_patch;
      const policyCard = document.getElementById('cve-policy-card');
      const preview = document.getElementById('cve-cron-preview');
      if (preview && !d?.can_schedule_cve_patch) preview.hidden = true;
      if (policyCard) {
        policyCard.hidden = !d?.can_schedule_cve_patch;
        if (!policyCard.hidden) {
          if (policyCard.reloadPolicy) void policyCard.reloadPolicy();
          else policyCard.reloadPolicy = initCvePolicy(policyCard, ctx);
        }
      }
      const items = d?.items || [];
      const signature = JSON.stringify(items);
      if (signature === tbody.dataset.cronSignature) {
        if (showToastOnManual) ctx.showToast('Cronjobs refreshed', 'success');
        return;
      }
      tbody.dataset.cronSignature = signature;
      if (!items.length) {
        ctx.setTableState(tbody, 8, 'empty', 'No cronjobs yet');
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
        const targets = Array.isArray(it.selector?.agent_ids) ? it.selector.agent_ids.length : '–';
        const status = it.status || '–';
        tr.innerHTML = `
          <td class="status-muted" title="${ctx.escapeHtml(when.utc)}">${ctx.escapeHtml(when.primary)}${when.secondary ? `<div style="font-size:0.78rem;">Local: ${ctx.escapeHtml(when.secondary)}</div>` : ''}</td>
          <td>${ctx.escapeHtml(it.name || '')}</td>
          <td>${owner ? `<code>${ctx.escapeHtml(owner)}</code>` : '<span class="status-muted">—</span>'}</td>
          <td class="status-muted">${ctx.escapeHtml(ctx.formatShortTime(it.created_at))}</td>
          <td>${it.cve ? `Patch <code>${ctx.escapeHtml(it.cve)}</code>` : `<code>${ctx.escapeHtml(it.action || '')}</code>`}</td>
          <td>${ctx.escapeHtml(String(targets))}</td>
          <td>${cronTargetProgress(it) || ctx.escapeHtml(status)}</td>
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
        if (historyRows.has(it.id)) tbody.appendChild(historyRows.get(it.id));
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
      if (showToastOnManual) ctx.showToast('Cronjobs refreshed', 'success');
    } catch (e) {
      if (!background || tbody.dataset.cronSignature === undefined) {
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
