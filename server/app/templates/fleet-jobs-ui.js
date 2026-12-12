(function () {
  'use strict';

  function formatSecondsShort(seconds) {
    if (seconds === null || seconds === undefined || seconds === '') return '';
    const total = Math.max(0, Number(seconds) || 0);
    if (total < 60) return `${Math.round(total)}s`;
    const minutes = Math.floor(total / 60);
    if (minutes < 60) return `${minutes}m`;
    const hours = Math.floor(minutes / 60);
    const remMinutes = minutes % 60;
    if (hours < 48) return remMinutes ? `${hours}h ${remMinutes}m` : `${hours}h`;
    const days = Math.floor(hours / 24);
    const remHours = hours % 24;
    return remHours ? `${days}d ${remHours}h` : `${days}d`;
  }

  function renderAgentQueueHealth(ctx, items, total) {
    const el = document.getElementById('queue-agent-health-summary');
    if (!el) return;
    const rows = Array.isArray(items) ? items : [];
    if (!rows.length) {
      el.textContent = 'Agent pressure: clear';
      return;
    }
    const parts = rows.slice(0, 5).map((it) => {
      const name = it.hostname || it.agent_id || 'unknown';
      const notes = [
        `${Number(it.queued || 0)} queued`,
        `${Number(it.running || 0)} running`,
        Number(it.stale_running || 0) ? `${Number(it.stale_running || 0)} stale` : '',
        it.oldest_queued_age_seconds !== null && it.oldest_queued_age_seconds !== undefined ? `oldest ${formatSecondsShort(it.oldest_queued_age_seconds)}` : '',
      ].filter(Boolean);
      return `${name}: ${notes.join(', ')}`;
    });
    const more = Number(total || 0) > rows.length ? ` +${Number(total || 0) - rows.length} more` : '';
    el.textContent = `Agent pressure: ${parts.join(' • ')}${more}`;
  }

  async function loadAgentQueueHealth(ctx) {
    const el = document.getElementById('queue-agent-health-summary');
    if (!el) return;
    el.innerHTML = window.activityNotice('Checking agent workload…', 'Queue details will appear here.');
    try {
      const r = await fetch('/jobs/agent-health?limit=8', { credentials: 'include' });
      if (!r.ok) throw new Error(`agent queue health fetch failed (${r.status})`);
      const d = await r.json();
      renderAgentQueueHealth(ctx, d?.items || [], Number(d?.total || 0));
    } catch (e) {
      el.textContent = e.message || String(e);
    }
  }

  async function loadQueueHealth(ctx, showToastOnManual = false) {
    const tbody = document.getElementById('overview-queue-health');
    const summaryEl = document.getElementById('queue-health-summary');
    const statusEl = document.getElementById('queue-health-status');
    const typeEl = document.getElementById('queue-health-type');
    const agentEl = document.getElementById('queue-health-agent');
    const ownerEl = document.getElementById('queue-health-owner');
    const attentionEl = document.getElementById('queue-health-attention');
    const limitEl = document.getElementById('queue-health-limit');
    const pageEl = document.getElementById('queue-health-page');
    const prevBtn = document.getElementById('queue-health-prev');
    const nextBtn = document.getElementById('queue-health-next');
    if (!tbody) return;
    const status = String(statusEl?.value || '').trim();
    const type = String(typeEl?.value || '').trim();
    const agentId = String(agentEl?.value || '').trim();
    const owner = String(ownerEl?.value || '').trim();
    const attention = String(attentionEl?.value || '').trim();
    const limit = Math.max(1, Math.min(200, Number(limitEl?.value || 50) || 50));
    const offset = Math.max(0, Number(ctx.getOffset?.() || 0));
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (status) qs.set('status', status);
    if (type) qs.set('type', type);
    if (agentId) qs.set('agent_id', agentId);
    if (owner) qs.set('created_by', owner);
    if (attention) qs.set('attention', attention);

    try {
      ctx.setTableState(tbody, 6, 'loading', 'Loading…');
      if (summaryEl) summaryEl.textContent = '';
      const r = await fetch(`/jobs?${qs.toString()}`, { credentials: 'include' });
      if (!r.ok) throw new Error(`queue health fetch failed (${r.status})`);
      const d = await r.json();
      const items = d?.items || [];
      const total = Number(d?.total || 0);
      const shownStart = items.length ? offset + 1 : 0;
      const shownEnd = offset + items.length;
      const counts = { queued: 0, running: 0, failed: 0, success: 0 };
      let staleRunning = 0;
      let retried = 0;
      let oldQueued = 0;
      const isAdmin = ctx.getCurrentPermissions?.()?.role === 'admin';
      for (const it of items) {
        const st = String(it.status || '').toLowerCase();
        if (Object.prototype.hasOwnProperty.call(counts, st)) counts[st] += 1;
        const runs = it.runs || {};
        if (Number(runs.stale_running || 0) > 0) staleRunning += 1;
        if (Number(runs.retry_count_max || 0) > 0) retried += 1;
        if (it?.observability?.is_old_queued) oldQueued += 1;
      }
      if (summaryEl) {
        summaryEl.textContent = `${shownStart}-${shownEnd} of ${total} jobs · queued ${counts.queued} · running ${counts.running} · failed ${counts.failed} · success ${counts.success} · old queued ${oldQueued} · stale ${staleRunning} · retried ${retried}`;
      }
      if (pageEl) pageEl.textContent = `Page ${Math.floor(offset / limit) + 1}`;
      if (prevBtn) prevBtn.disabled = offset <= 0;
      if (nextBtn) nextBtn.disabled = shownEnd >= total;
      if (!items.length) {
        ctx.setTableState(tbody, 6, 'empty', 'No jobs in selected view');
        await loadAgentQueueHealth(ctx);
        return;
      }

      tbody.innerHTML = '';
      for (const it of items) {
        const jobId = it.job_id || it.id;
        const type = String(it.type || 'job');
        const statusText = String(it.status || 'unknown');
        const runs = it.runs || {};
        const runCount = Number(runs.total || runs.count || 0);
        const retryMax = Number(runs.retry_count_max || 0);
        const staleCount = Number(runs.stale_running || 0);
        const failedCount = Number(runs.failed || 0);
        const cancelledCount = Number(runs.cancelled || 0);
        const isCancelledJob = statusText === 'failed' && cancelledCount > 0 && failedCount > 0 && cancelledCount >= failedCount;
        const displayStatus = isCancelledJob ? 'cancelled' : statusText;
        const obs = it.observability || {};
        const ageText = formatSecondsShort(obs.age_seconds);
        const queueNotes = [
          it.created_by ? `by ${it.created_by}` : '',
          ageText ? `age ${ageText}` : '',
          obs.is_old_queued ? `old queued > ${formatSecondsShort(obs.queued_warn_after_seconds)}` : '',
          runs.running ? `${runs.running} running` : '',
          failedCount && !isCancelledJob ? `${failedCount} failed` : '',
          cancelledCount ? `${cancelledCount} cancelled` : '',
          retryMax > 0 ? `retry max ${retryMax}` : '',
          staleCount > 0 ? `${staleCount} stale running` : '',
        ].filter(Boolean);
        const statusClass = displayStatus === 'success' ? 'status-ok' : (displayStatus === 'failed' ? 'status-error' : (displayStatus === 'running' ? 'status-warn' : 'status-muted'));

        const tr = document.createElement('tr');
        if (statusText === 'queued' && obs.is_old_queued && jobId) {
          tr.setAttribute('data-old-queued-job-id', String(jobId));
        }
        if (statusText === 'failed' && jobId) {
          tr.setAttribute('data-failed-job-id', String(jobId));
        }
        const cancelAction = jobId && statusText === 'queued' && (type !== 'cve-auto-patch' || isAdmin)
          ? `<button class="btn" data-job-cancel="${ctx.escapeHtml(String(jobId))}" type="button" style="padding:0.12rem 0.4rem;margin-right:0.35rem;">Cancel</button>`
          : '';
        const requeueAction = jobId && statusText === 'failed' && type !== 'cve-auto-patch'
          ? `<button class="btn" data-job-requeue="${ctx.escapeHtml(String(jobId))}" type="button" style="padding:0.12rem 0.4rem;margin-right:0.35rem;">Requeue</button>`
          : '';
        tr.innerHTML = `
          <td class="status-muted">${ctx.escapeHtml(ctx.formatShortTime(it.created_at))}${ageText ? `<div class="${obs.is_old_queued ? 'status-warn' : 'status-muted'}" style="font-size:0.78rem;margin-top:0.15rem;">age ${ctx.escapeHtml(ageText)}</div>` : ''}</td>
          <td><b>${ctx.escapeHtml(type)}</b><div class="status-muted" style="font-size:0.78rem;">${ctx.escapeHtml(String(jobId || ''))}</div></td>
          <td><span class="${statusClass}">${ctx.escapeHtml(displayStatus)}</span></td>
          <td style="text-align:right;">${ctx.escapeHtml(String(runCount))}</td>
          <td>${ctx.escapeHtml(queueNotes.join(' • ') || 'waiting for agent')}</td>
          <td>${jobId ? `<button class="btn" data-job-detail="${ctx.escapeHtml(String(jobId))}" type="button" style="padding:0.12rem 0.4rem;margin-right:0.35rem;">Details</button>${cancelAction}${requeueAction}<a href="/jobs/${encodeURIComponent(jobId)}/logs.zip" target="_blank" rel="noopener">logs.zip</a>` : '<span class="status-muted">–</span>'}</td>
        `;
        const detailBtn = tr.querySelector('button[data-job-detail]');
        detailBtn?.addEventListener('click', (e) => {
          e.preventDefault();
          const id = detailBtn.getAttribute('data-job-detail') || '';
          if (id) void openJobDetailModal(ctx, id);
        });
        const cancelBtn = tr.querySelector('button[data-job-cancel]');
        cancelBtn?.addEventListener('click', (e) => {
          e.preventDefault();
          const id = cancelBtn.getAttribute('data-job-cancel') || '';
          if (id) void cancelQueuedJob(ctx, id);
        });
        const requeueBtn = tr.querySelector('button[data-job-requeue]');
        requeueBtn?.addEventListener('click', (e) => {
          e.preventDefault();
          const id = requeueBtn.getAttribute('data-job-requeue') || '';
          if (id) void requeueFailedJob(ctx, id);
        });
        tbody.appendChild(tr);
      }
      await loadAgentQueueHealth(ctx);
      if (showToastOnManual) ctx.showToast('Queue health refreshed', 'success');
    } catch (e) {
      ctx.setTableState(tbody, 6, 'error', e.message || String(e));
      if (summaryEl) summaryEl.textContent = 'Queue health unavailable';
      await loadAgentQueueHealth(ctx);
      if (showToastOnManual) ctx.showToast(e.message || String(e), 'error');
    }
  }

  function resetQueueHealthPagination(ctx) {
    ctx.setOffset?.(0);
  }

  function moveQueueHealthPage(ctx, direction) {
    const limitEl = document.getElementById('queue-health-limit');
    const limit = Math.max(1, Math.min(200, Number(limitEl?.value || 50) || 50));
    const offset = Math.max(0, Number(ctx.getOffset?.() || 0) + (direction * limit));
    ctx.setOffset?.(offset);
    return loadQueueHealth(ctx, false);
  }

  function formatJobDetailText(d) {
    const lines = [];
    const runs = Array.isArray(d?.runs) ? d.runs : [];
    const obs = d?.observability || {};
    lines.push(`Job: ${d?.job_id || 'unknown'}`);
    lines.push(`Type: ${d?.type || 'job'}`);
    lines.push(`Created: ${d?.created_at ? new Date(d.created_at).toLocaleString() : 'n/a'}`);
    lines.push(`Done: ${d?.done ? 'yes' : 'no'}`);
    if (obs.age_seconds !== null && obs.age_seconds !== undefined) lines.push(`Age: ${formatSecondsShort(obs.age_seconds)} (${obs.age_seconds}s)`);
    if (obs.queued_warn_after_seconds !== null && obs.queued_warn_after_seconds !== undefined) lines.push(`Queued warning threshold: ${obs.queued_warn_after_seconds}s`);
    lines.push(`Old queued: ${obs.is_old_queued ? 'yes' : 'no'}`);
    lines.push('');
    lines.push('--- selector ---');
    lines.push(JSON.stringify(d?.selector || {}, null, 2));
    lines.push('');
    lines.push('--- payload ---');
    lines.push(JSON.stringify(d?.payload || {}, null, 2));
    if (d?.result) {
      lines.push('');
      lines.push('--- result ---');
      lines.push(JSON.stringify(d.result, null, 2));
    }
    lines.push('');
    lines.push(`--- runs (${runs.length}) ---`);
    for (const r of runs) {
      lines.push('');
      lines.push(`Host: ${r.agent_id || 'unknown'}`);
      lines.push(`Status: ${r.status || 'unknown'}`);
      lines.push(`Started: ${r.started_at ? new Date(r.started_at).toLocaleString() : 'n/a'}`);
      lines.push(`Finished: ${r.finished_at ? new Date(r.finished_at).toLocaleString() : 'n/a'}`);
      if (r.running_seconds !== null && r.running_seconds !== undefined) lines.push(`Running seconds: ${r.running_seconds}`);
      if (r.stale_after_seconds !== null && r.stale_after_seconds !== undefined) lines.push(`Stale threshold: ${r.stale_after_seconds}s`);
      lines.push(`Stale: ${r.is_stale ? 'yes' : 'no'}`);
      lines.push(`Retries: ${Number(r.retry_count || 0)}`);
      if (r.exit_code !== null && r.exit_code !== undefined) lines.push(`Exit: ${r.exit_code}`);
      if (r.error) lines.push(`Error: ${r.error}`);
      const stdoutText = r.stdout || r.stdout_tail;
      if (stdoutText) {
        lines.push('');
        lines.push(r.stdout_tail_truncated ? 'stdout tail (truncated):' : 'stdout:');
        lines.push(String(stdoutText));
      }
      if (r.stderr_tail) {
        lines.push('');
        lines.push(r.stderr_tail_truncated ? 'stderr tail (truncated):' : 'stderr:');
        lines.push(String(r.stderr_tail));
      }
    }
    return lines.join('\n');
  }

  let activeJob = null;
  let jobRefreshTimer = null;

  function renderJobRuns(ctx, session, data) {
    const body = document.getElementById('job-detail-runs');
    const runs = data.runs || [];
    const signature = JSON.stringify(runs.map(({ running_seconds, ...run }) => run));
    if (signature === session.signature) return;
    session.signature = signature;
    body.replaceChildren(...runs.map(run => {
      const row = document.createElement('tr');
      row.dataset.agentId = run.agent_id;
      const name = row.insertCell();
      const title = document.createElement('strong');
      title.textContent = run.hostname || run.agent_id;
      name.append(title);
      if (run.ip_address) {
        const address = document.createElement('div');
        address.className = 'status-muted';
        address.textContent = run.ip_address;
        name.append(address);
      }

      const result = row.insertCell();
      result.dataset.status = run.is_cancelled ? 'cancelled' : run.status;
      const label = { queued: 'Queued', running: 'Running', success: 'Succeeded', failed: 'Failed', cancelled: 'Cancelled' };
      result.textContent = label[result.dataset.status] || 'Unknown';
      result.className = result.dataset.status === 'failed' ? 'status-error'
        : run.status === 'success' ? 'status-ok' : '';

      const details = row.insertCell();
      const detail = [run.error, run.status === 'failed' && !run.error ? run.stderr_tail : ''].filter(Boolean).join(' ');
      const summary = document.createElement('div');
      summary.className = 'job-run-reason';
      summary.textContent = detail || ({
        queued: 'Waiting for the agent', running: 'Agent is processing the job', success: 'Agent completed the job',
      })[run.status] || 'No error message recorded';
      details.append(summary);
      const stamp = run.finished_at || run.started_at;
      if (stamp) {
        const time = document.createElement('time');
        time.dateTime = stamp;
        time.className = 'status-muted';
        time.textContent = (run.finished_at ? 'Finished ' : 'Started ') + new Date(stamp).toLocaleString();
        details.append(time);
      }

      const action = row.insertCell();
      if (run.can_retry ?? (ctx.getCurrentPermissions?.().can_manage_packages && run.status === 'failed' && !run.is_cancelled)) {
        const retry = document.createElement('button');
        retry.type = 'button';
        retry.className = 'btn';
        retry.textContent = 'Retry';
        retry.setAttribute('aria-label', 'Retry on ' + title.textContent);
        retry.addEventListener('click', async () => {
          if (!window.confirm('Retry this job on ' + title.textContent + '?')) return;
          retry.disabled = true;
          try {
            const url = '/jobs/' + encodeURIComponent(data.job_id) + '/requeue?agent_id=' + encodeURIComponent(run.agent_id);
            const response = await fetch(url, {
              method: 'POST', credentials: 'include',
              headers: { 'X-CSRF-Token': ctx.getCookie('fleet_csrf') || '' },
            });
            if (!response.ok) {
              const error = await response.json().catch(() => ({}));
              throw new Error(error.detail || 'Could not retry this job.');
            }
            await loadJobDetails(ctx, session);
            void ctx.loadFleetOverview?.();
          } catch (error) {
            ctx.showToast(error.message || 'Could not retry this job.', 'error');
          } finally {
            retry.disabled = false;
          }
        });
        action.append(retry);
      }
      return row;
    }));
  }

  async function loadJobDetails(ctx, session) {
    if (session !== activeJob) return;
    clearTimeout(jobRefreshTimer);
    const sequence = ++session.sequence;
    const status = document.getElementById('job-detail-status');
    const output = document.getElementById('job-detail-modal-output');
    try {
      const response = await fetch('/jobs/' + encodeURIComponent(session.id), { credentials: 'include', cache: 'no-store' });
      if (!response.ok) {
        throw new Error(response.status === 404 ? 'This job is unavailable.' : 'Could not load job details.');
      }
      const data = await response.json();
      if (session !== activeJob || sequence !== session.sequence) return;
      document.getElementById('job-detail-modal-title').textContent = data.type + ' details';
      if (data.done) {
        status.classList.remove('is-busy');
        status.textContent = 'All visible runs have finished.';
      } else {
        window.showActivity(status, 'Job in progress.', 'Results update automatically.');
      }
      renderJobRuns(ctx, session, data);
      output.value = formatJobDetailText(data);
      if (!data.done) jobRefreshTimer = setTimeout(() => loadJobDetails(ctx, session), 2000);
    } catch (error) {
      if (session !== activeJob || sequence !== session.sequence) return;
      status.classList.remove('is-busy');
      status.textContent = error.message;
    }
  }

  async function openJobDetailModal(ctx, jobId) {
    const modal = document.getElementById('job-detail-modal');
    const status = document.getElementById('job-detail-status');
    if (!modal || !status || !jobId || jobId.length > 128) return;
    clearTimeout(jobRefreshTimer);
    const session = { id: jobId, focus: document.activeElement, sequence: 0 };
    activeJob = session;
    const url = new URL(window.location.href);
    url.searchParams.set('job', jobId);
    window.history.replaceState(null, '', url);
    document.getElementById('job-detail-link').href = url.href;
    document.getElementById('job-detail-modal-title').textContent = 'Job details';
    document.getElementById('job-detail-modal-meta').textContent = jobId;
    document.getElementById('job-detail-modal-output').value = '';
    document.getElementById('job-detail-raw').open = false;
    document.getElementById('job-detail-runs').replaceChildren();
    window.showActivity(status, 'Loading job details…', 'The status of each host will appear below.');
    modal.hidden = false;
    modal.setAttribute('aria-hidden', 'false');
    modal.classList.add('open');
    document.getElementById('job-detail-modal-close').focus();
    await loadJobDetails(ctx, session);
  }

  async function cancelQueuedJob(ctx, jobId) {
    if (!jobId) return;
    const ok = window.confirm(`Cancel queued job ${jobId}? Running hosts will not be stopped.`);
    if (!ok) return;
    try {
      const r = await fetch(`/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-CSRF-Token': (ctx.getCookie('fleet_csrf') || '') },
      });
      if (!r.ok) throw new Error(`cancel failed (${r.status})`);
      const d = await r.json();
      ctx.showToast(`Cancelled ${d?.cancelled_runs || 0} queued run(s)`, 'success');
      await loadQueueHealth(ctx, false);
    } catch (e) {
      ctx.showToast(e.message || String(e), 'error');
    }
  }

  async function requeueFailedJob(ctx, jobId) {
    if (!jobId) return;
    const ok = window.confirm(`Requeue failed job ${jobId}? Only failed hosts will be queued again.`);
    if (!ok) return;
    try {
      const r = await fetch(`/jobs/${encodeURIComponent(jobId)}/requeue`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-CSRF-Token': (ctx.getCookie('fleet_csrf') || '') },
      });
      if (!r.ok) throw new Error(`requeue failed (${r.status})`);
      const d = await r.json();
      ctx.showToast(`Requeued ${d?.requeued_runs || 0} failed run(s)`, 'success');
      await loadQueueHealth(ctx, false);
    } catch (e) {
      ctx.showToast(e.message || String(e), 'error');
    }
  }

  async function cancelVisibleOldQueuedJobs(ctx) {
    const ids = Array.from(document.querySelectorAll('#overview-queue-health tr[data-old-queued-job-id]'))
      .map((row) => row.getAttribute('data-old-queued-job-id') || '')
      .filter(Boolean);
    const uniqueIds = Array.from(new Set(ids));
    if (!uniqueIds.length) {
      ctx.showToast('No old queued jobs visible on this page', 'info');
      return;
    }
    const ok = window.confirm(`Cancel ${uniqueIds.length} visible old queued job(s)? Running hosts will not be stopped.`);
    if (!ok) return;

    let cancelled = 0;
    let failed = 0;
    for (const id of uniqueIds) {
      try {
        const r = await fetch(`/jobs/${encodeURIComponent(id)}/cancel`, {
          method: 'POST',
          credentials: 'include',
          headers: { 'X-CSRF-Token': (ctx.getCookie('fleet_csrf') || '') },
        });
        if (!r.ok) throw new Error(`cancel failed (${r.status})`);
        const d = await r.json();
        cancelled += Number(d?.cancelled_runs || 0);
      } catch {
        failed += 1;
      }
    }
    ctx.showToast(`Cancelled ${cancelled} queued run(s)${failed ? `, ${failed} job(s) failed` : ''}`, failed ? 'error' : 'success');
    await loadQueueHealth(ctx, false);
  }

  async function requeueVisibleFailedJobs(ctx) {
    const ids = Array.from(document.querySelectorAll('#overview-queue-health tr[data-failed-job-id]'))
      .map((row) => row.getAttribute('data-failed-job-id') || '')
      .filter(Boolean);
    const uniqueIds = Array.from(new Set(ids));
    if (!uniqueIds.length) {
      ctx.showToast('No failed jobs visible on this page', 'info');
      return;
    }
    const ok = window.confirm(`Requeue ${uniqueIds.length} visible failed job(s)? Only failed hosts will be queued again.`);
    if (!ok) return;

    let requeued = 0;
    let failed = 0;
    for (const id of uniqueIds) {
      try {
        const r = await fetch(`/jobs/${encodeURIComponent(id)}/requeue`, {
          method: 'POST',
          credentials: 'include',
          headers: { 'X-CSRF-Token': (ctx.getCookie('fleet_csrf') || '') },
        });
        if (!r.ok) throw new Error(`requeue failed (${r.status})`);
        const d = await r.json();
        requeued += Number(d?.requeued_runs || 0);
      } catch {
        failed += 1;
      }
    }
    ctx.showToast(`Requeued ${requeued} failed run(s)${failed ? `, ${failed} job(s) failed` : ''}`, failed ? 'error' : 'success');
    await loadQueueHealth(ctx, false);
  }

  function initJobDetailModalControls(ctx) {
    const modal = document.getElementById('job-detail-modal');
    const closeBtn = document.getElementById('job-detail-modal-close');
    const copyBtn = document.getElementById('job-detail-modal-copy');
    const outEl = document.getElementById('job-detail-modal-output');
    if (!modal || !outEl) return;

    const close = () => {
      modal.classList.remove('open');
      modal.setAttribute('aria-hidden', 'true');
      modal.hidden = true;
      clearTimeout(jobRefreshTimer);
      const focus = activeJob?.focus;
      activeJob = null;
      const url = new URL(window.location.href);
      url.searchParams.delete('job');
      window.history.replaceState(null, '', url);
      focus?.focus();
    };

    closeBtn?.addEventListener('click', (e) => { e.preventDefault(); close(); });
    modal.addEventListener('click', (e) => { if (e.target && e.target.id === 'job-detail-modal') close(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && modal.classList.contains('open')) close(); });

    copyBtn?.addEventListener('click', async (e) => {
      e.preventDefault();
      document.getElementById('job-detail-raw').open = true;
      const ok = await ctx.copyTextWithFallback(outEl.value || '', outEl);
      if (ok) {
        ctx.showToast('Copied', 'success');
      } else {
        ctx.showToast('Copy failed (clipboard blocked). Text selected—press Ctrl/Cmd+C.', 'error', 5000);
      }
    });

    window.openJobDetailModal = (jobId) => openJobDetailModal(ctx, jobId);
  }

  window.fleetJobsUi = {
    loadQueueHealth,
    resetQueueHealthPagination,
    moveQueueHealthPage,
    formatSecondsShort,
    renderAgentQueueHealth,
    loadAgentQueueHealth,
    formatJobDetailText,
    openJobDetailModal,
    cancelQueuedJob,
    requeueFailedJob,
    cancelVisibleOldQueuedJobs,
    requeueVisibleFailedJobs,
    initJobDetailModalControls,
  };
})();
