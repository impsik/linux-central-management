(function () {
  'use strict';

  // Encode every HTML syntax character for text and quoted attributes, starting with ampersand.
  // nosemgrep: javascript.audit.detect-replaceall-sanitization.detect-replaceall-sanitization
  const esc = (value) => String(value == null ? '' : value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

  async function waitForJobDone(jobId, timeoutMs = 70000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const r = await fetch(`/jobs/${encodeURIComponent(jobId)}`);
      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        throw new Error(err.detail || `Job status failed: HTTP ${r.status}`);
      }
      const data = await r.json();
      const runs = Array.isArray(data.runs) ? data.runs : [];
      if (data.done) {
        const success = runs.filter((run) => run.status === 'success').map((run) => run.agent_id).filter(Boolean);
        const failed = runs.filter((run) => run.status === 'failed').map((run) => run.agent_id).filter(Boolean);
        const firstError = runs.find(run => run.status === 'failed')?.error;
        return { done: true, success, failed, firstError, total: runs.length };
      }
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    return { done: false, success: [], failed: [], total: 0 };
  }

  function initUserManagementControls(ctx) {
    const usernameEl = document.getElementById('user-management-username');
    const exactEl = document.getElementById('user-management-exact');
    const liveEl = document.getElementById('user-management-live');
    const searchBtn = document.getElementById('user-management-search');
    const selectOnlineBtn = document.getElementById('user-management-select-online');
    const selectAllEl = document.getElementById('user-management-select-all');
    const lockBtn = document.getElementById('user-management-lock');
    const unlockBtn = document.getElementById('user-management-unlock');
    const statusEl = document.getElementById('user-management-status');
    const selectionStatus = document.getElementById('user-management-selection-status');
    const bodyEl = document.getElementById('user-management-table-body');
    if (!usernameEl || !bodyEl) return;

    let actionInProgress = false;
    let searchRequest = 0;

    function selectedRows() {
      return Array.from(bodyEl.querySelectorAll('input[data-user-agent-id]:enabled:checked'));
    }

    function setStatus(message, busy = false, detail = 'Account status will refresh automatically.') {
      if (!statusEl) return;
      if (busy) {
        window.showActivity(statusEl, message, detail);
      } else {
        statusEl.classList?.toggle('is-busy', false);
        statusEl.textContent = message;
      }
      statusEl.hidden = !message;
    }

    function updateActionState() {
      const currentPermissions = ctx.getCurrentPermissions();
      const canLockUsers = !!currentPermissions?.can_lock_users;
      const selected = selectedRows();
      const mixed = new Set(selected.map(row => row.dataset.userUsername)).size > 1;
      const selectable = !!bodyEl.querySelector('input[data-user-agent-id]:enabled');
      const reason = !canLockUsers ? 'Admin or operator access required to lock or unlock accounts.'
        : mixed ? 'Select one username at a time.' : '';
      const disabled = actionInProgress || !canLockUsers || !selected.length || mixed;
      if (lockBtn) {
        lockBtn.disabled = disabled;
        lockBtn.title = reason;
      }
      if (unlockBtn) {
        unlockBtn.disabled = disabled;
        unlockBtn.title = reason;
      }
      if (selectOnlineBtn) selectOnlineBtn.disabled = actionInProgress || !selectable;
      if (selectAllEl) selectAllEl.disabled = actionInProgress || !selectable;
      if (selectionStatus) {
        selectionStatus.textContent = reason;
        selectionStatus.hidden = !reason;
      }
    }

    function renderItems(items) {
      const currentItems = Array.isArray(items) ? items : [];
      if (selectAllEl) selectAllEl.checked = false;
      if (!currentItems.length) {
        bodyEl.innerHTML = '<tr><td colspan="8" class="status-muted" style="text-align:center;">No matching cached accounts found. Enable Refresh live and search again if inventory is stale.</td></tr>';
        updateActionState();
        return;
      }
      const currentPermissions = ctx.getCurrentPermissions();
      const canLockUsers = !!currentPermissions?.can_lock_users;
      bodyEl.innerHTML = currentItems.map((it) => {
        const agentId = String(it.agent_id || '');
        const isRoot = String(it.username || '') === 'root';
        const online = !!it.is_online;
        const disabled = (!canLockUsers || isRoot || !online) ? 'disabled' : '';
        const title = !canLockUsers ? 'Admin or operator access required' : isRoot ? 'The root account is protected' : !online ? 'Host offline' : '';
        const osName = `${it.os_id || ''} ${it.os_version || ''}`.trim();
        return `<tr>
          <td><input type="checkbox" data-user-agent-id="${esc(agentId)}" data-user-username="${esc(it.username)}" aria-label="Select ${esc(it.username)} on ${esc(it.hostname || agentId)}" ${disabled} title="${esc(title)}" /></td>
          <td><b>${esc(it.hostname || agentId)}</b><div class="status-muted">${esc(agentId)}${it.ip_address ? ` • ${esc(it.ip_address)}` : ''}${osName ? ` • ${esc(osName)}` : ''}</div></td>
          <td><code>${esc(it.username || '')}</code></td>
          <td><code>${esc(it.shell || '-')}</code><div class="status-muted">${esc(it.home || '-')}</div></td>
          <td><span class="${it.has_sudo ? 'status-warn' : 'status-muted'}">${it.has_sudo ? 'yes' : 'no'}</span></td>
          <td><span class="${it.is_locked ? 'status-error' : 'status-ok'}">${it.is_locked ? 'locked' : 'unlocked'}</span></td>
          <td><span class="${online ? 'status-ok' : 'status-error'}">${online ? 'online' : 'offline'}</span></td>
          <td class="status-muted">${esc(it.last_seen || '')}</td>
        </tr>`;
      }).join('');
      bodyEl.querySelectorAll('input[data-user-agent-id]').forEach((cb) => {
        cb.addEventListener('change', updateActionState);
      });
      updateActionState();
    }

    async function searchUsers(showToastOnManual = false, liveScan = false, scanAgentIds = []) {
      const username = String(usernameEl.value || '').trim();
      if (!username) {
        if (typeof ctx.showToast === 'function') ctx.showToast('Enter username', 'error');
        return;
      }
      const request = ++searchRequest;
      const message = liveScan ? 'Scanning online hosts…' : 'Searching accounts…';
      bodyEl.innerHTML = '';
      updateActionState();
      setStatus(message, true, liveScan
        ? `Checking the current status of accounts matching “${username}”.`
        : `Looking for accounts matching “${username}” in the saved inventory.`);
      try {
        const qs = new URLSearchParams({
          username,
          exact: String(!!exactEl?.checked),
          live_scan: String(!!liveScan),
          limit: '500',
          offset: '0',
        });
        (Array.isArray(scanAgentIds) ? scanAgentIds : []).forEach((aid) => {
          if (aid) qs.append('agent_ids', aid);
        });
        const r = await fetch(`/reports/user-presence?${qs}`);
        if (!r.ok) {
          const err = await r.json().catch(() => ({}));
          throw new Error(err.detail || `HTTP ${r.status}`);
        }
        const data = await r.json();
        if (request !== searchRequest) return;
        renderItems(data.items || []);
        const liveNote = data.live?.scanned_hosts ? `; refreshed ${data.live.scanned_hosts} host(s)` : '';
        setStatus(`${data.total || 0} matching account${Number(data.total || 0) === 1 ? '' : 's'}${liveNote}`);
        if (showToastOnManual && typeof ctx.showToast === 'function') ctx.showToast('User search complete', 'success');
        return !data.live?.failed_hosts?.length;
      } catch (e) {
        if (request !== searchRequest) return;
        console.error('[user management search failed]', e);
        bodyEl.innerHTML = '<tr><td colspan="8" class="status-error" style="text-align:center;">Search failed.</td></tr>';
        setStatus('Search failed');
        if (typeof ctx.showToast === 'function') ctx.showToast(e.message || 'Search failed', 'error');
      }
    }

    async function runUserAction(action) {
      if (actionInProgress || !ctx.getCurrentPermissions()?.can_lock_users) return;
      const selected = selectedRows();
      const username = selected[0]?.dataset.userUsername;
      if (!username || username === 'root' || selected.some(row => row.dataset.userUsername !== username)) return;
      const agentIds = [...new Set(selected.map(row => row.dataset.userAgentId))];
      const label = action === 'lock' ? 'Lock' : 'Unlock';
      if (!confirm(`${label} ${username} on ${agentIds.length} selected host(s)?`)) return;

      const searchControls = [usernameEl, exactEl, liveEl, searchBtn].filter(Boolean);
      actionInProgress = true;
      searchControls.forEach(control => { control.disabled = true; });
      updateActionState();
      setStatus(`${label} job queueing…`, true);
      try {
        const r = await fetch(`/reports/user-presence/${encodeURIComponent(action)}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ username, agent_ids: agentIds }),
        });
        if (!r.ok) {
          const err = await r.json().catch(() => ({}));
          throw new Error(err.detail || `HTTP ${r.status}`);
        }
        const data = await r.json();
        const skipped = Array.isArray(data.skipped_offline) && data.skipped_offline.length ? `; skipped offline: ${data.skipped_offline.join(', ')}` : '';
        setStatus(`${label} queued for ${data.targets?.length || 0} host(s)${skipped}`, true);
        const summary = await waitForJobDone(data.job_id);
        const refreshed = await searchUsers(false, true, Array.isArray(data.targets) ? data.targets : agentIds);
        const result = summary.done
          ? `${label} finished. ${summary.success.length} succeeded, ${summary.failed.length} failed.`
          : `${label} job is still running. Check the host timeline for the result.`;
        setStatus(`${result}${summary.firstError ? ` ${summary.firstError}` : ''}${refreshed ? '' : ' Account status could not be refreshed.'}`);
      } catch (e) {
        console.error('[user management action failed]', e);
        setStatus(`${label} failed. ${e.message || ''}`);
        if (typeof ctx.showToast === 'function') ctx.showToast(e.message || `${label} failed`, 'error');
      } finally {
        actionInProgress = false;
        searchControls.forEach(control => { control.disabled = false; });
        updateActionState();
      }
    }

    searchBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      void searchUsers(true, !!liveEl?.checked);
    });
    usernameEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        void searchUsers(true, !!liveEl?.checked);
      }
    });
    selectOnlineBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      bodyEl.querySelectorAll('input[data-user-agent-id]').forEach((cb) => {
        if (!cb.disabled) cb.checked = true;
      });
      updateActionState();
    });
    selectAllEl?.addEventListener('change', () => {
      const checked = !!selectAllEl.checked;
      bodyEl.querySelectorAll('input[data-user-agent-id]').forEach((cb) => {
        if (!cb.disabled) cb.checked = checked;
      });
      updateActionState();
    });
    lockBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      void runUserAction('lock');
    });
    unlockBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      void runUserAction('unlock');
    });
    updateActionState();
  }

  window.fleetUserManagementUi = {
    initUserManagementControls,
    waitForJobDone,
  };
})();
