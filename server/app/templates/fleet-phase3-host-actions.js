(function (w) {
  function initHostActionControls(ctx) {
    const api = ctx || {};
    document.getElementById('app-title')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showServerInfo === 'function') api.showServerInfo();
    });
    document.getElementById('host-action-terminal')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showTerminal === 'function') api.showTerminal();
    });
    document.getElementById('host-action-users')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showUsers === 'function') api.showUsers();
    });
    document.getElementById('host-action-services')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showServices === 'function') api.showServices();
    });
    document.getElementById('host-action-firewall')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showFirewall === 'function') api.showFirewall();
    });
    document.getElementById('host-action-packages')?.addEventListener('click', function (e) {
      e.preventDefault();
      if (typeof api.showPackages === 'function') api.showPackages();
    });
  }

  function collectEnvEntriesFromDom() {
    const out = {};
    document.querySelectorAll('[data-host-meta-env-row="1"]').forEach((row) => {
      const k = (row.querySelector('[data-host-meta-env-key="1"]')?.value || '').trim();
      const v = (row.querySelector('[data-host-meta-env-val="1"]')?.value || '').trim();
      if (!k) return;
      out[k] = v;
    });
    return out;
  }

  function appendEnvRow(key, val) {
    const list = document.getElementById('host-meta-env-list');
    if (!list) return;
    const row = document.createElement('div');
    row.setAttribute('data-host-meta-env-row', '1');
    row.innerHTML = `
      <input data-host-meta-env-key="1" class="host-search" type="text" aria-label="Variable name" maxlength="128" placeholder="NAME" value="${w.escapeHtml(String(key || ''))}" />
      <input data-host-meta-env-val="1" class="host-search" type="text" aria-label="Variable value" maxlength="2048" placeholder="Value" value="${w.escapeHtml(String(val || ''))}" />
      <button class="btn" data-host-meta-env-del="1" type="button" aria-label="Remove variable">×</button>
    `;
    row.querySelector('[data-host-meta-env-del="1"]')?.addEventListener('click', (e) => {
      e.preventDefault();
      row.remove();
    });
    list.appendChild(row);
    return row;
  }

  function renderHostAssignments(host) {
    const target = document.getElementById('server-info-labels');
    if (!target) return;

    const labels = host?.labels || {};
    const values = [
      ['Team', labels.team || 'Unassigned'],
      ['Owner', labels.owner || 'Unassigned'],
      ['Server role', labels.role || 'Unspecified'],
    ];
    const environment = labels.env || labels.env_vars?.env;
    if (environment) values.push(['Environment', environment]);
    target.innerHTML = values.map(([label, value]) =>
      `<div><dt>${label}</dt><dd>${w.escapeHtml(String(value))}</dd></div>`
    ).join('');
  }

  function renderHostOverview(host) {
    const status = document.getElementById('host-overview-status');
    status.textContent = host.is_online ? 'Online' : 'Offline';
    status.dataset.online = String(Boolean(host.is_online));
    document.getElementById('host-overview-ip').textContent = host.ip_address || host.fqdn || 'No IP reported';
    document.getElementById('host-overview-os').textContent = [host.os_id, host.os_version].filter(Boolean).join(' ') || 'Unknown';
    document.getElementById('host-overview-version').textContent = host.agent_version || 'Unknown';
    document.getElementById('host-overview-agent-id').textContent = host.agent_id;
    renderHostAssignments(host);
    renderHostReboot(host);
  }

  function renderHostReboot(host) {
    const state = document.getElementById('host-overview-reboot');
    const checked = document.getElementById('host-overview-reboot-checked');
    if (!host || !state || !checked) return;
    const labels = { required: 'Required', not_required: 'Not required', unknown: 'Unknown' };
    state.dataset.state = labels[host.reboot_state] ? host.reboot_state : 'unknown';
    state.textContent = labels[state.dataset.state];
    state.classList.toggle('status-warn', state.dataset.state === 'required');
    checked.dateTime = host.reboot_checked_at || '';
    checked.textContent = host.reboot_checked_at
      ? '· Checked ' + new Date(host.reboot_checked_at).toLocaleString() : '· Check time unavailable';
  }

  function populateDiskCleanupPanel(host) {
    const statusEl = document.getElementById('disk-cleanup-status');
    const outputEl = document.getElementById('disk-cleanup-output');
    if (statusEl) {
      const online = host?.is_online ? 'Ready' : 'Agent offline';
      statusEl.textContent = online;
    }
    if (outputEl) {
      outputEl.style.display = 'none';
      outputEl.textContent = '';
    }
  }

  function terminalAccessPolicy(host) {
    const labels = (host && typeof host.labels === 'object' && host.labels) ? host.labels : {};
    const raw = String(labels.terminal_access || 'all').trim().toLowerCase();
    const value = raw === 'disabled' ? 'none' : (raw || 'all');
    if (value === 'admin') {
      return {
        value,
        label: 'Terminal: admins only',
        title: 'Host label terminal_access=admin allows admins only.',
        operatorBlocked: true,
      };
    }
    if (value === 'none') {
      return {
        value,
        label: 'Terminal: restricted',
        title: 'Host label terminal_access=none blocks operator console access.',
        operatorBlocked: true,
      };
    }
    return {
      value: 'all',
      label: 'Terminal: admins + operators allowed',
      title: 'Default terminal policy: admins and operators can open console.',
      operatorBlocked: false,
    };
  }

  function terminalAccessState(host, permissions) {
    const policy = terminalAccessPolicy(host);
    const role = String((permissions && permissions.role) || '').toLowerCase();
    if (permissions?.terminal_configured === false) {
      return { ...policy, blocked: true, label: 'Terminal: unavailable on Master',
        reason: 'Console is not configured on the Master. Enable Console with install.sh --advanced.' };
    }
    if (permissions?.can_use_terminal === false) {
      return { ...policy, blocked: true, label: 'Terminal: not allowed',
        reason: 'Your account does not have Console permission.' };
    }
    if (role === 'operator' && policy.operatorBlocked) {
      return { ...policy, blocked: true,
        label: policy.value === 'none' ? 'Terminal: restricted' : 'Terminal: admins only', reason: policy.title };
    }
    return { ...policy, blocked: false, label: 'Terminal: allowed', reason: '' };
  }

  function updateTerminalAccessIndicator(host, permissions) {
    const access = terminalAccessState(host, permissions);
    const badge = document.getElementById('host-terminal-policy');
    const button = document.getElementById('host-action-terminal');
    if (badge) {
      badge.textContent = access.label;
      badge.title = access.reason || access.title;
    }
    if (button) {
      button.disabled = access.blocked;
      button.title = access.reason;
      button.setAttribute('aria-disabled', access.blocked ? 'true' : 'false');
    }
    return access;
  }

  function formatDiskCleanupResult(data) {
    const lines = [];
    const dryRun = !!data?.dry_run;
    lines.push((dryRun ? 'Dry run' : 'Cleanup complete') + ': estimated reclaimable ' + (data?.total_reclaimable_human || '0B'));
    const actions = Array.isArray(data?.actions) ? data.actions : [];
    actions.forEach((item) => {
      const label = item?.label || item?.key || 'action';
      const status = item?.status || 'unknown';
      const reclaim = item?.reclaimable_human ? ' · ' + item.reclaimable_human : '';
      const detail = item?.detail ? ' · ' + item.detail : '';
      lines.push('- ' + label + ': ' + status + reclaim + detail);
    });
    if (data?.note) lines.push('', data.note);
    return lines.join('\n');
  }

  function initDiskCleanupControls(ctx) {
    const api = ctx || {};
    const dryBtn = document.getElementById('disk-cleanup-dry-run');
    const applyBtn = document.getElementById('disk-cleanup-apply');
    const statusEl = document.getElementById('disk-cleanup-status');
    const outputEl = document.getElementById('disk-cleanup-output');

    async function runCleanup(dryRun) {
      const agentId = (typeof api.getCurrentAgentId === 'function') ? api.getCurrentAgentId() : null;
      if (!agentId) return;
      if (!dryRun && !confirm('Run safe disk cleanup on this host now?')) return;

      const buttons = [dryBtn, applyBtn].filter(Boolean);
      try {
        buttons.forEach((btn) => { btn.disabled = true; });
        w.showActivity(statusEl, dryRun ? 'Checking cleanup…' : 'Running cleanup…',
          dryRun ? 'Estimating how much space can be freed.' : 'The cleanup summary will appear below.');
        if (outputEl) {
          outputEl.style.display = 'block';
          outputEl.textContent = '';
        }
        const r = await fetch(`/hosts/${encodeURIComponent(agentId)}/disk-cleanup?wait=true`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'content-type': 'application/json',
            'X-CSRF-Token': (typeof w.getCookie === 'function' ? (w.getCookie('fleet_csrf') || '') : ''),
          },
          body: JSON.stringify({ dry_run: !!dryRun }),
        });
        const raw = await r.text();
        let data = null; try { data = raw ? JSON.parse(raw) : null; } catch {}
        if (!r.ok) throw new Error((data && (data.detail || data.error)) || raw || `Cleanup failed (${r.status})`);
        if (outputEl) outputEl.textContent = formatDiskCleanupResult(data || {});
        if (statusEl) statusEl.textContent = dryRun ? 'Dry run complete.' : 'Cleanup complete.';
        if (typeof w.showToast === 'function') w.showToast(dryRun ? 'Disk cleanup dry run complete' : 'Disk cleanup complete', 'success');
      } catch (err) {
        const msg = err?.message || String(err);
        if (statusEl) statusEl.textContent = msg;
        if (outputEl) {
          outputEl.style.display = 'block';
          outputEl.textContent = msg;
        }
        if (typeof w.showToast === 'function') w.showToast(msg, 'error');
      } finally {
        statusEl?.classList?.remove('is-busy');
        buttons.forEach((btn) => { btn.disabled = false; });
      }
    }

    dryBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      runCleanup(true);
    });
    applyBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      runCleanup(false);
    });
  }

  function normalizeHostMetadataPayload(input) {
    const src = input || {};
    const envIn = (src.env && typeof src.env === 'object') ? src.env : {};
    const env = {};
    Object.keys(envIn).forEach((k) => {
      const key = String(k || '').trim();
      if (!key) return;
      env[key] = String(envIn[k] || '').trim();
    });
    return {
      hostname: String(src.hostname || '').trim(),
      role: String(src.role || '').trim(),
      team: String(src.team || '').trim(),
      owner: String(src.owner || '').trim(),
      env,
    };
  }

  function canManageHostAssignments(api) {
    const perms = (api && typeof api.getCurrentPermissions === 'function') ? (api.getCurrentPermissions() || {}) : {};
    return String(perms.role || '').toLowerCase() === 'admin' || !!perms.can_manage_users;
  }

  function initHostMetadataEditor(ctx) {
    const dialog = document.getElementById('host-meta-dialog');
    if (!dialog) return;
    const form = document.getElementById('host-meta-form');
    const name = document.getElementById('host-meta-name');
    const role = document.getElementById('host-meta-role');
    const team = document.getElementById('host-meta-team');
    const owner = document.getElementById('host-meta-owner');
    const search = document.getElementById('host-meta-owner-search');
    const ownerStatus = document.getElementById('host-meta-owner-status');
    const status = document.getElementById('host-meta-status');
    const save = document.getElementById('host-meta-save');
    const cancel = document.getElementById('host-meta-cancel');
    const body = dialog.querySelector('.host-meta-body');
    let currentHost;
    let original;
    let activeUsers = [];

    function updateOwnerChoices(selected) {
      const query = search.value.trim().toLowerCase();
      const matching = activeUsers.filter(username => username.toLowerCase().includes(query));
      const choices = matching.map(username => new Option(username, username));
      if (selected && !matching.includes(selected)) {
        const caption = activeUsers.includes(selected) ? selected : `${selected} (current assignment)`;
        choices.unshift(new Option(caption, selected));
      }
      owner.replaceChildren(new Option('Unassigned', ''), ...choices);
      owner.value = selected;
      return matching.length;
    }

    search.addEventListener('input', () => {
      const matches = updateOwnerChoices(owner.value);
      ownerStatus.textContent = search.value.trim() && !matches ? 'No matching active users.' : '';
    });
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !event.isComposing) {
        event.preventDefault();
        owner.focus();
      }
    });

    document.getElementById('host-meta-edit').addEventListener('click', async () => {
      const selected = ctx.getCurrentHost();
      if (!selected || dialog.open) return;
      const host = { ...selected };
      currentHost = host;
      const labels = host.labels || {};
      original = normalizeHostMetadataPayload({ ...labels, hostname: host.hostname, env: labels.env_vars });
      name.value = host.hostname || host.agent_id;
      role.value = labels.role || '';
      team.value = labels.team || '';
      search.value = '';
      search.disabled = true;
      activeUsers = [];
      updateOwnerChoices(original.owner);
      const canManage = canManageHostAssignments(ctx);
      for (const control of [name, team, owner]) control.disabled = !canManage;
      if (canManage) ownerStatus.innerHTML = w.activityNotice('Loading active users…', 'Available owners will appear in the list.');
      else ownerStatus.textContent = 'An administrator can change the display name, team and owner.';
      const envList = document.getElementById('host-meta-env-list');
      envList.replaceChildren();
      Object.entries(labels.env_vars || {}).forEach(([key, value]) => appendEnvRow(key, value));
      document.getElementById('host-meta-advanced').open = false;
      document.getElementById('host-meta-context').textContent = host.hostname || host.agent_id;
      status.textContent = '';
      dialog.showModal();
      (canManage ? name : role).focus();
      if (!canManage) return;

      try {
        const response = await fetch('/auth/admin/users');
        if (!response.ok) throw new Error('Unable to load active users.');
        const data = await response.json();
        if (!dialog.open || currentHost !== host) return;
        activeUsers = data.items.filter(user => user.active && user.username).map(user => user.username)
          .sort((a, b) => a.localeCompare(b));
        search.disabled = false;
        updateOwnerChoices(owner.value);
        ownerStatus.textContent = '';
      } catch (_) {
        if (dialog.open && currentHost === host) ownerStatus.textContent = 'Unable to load active users.';
      }
    });

    const addVariable = document.getElementById('host-meta-env-add');
    addVariable.addEventListener('click', () => {
      appendEnvRow('', '')?.querySelector('[data-host-meta-env-key]')?.focus();
    });
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('cancel', (event) => {
      if (save.disabled) event.preventDefault();
    });
    dialog.addEventListener('close', () => {
      if (!dialog.open) currentHost = null;
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!currentHost || save.disabled) return;
      const agentId = currentHost.agent_id;
      const payload = normalizeHostMetadataPayload({
        hostname: name.value,
        role: role.value,
        team: team.value,
        owner: owner.value,
        env: collectEnvEntriesFromDom(),
      });
      if (!canManageHostAssignments(ctx)) {
        delete payload.hostname;
        delete payload.team;
        delete payload.owner;
      }
      for (const field of ['hostname', 'role', 'team', 'owner']) {
        if (payload[field] === original[field]) delete payload[field];
      }
      if (JSON.stringify(payload.env) === JSON.stringify(original.env)) delete payload.env;
      if (!Object.keys(payload).length) {
        dialog.close();
        return;
      }

      try {
        save.disabled = true;
        cancel.disabled = true;
        body.inert = true;
        status.textContent = 'Saving…';
        const r = await fetch(`/hosts/${encodeURIComponent(agentId)}/metadata`, {
          method: 'PATCH',
          credentials: 'include',
          headers: {
            'content-type': 'application/json',
            'X-CSRF-Token': (typeof w.getCookie === 'function' ? (w.getCookie('fleet_csrf') || '') : ''),
          },
          body: JSON.stringify(payload),
        });
        const raw = await r.text();
        let d = null; try { d = raw ? JSON.parse(raw) : null; } catch {}
        if (!r.ok) throw new Error((d && (d.detail || d.error)) || raw || `Save failed (${r.status})`);

        ctx.onMetadataSaved(d?.host || null);
        dialog.close();
        w.showToast('Host metadata updated', 'success');
      } catch (err) {
        status.textContent = err?.message || String(err);
      } finally {
        save.disabled = false;
        cancel.disabled = false;
        body.inert = false;
      }
    });

    document.getElementById('host-overview-copy-id').addEventListener('click', async () => {
      const id = document.getElementById('host-overview-agent-id').textContent;
      const copied = await ctx.copyTextWithFallback(id);
      if (copied) w.showToast('Agent ID copied', 'success');
      else w.showToast('Could not copy agent ID', 'error');
    });
  }

  function initCommonModalDismissHandlers(ctx) {
    const api = ctx || {};
    const getCurrentMetricsAgentId = typeof api.getCurrentMetricsAgentId === 'function' ? api.getCurrentMetricsAgentId : function () { return null; };

    document.getElementById('disk-card')?.addEventListener('click', function (e) {
      e.preventDefault();
      const aid = getCurrentMetricsAgentId();
      if (!aid) return;
      if (typeof api.openDiskModal === 'function') api.openDiskModal(aid);
    });
    document.getElementById('disk-modal-close')?.addEventListener('click', function (e) { e.preventDefault(); if (typeof api.closeDiskModal === 'function') api.closeDiskModal(); });
    document.getElementById('disk-modal')?.addEventListener('click', function (e) { if (e.target && e.target.id === 'disk-modal' && typeof api.closeDiskModal === 'function') api.closeDiskModal(); });

    document.getElementById('service-modal-close')?.addEventListener('click', function (e) { e.preventDefault(); if (typeof api.closeServiceModal === 'function') api.closeServiceModal(); });
    document.getElementById('service-modal')?.addEventListener('click', function (e) { if (e.target && e.target.id === 'service-modal' && typeof api.closeServiceModal === 'function') api.closeServiceModal(); });

    document.getElementById('user-modal-close')?.addEventListener('click', function (e) { e.preventDefault(); if (typeof api.closeUserModal === 'function') api.closeUserModal(); });
    document.getElementById('user-modal')?.addEventListener('click', function (e) { if (e.target && e.target.id === 'user-modal' && typeof api.closeUserModal === 'function') api.closeUserModal(); });
  }

  w.phase3HostActions = {
    initHostActionControls: initHostActionControls,
    normalizeHostMetadataPayload: normalizeHostMetadataPayload,
    initHostMetadataEditor: initHostMetadataEditor,
    renderHostAssignments: renderHostAssignments,
    renderHostOverview: renderHostOverview,
    renderHostReboot: renderHostReboot,
    populateDiskCleanupPanel: populateDiskCleanupPanel,
    terminalAccessPolicy: terminalAccessPolicy,
    terminalAccessState: terminalAccessState,
    updateTerminalAccessIndicator: updateTerminalAccessIndicator,
    initDiskCleanupControls: initDiskCleanupControls,
    initCommonModalDismissHandlers: initCommonModalDismissHandlers,
  };
})(window);
