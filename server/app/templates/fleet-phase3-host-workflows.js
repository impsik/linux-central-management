(function (w) {
  const pendingFirewallHosts = new Set();
  async function loadUsers(ctx, agentId) {
    const usersList = document.getElementById('users-list');
    usersList.innerHTML = w.activityNotice('Loading accounts…', 'User details and access settings will appear here.');

    try {
      const response = await fetch(`/hosts/${agentId}/users`);
      if (!response.ok) {
        let errorMsg = response.statusText;
        try {
          const errorData = await response.json();
          errorMsg = errorData.detail || errorData.message || response.statusText;
        } catch {
          errorMsg = response.statusText;
        }
        throw new Error(`Failed to load users: ${errorMsg}`);
      }
      const data = await response.json();

      if (!data.users || data.users.length === 0) {
        usersList.innerHTML = '<div class="empty-state">No users found</div>';
        return;
      }

      usersList.innerHTML = data.users.map(user => {
        const isNew = !!user.is_new;
        const canLockUsers = !!ctx.getCurrentPermissions()?.can_lock_users;
        const isRoot = user.username === 'root';
        const disabledReason = !canLockUsers
          ? 'Admin or operator access required'
          : isRoot
            ? 'The root account is protected'
            : '';
        return `
          <div class="user-card ${isNew ? 'new-user' : ''}" data-username="${w.escapeHtml(user.username)}">
            <div class="user-info">
              <div class="user-name"><a href="#" class="user-name-link" data-username="${w.escapeHtml(user.username)}">${w.escapeHtml(user.username)}</a>${isNew ? '<span class="new-user-badge">NEW</span>' : ''}</div>
              <div class="user-details">
                UID: ${w.escapeHtml(user.uid)} | GID: ${w.escapeHtml(user.gid)} | Shell: ${w.escapeHtml(user.shell || 'N/A')}${user.home ? ` | Home: ${w.escapeHtml(user.home)}` : ''}
              </div>
              <div class="user-badges">
                <span class="sudo-badge ${user.has_sudo ? 'yes' : 'no'}">
                  ${user.has_sudo ? '✓ Has Sudo' : '✗ No Sudo'}
                </span>
                ${user.is_locked ? '<span class="sudo-badge no">Locked</span>' : ''}
              </div>
            </div>
            <div class="service-actions">
              <button class="btn ${user.is_locked ? 'btn-success' : 'btn-warning'}"
                data-user-action="${user.is_locked ? 'unlock' : 'lock'}"
                data-username="${w.escapeHtml(user.username)}"
                ${(isRoot || !canLockUsers) ? `disabled title="${disabledReason}"` : ''}>
                ${user.is_locked ? 'Unlock' : 'Lock'}
              </button>
            </div>
          </div>
        `;
      }).join('');

      usersList.querySelectorAll('a.user-name-link').forEach(a => {
        a.addEventListener('click', (e) => {
          e.preventDefault();
          const username = a.getAttribute('data-username') || '';
          if (!username) return;
          w.openUserModal(agentId, username);
        });
      });

      usersList.querySelectorAll('button[data-user-action][data-username]').forEach(btn => {
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          const action = btn.getAttribute('data-user-action') || '';
          const username = btn.getAttribute('data-username') || '';
          if (!action || !username) return;
          controlUser(ctx, ctx.getCurrentAgentId(), username, action);
        });
      });
    } catch (error) {
      console.error('Error loading users:', error);
      usersList.innerHTML = `<div class="error">Error loading users: ${w.escapeHtml(error.message)}</div>`;
    }
  }

  const serviceViews = new WeakMap();
  const serviceNameOrder = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });

  function sortServices(servicesList, view) {
    if (!view.loaded || !view.sort) return;
    const mode = view.sort.value;
    const preferred = mode === 'enabled-first' ? 'enabled' : mode === 'disabled-first' ? 'disabled' : null;
    const rank = card => {
      const state = card.getAttribute('data-service-autostart');
      return state === preferred ? 0 : state === 'other' ? 2 : 1;
    };
    const cards = Array.from(servicesList.querySelectorAll('.service-card[data-service-search]'));
    cards.sort((a, b) => {
      const stateOrder = preferred ? rank(a) - rank(b) : 0;
      const nameOrder = serviceNameOrder.compare(a.getAttribute('data-service-name') || '', b.getAttribute('data-service-name') || '');
      return stateOrder || (mode === 'name-desc' ? -nameOrder : nameOrder);
    });
    // Move existing nodes so service details and action listeners stay intact.
    cards.forEach(card => servicesList.appendChild(card));
  }

  function isCurrentServicesHost(ctx, agentId) {
    return typeof ctx.getCurrentAgentId !== 'function' || ctx.getCurrentAgentId() === agentId;
  }

  function filterServices(servicesList, view) {
    const query = (view.search?.value || '').trim().toLowerCase();
    if (view.clear) view.clear.disabled = !view.search?.value;
    if (!view.loaded) return;
    const cards = servicesList.querySelectorAll('.service-card[data-service-search]');
    let visible = 0;
    cards.forEach(card => {
      const matches = (card.getAttribute('data-service-search') || '').includes(query);
      card.hidden = !matches;
      // The existing .service-card display:flex rule overrides the browser's
      // default hidden styling, so set its display explicitly as well.
      card.style.display = matches ? '' : 'none';
      if (matches) visible++;
    });
    if (view.status) {
      view.status.textContent = cards.length && !visible
        ? `No services match your search. Showing 0 of ${cards.length} services.`
        : `Showing ${visible} of ${cards.length} services.`;
    }
  }

  function getServicesView(servicesList) {
    let view = serviceViews.get(servicesList);
    if (!view) {
      view = {
        agentId: null,
        requestId: 0,
        loaded: false,
        search: document.getElementById('services-search'),
        clear: document.getElementById('services-search-clear'),
        sort: document.getElementById('services-sort'),
        status: document.getElementById('services-search-status'),
      };
      view.search?.addEventListener('input', () => filterServices(servicesList, view));
      view.sort?.addEventListener('change', () => sortServices(servicesList, view));
      view.clear?.addEventListener('click', () => {
        if (!view.search) return;
        view.search.value = '';
        filterServices(servicesList, view);
        view.search.focus();
      });
      serviceViews.set(servicesList, view);
    }
    return view;
  }

  async function loadServices(ctx, agentId) {
    const servicesList = document.getElementById('services-list');
    if (!servicesList || !isCurrentServicesHost(ctx, agentId)) return;
    const view = getServicesView(servicesList);
    if (view.agentId !== agentId && view.search) view.search.value = '';
    view.agentId = agentId;
    view.loaded = false;
    const requestId = ++view.requestId;
    const isCurrentRequest = () => requestId === view.requestId && isCurrentServicesHost(ctx, agentId);
    filterServices(servicesList, view);
    if (view.status) view.status.textContent = '';
    servicesList.innerHTML = w.activityNotice('Loading services…', 'Checking service status and startup settings on this host.');

    try {
      const response = await fetch(`/hosts/${agentId}/services`);
      if (!response.ok) {
        let errorMsg = response.statusText;
        try {
          const errorData = await response.json();
          errorMsg = errorData.detail || errorData.message || response.statusText;
        } catch {
          errorMsg = response.statusText;
        }
        throw new Error(`Failed to load services: ${errorMsg}`);
      }
      const data = await response.json();
      if (!isCurrentRequest()) return;
      view.loaded = true;

      if (!data.services || data.services.length === 0) {
        servicesList.innerHTML = '<div class="empty-state">No services found</div>';
        filterServices(servicesList, view);
        return;
      }

      servicesList.innerHTML = data.services.map(service => {
        const statusClass = service.status === 'active' ? 'active' : service.status === 'failed' ? 'failed' : 'inactive';
        const autostart = w.describeServiceAutostart(service);
        const sortState = autostart.enabled ? 'enabled' : (!autostart.state || autostart.state === 'disabled') ? 'disabled' : 'other';
        const toggleAction = autostart.enabled ? 'disable' : 'enable';
        const canToggle = autostart.enabled ? autostart.canDisable : autostart.canEnable;
        const enabledBadge = `<span class="sudo-badge ${autostart.enabled ? 'yes' : 'no'}" style="margin-left: 0.5rem;" title="${w.escapeHtml(autostart.reason)}">Autostart: ${w.escapeHtml(autostart.label)}</span>`;
        return `
            <div class="service-card" data-service-name="${w.escapeHtml(service.name)}" data-service-autostart="${sortState}" data-service-search="${w.escapeHtml(`${service.name || ''} ${service.description || ''}`.toLowerCase())}">
              <div class="service-info">
                <div class="service-name"><a href="#" class="service-name-link" data-service="${w.escapeHtml(service.name)}" style="text-decoration:underline;">${w.escapeHtml(service.name)}</a></div>
                <div class="service-details">
                  <span class="service-status ${statusClass}">${w.escapeHtml(service.status)}</span>
                  ${enabledBadge}
                  ${w.escapeHtml(service.description || '')}
                </div>
              </div>
              <div class="service-actions">
                <button class="btn btn-success" data-service-action="start" data-service-name="${w.escapeHtml(service.name)}"
                  ${service.status === 'active' ? 'disabled' : ''}>Start</button>
                <button class="btn btn-warning" data-service-action="restart" data-service-name="${w.escapeHtml(service.name)}">Restart</button>
                <button class="btn btn-danger" data-service-action="stop" data-service-name="${w.escapeHtml(service.name)}"
                  ${service.status !== 'active' ? 'disabled' : ''}>Stop</button>
                <button class="btn ${autostart.enabled ? 'btn-danger' : 'btn-success'}" data-service-action="${toggleAction}" data-service-name="${w.escapeHtml(service.name)}" ${canToggle ? '' : 'disabled'} title="${w.escapeHtml(autostart.reason)}">
                  ${autostart.enabled ? 'Disable' : 'Enable'}
                </button>
              </div>
            </div>
          `;
      }).join('');
      sortServices(servicesList, view);
      filterServices(servicesList, view);

      servicesList.querySelectorAll('a.service-name-link').forEach(a => {
        a.addEventListener('click', (e) => {
          e.preventDefault();
          const name = a.getAttribute('data-service') || '';
          if (!name) return;
          w.openServiceModal(agentId, name);
        });
      });

      servicesList.querySelectorAll('button[data-service-action][data-service-name]').forEach(btn => {
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          const action = btn.getAttribute('data-service-action') || '';
          const serviceName = btn.getAttribute('data-service-name') || '';
          if (btn.disabled || !action || !serviceName) return;
          controlService(ctx, agentId, serviceName, action);
        });
      });
    } catch (error) {
      if (!isCurrentRequest()) return;
      console.error('Error loading services:', error);
      view.loaded = false;
      if (view.status) view.status.textContent = 'Services could not be loaded.';
      servicesList.innerHTML = `<div class="error">Error loading services: ${w.escapeHtml(error.message)}</div>`;
    }
  }

  function formatFirewallRule(rule) {
    const parts = [];
    if (rule.service) parts.push(`service ${rule.service}`);
    if (rule.port) parts.push(`${rule.port}${rule.protocol ? '/' + rule.protocol : ''}`);
    if (rule.action) parts.push(String(rule.action).toUpperCase());
    if (rule.source) parts.push(`from ${rule.source}`);
    return parts.length ? parts.join(' ') : (rule.raw || '-');
  }

  async function loadFirewall(ctx, agentId) {
    const list = document.getElementById('firewall-list');
    if (!list) return;
    list.dataset.agentId = agentId;
    list.innerHTML = w.activityNotice('Loading firewall rules…', 'Checking the current firewall configuration on this host.');

    try {
      const response = await fetch(`/hosts/${agentId}/firewall`);
      if (!response.ok) {
        let errorMsg = response.statusText;
        try {
          const errorData = await response.json();
          errorMsg = errorData.detail || errorData.message || response.statusText;
        } catch {
          errorMsg = response.statusText;
        }
        throw new Error(`Failed to load firewall rules: ${errorMsg}`);
      }
      const data = await response.json();
      const rules = Array.isArray(data.rules) ? data.rules : [];
      const backend = data.backend || 'unknown';
      const status = data.status || 'unknown';
      const zone = data.zone ? ` • zone ${w.escapeHtml(data.zone)}` : '';
      const canManage = !!ctx.getCurrentPermissions()?.can_manage_services;
      const summary = `<div class="admin-note" style="margin-bottom:0.75rem;">Backend: <b>${w.escapeHtml(backend)}</b> • Status: <b>${w.escapeHtml(status)}</b>${zone}${data.notice ? `<br>${w.escapeHtml(data.notice)}` : ''}</div>`;
      if (!rules.length) {
        list.innerHTML = summary + '<div class="empty-state">No firewall rules reported</div>';
        return;
      }

      list.innerHTML = summary + rules.map((rule, ruleIndex) => {
        const text = w.escapeHtml(formatFirewallRule(rule));
        const title = canManage && rule.edit ? w.fleetFirewallManagementUi.editButton(agentId, rule, ruleIndex, text) : text;
        return `
          <div class="service-card">
            <div class="service-info">
              <div class="service-name">${title}</div>
              <div class="service-details">${w.escapeHtml(rule.raw || '')}</div>
            </div>
            <div class="service-actions">
              <button class="btn btn-danger" data-firewall-delete="${ruleIndex}" ${(!rule.raw || !canManage) ? 'disabled' : ''}>Remove rule</button>
            </div>
          </div>
        `;
      }).join('');

      list.querySelectorAll('button[data-edit-rule]').forEach((btn) => {
        btn.addEventListener('click', () => {
          if (pendingFirewallHosts.has(agentId) || !ctx.getCurrentPermissions()?.can_manage_services) return;
          const rule = rules[Number(btn.dataset.editRule)];
          if (rule?.edit) w.fleetFirewallManagementUi.openRuleEditor({ ...data, agent_id: agentId }, rule, () => list.dataset.agentId === agentId && loadFirewall(ctx, agentId));
        });
      });
      list.querySelectorAll('button[data-firewall-delete]').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          const rule = rules[Number(btn.getAttribute('data-firewall-delete'))];
          if (!rule?.raw || !confirm(`Remove this rule from ${agentId}?\n\n${rule.raw}\n\nOther rules will be kept.`)) return;
          void controlFirewall(ctx, agentId, { action: 'delete-rules', rules: [{ backend, id: rule.id || '', raw: rule.raw, zone: rule.zone || data.zone || '' }] });
        });
      });
    } catch (error) {
      console.error('Error loading firewall:', error);
      list.innerHTML = `<div class="error">Error loading firewall rules: ${w.escapeHtml(error.message)}</div>`;
    }
  }

  function readHostFirewallPayload(action) {
    const profileMode = document.getElementById('host-firewall-rule-type')?.value === 'service';
    const port = profileMode ? 0 : Number(document.getElementById('host-firewall-port')?.value || '0');
    const protocol = document.getElementById('host-firewall-protocol')?.value || 'tcp';
    const source = (document.getElementById('host-firewall-source')?.value || '').trim();
    const service = profileMode ? (document.getElementById('host-firewall-service')?.value || '').trim() : '';
    return { action, port, protocol, source, service };
  }

  async function controlFirewall(ctx, agentId, payload) {
    if (!ctx.getCurrentPermissions()?.can_manage_services) {
      w.showToast('Service management permission required to manage firewall rules.', 'error');
      return;
    }
    if (pendingFirewallHosts.has(agentId)) return;
    const statusEl = document.getElementById('host-firewall-status');
    if (!payload.rules && !payload.service && (!Number.isInteger(payload.port) || payload.port < 1 || payload.port > 65535)) {
      w.showToast('Enter a valid port or service', 'error');
      return;
    }
    pendingFirewallHosts.add(agentId);
    try {
      if (statusEl) statusEl.textContent = `${payload.action} rule queued…`;
      const response = await fetch(`/reports/firewall-rules/${payload.action}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload.rules ? { agent_ids: [agentId], rules_by_agent: { [agentId]: payload.rules } } : { ...payload, agent_ids: [agentId] }),
      });
      if (!response.ok) {
        let errorMsg = `Failed to ${payload.action} firewall rule`;
        try {
          const error = await response.json();
          errorMsg = error.detail || error.message || errorMsg;
        } catch {
          errorMsg = response.statusText || errorMsg;
        }
        throw new Error(errorMsg);
      }
      const queued = await response.json();
      const summary = await w.fleetFirewallManagementUi.waitForJobDone(queued.job_id, 70000, (id, trial) => {
        w.fleetFirewallManagementUi.showFirewallTrial({ agent_id: id }, trial, () => {
          const list = document.getElementById('firewall-list');
          if (list?.dataset.agentId === id) return loadFirewall(ctx, id);
        });
      });
      if (!summary.done) throw new Error(`Job ${queued.job_id} still running; check its result before retrying`);
      if (summary.failed.length) throw new Error(summary.failureDetails.map((item) => item.message).join('; '));
      if (!summary.success.includes(agentId)) throw new Error('The agent has not confirmed this change; scan again before retrying');
      const message = summary.successDetails?.find((item) => item.agentId === agentId)?.message || 'Firewall rule updated';
      if (statusEl) statusEl.textContent = message;
      w.showToast(message, 'success');
      await loadFirewall(ctx, agentId);
    } catch (error) {
      console.error('Error controlling firewall:', error);
      if (statusEl) statusEl.textContent = error.message || 'Firewall action failed';
      w.showToast(error.message || 'Firewall action failed', 'error');
    } finally {
      pendingFirewallHosts.delete(agentId);
    }
  }

  function initHostFirewallControls(ctx) {
    const ruleType = document.getElementById('host-firewall-rule-type');
    const setRuleType = () => {
      const profile = ruleType?.value === 'service';
      for (const id of ['host-firewall-port', 'host-firewall-protocol']) {
        const input = document.getElementById(id); if (input) input.disabled = profile;
      }
      const service = document.getElementById('host-firewall-service'); if (service) service.disabled = !profile;
    };
    ruleType?.addEventListener('change', setRuleType);
    setRuleType();
    document.getElementById('host-firewall-refresh')?.addEventListener('click', (e) => {
      e.preventDefault();
      const aid = ctx.getCurrentAgentId ? ctx.getCurrentAgentId() : null;
      if (aid) void loadFirewall(ctx, aid);
    });
    ['allow', 'deny'].forEach((action) => {
      document.getElementById(`host-firewall-${action}`)?.addEventListener('click', (e) => {
        e.preventDefault();
        const aid = ctx.getCurrentAgentId ? ctx.getCurrentAgentId() : null;
        if (!aid) return;
        void controlFirewall(ctx, aid, readHostFirewallPayload(action));
      });
    });
  }

  async function waitForServicesToStabilize(ctx, agentId, targetServiceName = null) {
    const maxWaitTime = 120000;
    const pollInterval = 3000;
    const startTime = Date.now();
    let pollCount = 0;
    let lastStatus = null;

    while (Date.now() - startTime < maxWaitTime) {
      pollCount++;
      try {
        const response = await fetch(`/hosts/${agentId}/services`);
        if (!response.ok) throw new Error(`Failed to fetch services: ${response.statusText}`);

        const data = await response.json();
        const services = data.services || [];

        if (targetServiceName) {
          const targetService = services.find(s => s.name === targetServiceName);
          if (targetService) {
            const currentStatus = targetService.status;
            lastStatus = currentStatus;
            if (currentStatus === 'active' || currentStatus === 'failed') {
              await loadServices(ctx, agentId);
              return;
            }
            if (currentStatus === 'activating' || currentStatus === 'deactivating' || currentStatus === 'inactive') {
              await new Promise(resolve => setTimeout(resolve, pollInterval));
              continue;
            }
          }
        }

        const hasActivating = services.some(s => s.status === 'activating' || s.status === 'deactivating');
        if (!hasActivating) {
          await loadServices(ctx, agentId);
          return;
        }
      } catch (error) {
        console.error('Error checking services status during polling:', error);
      }
      await new Promise(resolve => setTimeout(resolve, pollInterval));
    }

    await loadServices(ctx, agentId);
  }

  async function controlService(ctx, agentId, serviceName, action) {
    const targetCard = document.querySelector(`.service-card[data-service-name="${serviceName}"]`);
    if (targetCard) {
      const buttons = targetCard.querySelectorAll('.btn');
      buttons.forEach(btn => {
        btn.dataset.previouslyDisabled = String(btn.disabled);
        btn.disabled = true;
        btn.style.opacity = '0.6';
        btn.style.cursor = 'wait';
      });
      const statusBadge = targetCard.querySelector('.service-status');
      if (statusBadge) {
        const actionText = action === 'start' ? 'Starting' : action === 'stop' ? 'Stopping' : action === 'restart' ? 'Restarting' : action === 'enable' ? 'Enabling' : action === 'disable' ? 'Disabling' : action;
        statusBadge.textContent = actionText + '...';
        statusBadge.className = 'service-status';
      }
    }

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 40000);

      const response = await fetch(`/hosts/${agentId}/services/${encodeURIComponent(serviceName)}/${action}`, {
        method: 'POST',
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        let errorMsg = `Failed to ${action} service`;
        try {
          const error = await response.json();
          errorMsg = error.detail || error.message || errorMsg;
        } catch {
          errorMsg = response.statusText || errorMsg;
        }
        throw new Error(errorMsg);
      }

      await response.json();
      const actionLabel = action === 'start' ? 'Started' : action === 'stop' ? 'Stopped' : action === 'restart' ? 'Restarted' : action === 'enable' ? 'Enabled' : action === 'disable' ? 'Disabled' : action;
      w.showToast(`${actionLabel} ${serviceName}`, 'success');
      await new Promise(resolve => setTimeout(resolve, 1000));
      await loadServices(ctx, agentId);
    } catch (error) {
      console.error('Error controlling service:', error);
      if (targetCard) {
        const buttons = targetCard.querySelectorAll('.btn');
        buttons.forEach(btn => {
          btn.disabled = btn.dataset.previouslyDisabled === 'true';
          btn.style.opacity = '1';
          btn.style.cursor = 'pointer';
        });
      }
      let errorMsg = error.message;
      if (error.name === 'AbortError') {
        errorMsg = 'Operation timed out. The service may still be processing. Refreshing status...';
      }
      w.showToast(errorMsg, 'error');
      await waitForServicesToStabilize(ctx, agentId, serviceName);
    }
  }

  async function controlUser(ctx, agentId, username, action) {
    if (!ctx.getCurrentPermissions()?.can_lock_users) {
      w.showToast('Admin or operator access required to lock or unlock users.', 'error');
      return;
    }
    const targetCard = document.querySelector(`.user-card[data-username="${username}"]`);
    if (targetCard) {
      const button = targetCard.querySelector('.btn');
      if (button) {
        button.disabled = true;
        button.style.opacity = '0.6';
        button.style.cursor = 'wait';
        button.textContent = action === 'lock' ? 'Locking...' : 'Unlocking...';
      }
    }

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 20000);

      const response = await fetch(`/hosts/${agentId}/users/${encodeURIComponent(username)}/${action}`, {
        method: 'POST',
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        let errorMsg = `Failed to ${action} user`;
        try {
          const error = await response.json();
          errorMsg = error.detail || error.message || errorMsg;
        } catch {
          errorMsg = response.statusText || errorMsg;
        }
        throw new Error(errorMsg);
      }

      const result = await response.json();
      const note = action === 'unlock' && result.password_login_disabled
        ? '. Password login remains disabled.' : '';
      w.showToast(`${action === 'lock' ? 'Locked' : 'Unlocked'} ${username}${note}`, 'success');
      await new Promise(resolve => setTimeout(resolve, 500));
      await loadUsers(ctx, agentId);
    } catch (error) {
      console.error('Error controlling user:', error);
      if (targetCard) {
        const button = targetCard.querySelector('.btn');
        if (button) {
          button.disabled = false;
          button.style.opacity = '1';
          button.style.cursor = 'pointer';
          button.textContent = 'Loading...';
        }
      }
      let errorMsg = error.message;
      if (error.name === 'AbortError') {
        errorMsg = 'Operation timed out. The user status may still be updating. Refreshing...';
      }
      w.showToast(errorMsg, 'error');
      await loadUsers(ctx, agentId);
    }
  }

  w.phase3HostWorkflows = {
    loadUsers,
    loadServices,
    loadFirewall,
    initHostFirewallControls,
    waitForServicesToStabilize,
    controlService,
    controlFirewall,
    controlUser,
  };
})(window);
