(function (w) {
  const distributionNames = { ubuntu: 'Ubuntu', debian: 'Debian', rhel: 'RHEL', rocky: 'Rocky Linux', almalinux: 'AlmaLinux', centos: 'CentOS', fedora: 'Fedora' };

  function distributionKey(host) {
    return String(host.os_id || '').trim().toLowerCase() || 'unknown';
  }

  function rebuildFilterOptions(id, allLabel, values, format = (value) => value) {
    const select = document.getElementById(id);
    if (!select) return '';
    const selected = select.value || '';
    const options = Array.from(new Set([...values, selected].filter(Boolean)))
      .sort((a, b) => format(a).localeCompare(format(b)));
    select.innerHTML = `<option value="">${allLabel}</option>` + options.map((value) =>
      `<option value="${w.escapeHtml(value)}">${w.escapeHtml(format(value))}</option>`).join('');
    select.value = selected;
    return selected;
  }

  function rebuildLabelFilterOptions(ctx) {
    const hosts = ctx.getInventoryHosts?.() || ctx.getAllHosts() || [];
    const labels = (key) => hosts.map((host) => (w.hostLabel(host, key) || '').trim());
    ctx.setLabelEnvFilter?.(rebuildFilterOptions('label-env', 'Any environment', labels('env')));
    ctx.setLabelRoleFilter?.(rebuildFilterOptions('label-role', 'Any role', labels('role')));
    ctx.setLabelOwnerFilter?.(rebuildFilterOptions('label-owner', 'Any owner', labels('owner')));
    rebuildFilterOptions('label-team', 'Any team', labels('team'));
    rebuildFilterOptions('host-distribution', 'All distributions', hosts.map(distributionKey),
      (value) => value === 'unknown' ? 'Unknown distribution' : (Object.hasOwn(distributionNames, value) ? distributionNames[value] : value));
  }

  function applyHostFilters(ctx) {
    const q = w.normalize(ctx.getHostSearchQuery()).trim();
    let filtered = (ctx.getAllHosts() || []).slice();

    const vulnFilteredAgentIds = ctx.getVulnFilteredAgentIds();
    if (vulnFilteredAgentIds) filtered = filtered.filter(h => vulnFilteredAgentIds.has(h.agent_id));

    const labelEnvFilter = ctx.getLabelEnvFilter();
    const labelRoleFilter = ctx.getLabelRoleFilter();
    const labelOwnerFilter = ctx.getLabelOwnerFilter();
    if (labelEnvFilter) filtered = filtered.filter(h => (w.hostLabel(h, 'env') || '') === labelEnvFilter);
    if (labelRoleFilter) filtered = filtered.filter(h => (w.hostLabel(h, 'role') || '') === labelRoleFilter);
    if (labelOwnerFilter) filtered = filtered.filter(h => (w.hostLabel(h, 'owner') || '') === labelOwnerFilter);

    if (q) {
      filtered = filtered.filter(h => {
        const hay = `${h.hostname || ''} ${h.agent_id || ''} ${h.ip_address || ''} ${h.fqdn || ''} ${h.os_id || ''} ${h.os_version || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    ctx.setLastRenderedAgentIds(filtered.map(h => h.agent_id));
    ctx.updateUpgradeControls();
  }

  async function loadHosts(ctx) {
    let controller = null;
    let timeout = null;
    try {
      if (typeof AbortController !== 'undefined') {
        controller = new AbortController();
        timeout = setTimeout(() => controller.abort(), 8000);
      }
      const requestedHost = ctx.getCurrentAgentId?.();
      const response = await fetch('/hosts?online_only=' + !requestedHost, { credentials: 'include', cache: 'no-store', ...(controller ? { signal: controller.signal } : {}) });
      if (!response.ok) {
        if (response.status === 403 && typeof w.loadAuthInfo === 'function') {
          try { await w.loadAuthInfo(); } catch (_) {}
        }
        throw new Error(`hosts failed (${response.status})`);
      }
      const hosts = await response.json();
      const list = Array.isArray(hosts) ? hosts : [];
      ctx.setAllHosts(requestedHost ? list.filter(host => host.is_online) : list);
      const currentAgentId = (typeof ctx.getCurrentAgentId === 'function') ? (ctx.getCurrentAgentId() || '') : '';
      if (requestedHost && currentAgentId === requestedHost) {
        const host = list.find(h => h.agent_id === currentAgentId);
        if (host) ctx.refreshHostReboot?.(host);
        else if (typeof ctx.clearCurrentHostSelection === 'function') ctx.clearCurrentHostSelection();
      }
      rebuildLabelFilterOptions(ctx);

      applyHostFilters(ctx);
    } catch (error) {
      const msg = (error && error.name === 'AbortError') ? 'hosts request timed out' : (error?.message || String(error));
      console.error('[loadHosts failed]', msg);
    } finally {
      if (timeout) clearTimeout(timeout);
    }
  }

  w.phase3HostList = {
    distributionKey,
    rebuildLabelFilterOptions,
    applyHostFilters,
    loadHosts,
  };
})(window);
