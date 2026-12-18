(function (w) {
  function buildInteractivePackageCommand(manager, action, packages) {
    if (!Array.isArray(packages) || !packages.length ||
        packages.some(name => typeof name !== 'string' || !/^[a-z0-9]/i.test(name) || /[^a-z0-9+._:~-]/i.test(name))) {
      throw new Error('Select valid package names.');
    }
    if (!['upgrade', 'reinstall', 'remove'].includes(action)) throw new Error('Unsupported package action.');
    const args = packages.map(name => "'" + name + "'").join(' ');
    if (manager === 'dpkg') {
      const apt = { upgrade: 'install --only-upgrade', reinstall: 'install --reinstall', remove: 'remove' };
      return 'sudo apt-get ' + apt[action] + ' -- ' + args;
    }
    if (manager === 'rpm') {
      // Resolve the RPM frontend on the actual terminal host.
      return "sh -c 'for manager in dnf dnf5 yum; do if command -v \"$manager\" >/dev/null 2>&1; then exec sudo \"$manager\" " +
        action + " -- \"$@\"; fi; done; echo \"DNF or YUM is required\" >&2; exit 127' fleet-packages " + args;
    }
    throw new Error('The host package manager is unknown. Refresh package inventory and try again.');
  }

  let packageListRequest = 0;
  let packageInfoRequest = 0;
  let inventory = null;
  let openDetails = null;
  let selectedArch = '';
  const packageOperations = new Map();

  function getState(ctx) {
    return (ctx && typeof ctx.getState === 'function') ? ctx.getState() : {};
  }

  function setState(ctx, patch) {
    if (!ctx || typeof ctx.setState !== 'function') return;
    ctx.setState(patch || {});
  }

  function isPackageNavigationKey(event) {
    return !event.defaultPrevented && !event.isComposing &&
      !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;
  }

  function focusPackage(list, card) {
    const previous = list.querySelector('.package-card[tabindex="0"]');
    if (previous && previous !== card) previous.tabIndex = -1;
    card.tabIndex = 0;
    card.focus();
  }

  function focusedPackage(list) {
    const active = document.activeElement;
    return active?.matches('.package-card') && list.contains(active) ? active : null;
  }

  function isPackagesOpen(ctx, agentId) {
    return getState(ctx).currentAgentId === agentId &&
      document.getElementById('packages-tab')?.classList.contains('active');
  }

  function showPackageProgress(agentId) {
    const root = document.getElementById('host-package-progress');
    if (root) w.renderJobProgress(root, packageOperations.get(agentId));
  }

  function packageOperationActive(agentId) {
    return packageOperations.get(agentId)?.outcome === 'active';
  }

  async function runPackageOperation(ctx, agentId, title, action) {
    if (packageOperationActive(agentId)) return;
    const operation = { title, status: 'Submitting job…', outcome: 'active' };
    packageOperations.set(agentId, operation);
    function update(patch) {
      Object.assign(operation, patch);
      if (isPackagesOpen(ctx, agentId)) showPackageProgress(agentId);
    }
    async function waitForJob(jobId, timeout, failureMessage) {
      if (!jobId) throw new Error('The server did not return a job ID.');
      update({ jobId, status: 'Waiting for the agent…' });
      let job;
      try {
        job = await w.pollJob(jobId, null, timeout, data => {
          const run = data.runs?.find(entry => entry.agent_id === agentId);
          if (run?.status === 'running') update({ status: 'Running on the host…' });
        });
      } catch {
        update({ outcome: 'unavailable', status: 'Tracking stopped. This job may still be running.' });
        return false;
      }
      const run = job?.runs?.find(entry => entry.agent_id === agentId);
      if (run?.status !== 'success') {
        throw new Error(run?.is_cancelled ? 'The job was cancelled.' : run?.error || run?.stderr_tail || failureMessage);
      }
      return true;
    }

    update({});
    w.__updatePkgActionControls?.();
    try {
      const status = await action(waitForJob, update);
      if (status) update({ status, outcome: 'success' });
    } catch (error) {
      update({ status: error.message || String(error), outcome: 'failed' });
    } finally {
      if (isPackagesOpen(ctx, agentId)) w.__updatePkgActionControls?.();
    }
  }

  async function queuePackageRefresh(agentId, path) {
    const response = await fetch(`/hosts/${encodeURIComponent(agentId)}/packages/${path}`, { method: 'POST' });
    if (!response.ok) throw new Error(response.statusText || `HTTP ${response.status}`);
    const result = await response.json();
    return result.job_id;
  }

  async function refreshPackageData(agentId, path, timeout) {
    const jobId = await queuePackageRefresh(agentId, path);
    if (!jobId) return false;
    const job = await w.pollJob(jobId, null, timeout);
    return job.runs?.some(run => run.agent_id === agentId && run.status === 'success') || false;
  }

  function initPackagesSearch(ctx) {
    const el = document.getElementById('packages-search');
    const checkBtn = document.getElementById('packages-check-updates');
    const refreshBtn = document.getElementById('packages-refresh-inventory');
    const clearBtn = document.getElementById('packages-search-clear');
    const updateFilterEl = document.getElementById('packages-update-filter');
    const cvesOnlyEl = document.getElementById('packages-cves-only');
    const cveSeverityEl = document.getElementById('packages-cve-severity');
    const cveSeverityFilter = document.getElementById('packages-cve-severity-filter');
    const sortEl = document.getElementById('packages-sort');
    const selectVisibleEl = document.getElementById('select-visible-packages');
    const interactiveEl = document.getElementById('pkg-interactive-terminal');
    const upgradeBtn = document.getElementById('pkg-upgrade-selected');
    const reinstallBtn = document.getElementById('pkg-reinstall-selected');
    const autoremoveBtn = document.getElementById('packages-autoremove');
    const statusEl = document.getElementById('pkg-actions-status');
    if (!el) return;
    initAutoremove(ctx);

    const packagesTab = document.getElementById('packages-tab');
    const packageList = document.getElementById('packages-list');
    const packageInfo = document.getElementById('package-info');
    function closePackageInfo() {
      setState(ctx, { currentPackageName: null });
      hidePackageInfo();
      document.querySelectorAll('.package-card.active').forEach(card => card.classList.remove('active'));
      el.focus({ preventScroll: true });
    }

    document.getElementById('package-info-close')?.addEventListener('click', closePackageInfo);
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing) return;
      if (!packagesTab?.classList.contains('active') || !packageInfo || packageInfo.hidden) return;
      if (document.querySelector('.modal-overlay.open, dialog[open]')) return;

      event.preventDefault();
      closePackageInfo();
    }, true);

    el.addEventListener('keydown', (event) => {
      if (!isPackageNavigationKey(event) || (event.key !== 'ArrowDown' && event.key !== 'ArrowUp')) return;
      const cards = packageList?.querySelectorAll('.package-card');
      if (!cards?.length) return;
      event.preventDefault();
      focusPackage(packageList, event.key === 'ArrowDown' ? cards[0] : cards[cards.length - 1]);
    });

    packageList?.addEventListener('keydown', (event) => {
      if (!isPackageNavigationKey(event) || !event.target.matches('.package-card')) return;
      const card = event.target;
      if (event.key === 'Enter') {
        event.preventDefault();
        if (!event.repeat) void selectPackage(ctx, card.dataset.pkg, card.dataset.arch);
      } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const next = event.key === 'ArrowDown' ? card.nextElementSibling : card.previousElementSibling;
        if (next) focusPackage(packageList, next);
      }
    });

    function syncClearVisibility() {
      if (clearBtn) clearBtn.style.display = el.value ? 'inline-flex' : 'none';
    }

    function upgradeTargets(st) {
      if (inventory?.agentId !== st.currentAgentId) return [];
      return [...new Set(inventory.pkgs.filter(p => st.selectedPackages?.has(p.name) &&
        p.update_available && (!st.packagesCvesOnly || p.cve_upgrade_available)).map(p => p.name))];
    }

    function updatePkgActionControls() {
      const st = getState(ctx);
      const totalSelected = (st.selectedPackages instanceof Set) ? st.selectedPackages.size : 0;
      const busy = packageOperationActive(st.currentAgentId);
      if (reinstallBtn) reinstallBtn.disabled = busy || totalSelected === 0;
      const eligible = upgradeTargets(st).length;
      if (upgradeBtn) upgradeBtn.disabled = busy || !eligible;
      if (selectVisibleEl) {
        const choices = [...document.querySelectorAll('.package-checkbox[data-pkg]:not(:disabled)')];
        const count = choices.filter(cb => cb.checked).length;
        selectVisibleEl.disabled = !choices.length;
        selectVisibleEl.checked = count > 0 && count === choices.length;
        selectVisibleEl.indeterminate = count > 0 && count < choices.length;
      }
      if (refreshBtn) refreshBtn.disabled = busy;
      if (checkBtn) checkBtn.disabled = busy;
      if (autoremoveBtn) autoremoveBtn.disabled = busy;
      if (statusEl) statusEl.textContent = totalSelected ? `Selected: ${totalSelected} package(s). ${eligible} eligible for upgrade.` : '';
    }

    el.addEventListener('input', () => {
      const st = getState(ctx);
      setState(ctx, { packagesSearchQuery: el.value || '' });
      syncClearVisibility();
      if (packageList && isPackagesOpen(ctx, st.currentAgentId)) {
        packageListRequest++;
        packageList.innerHTML = w.activityNotice('Loading packages…', 'Installed versions and available updates will appear below.');
        document.getElementById('packages-meta').textContent = '';
      }
      if (st.packagesSearchTimer) clearTimeout(st.packagesSearchTimer);
      const timer = setTimeout(() => {
        const s2 = getState(ctx);
        if (s2.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
          void loadPackages(ctx, s2.currentAgentId);
        }
      }, 250);
      setState(ctx, { packagesSearchTimer: timer });
    });

    clearBtn?.addEventListener('click', () => {
      el.value = '';
      const st = getState(ctx);
      setState(ctx, { packagesSearchQuery: '' });
      syncClearVisibility();
      if (st.packagesSearchTimer) clearTimeout(st.packagesSearchTimer);
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    syncClearVisibility();

    updateFilterEl?.addEventListener('change', () => {
      const st = getState(ctx);
      setState(ctx, { packagesUpdateFilter: updateFilterEl.value, currentPackageName: null });
      hidePackageInfo();
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    cvesOnlyEl?.addEventListener('change', () => {
      const st = getState(ctx);
      if (cveSeverityEl) cveSeverityEl.value = '';
      if (cveSeverityFilter) cveSeverityFilter.hidden = !cvesOnlyEl.checked;
      if (cvesOnlyEl.checked && updateFilterEl) updateFilterEl.value = '';
      setState(ctx, { selectedPackages: new Set(), packagesUpdateFilter: updateFilterEl?.value || '', packagesCvesOnly: cvesOnlyEl.checked, packagesCveSeverity: '', currentPackageName: null });
      hidePackageInfo();
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    cveSeverityEl?.addEventListener('change', () => {
      const st = getState(ctx);
      setState(ctx, { selectedPackages: new Set(), packagesCveSeverity: cveSeverityEl.value, currentPackageName: null });
      hidePackageInfo();
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    sortEl?.addEventListener('change', () => {
      const st = getState(ctx);
      setState(ctx, { packagesSortBy: sortEl.value || 'name' });
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    interactiveEl?.addEventListener('change', () => {
      const st = getState(ctx);
      setState(ctx, { pkgInteractiveTerminal: !!interactiveEl.checked });
      if (statusEl && !!interactiveEl.checked) statusEl.textContent = 'Interactive mode enabled.';
      else if (statusEl && !(st.selectedPackages instanceof Set && st.selectedPackages.size)) statusEl.textContent = '';
    });

    selectVisibleEl?.addEventListener('change', () => {
      let selected = new Set();
      if (selectVisibleEl.checked) {
        document.querySelectorAll('.package-checkbox[data-pkg]').forEach(cb => {
          const name = cb.getAttribute('data-pkg');
          if (!name || cb.disabled) return;
          cb.checked = true;
          selected.add(name);
        });
      } else {
        document.querySelectorAll('.package-checkbox[data-pkg]').forEach(cb => { cb.checked = false; });
      }
      setState(ctx, { selectedPackages: selected });
      updatePkgActionControls();
    });

    refreshBtn?.addEventListener('click', () => {
      const agentId = getState(ctx).currentAgentId;
      if (agentId) void refreshPackagesNow(ctx, agentId);
    });

    checkBtn?.addEventListener('click', async (e) => {
      e.preventDefault();
      const agentId = getState(ctx).currentAgentId;
      if (!agentId) return;
      await runPackageOperation(ctx, agentId, 'Checking for package updates', async waitForJob => {
        const jobId = await queuePackageRefresh(agentId, 'check-updates?refresh=true&wait=false');
        if (!await waitForJob(jobId, 180000, 'The update check could not be completed.')) return;
        if (isPackagesOpen(ctx, agentId)) await loadPackages(ctx, agentId);
        return 'Update check completed.';
      });
    });

    async function runPackageAction(action) {
      const st = getState(ctx);
      const agentId = st.currentAgentId;
      if (!agentId || packageOperationActive(agentId)) return;
      const selected = action === 'upgrade' ? upgradeTargets(st) : Array.from(st.selectedPackages || []);
      if (!selected.length) {
        if (statusEl) statusEl.textContent = 'Select at least one package.';
        return;
      }

      if (st.pkgInteractiveTerminal) {
        try {
          ctx.openPackageTerminal(buildInteractivePackageCommand(st.packageManager, action, selected));
          packageOperations.delete(agentId);
          showPackageProgress(agentId);
          if (statusEl) statusEl.textContent = `Interactive ${action} command ready in Console.`;
        } catch (err) {
          if (statusEl) statusEl.textContent = `${action} failed: ${err.message || err}`;
        }
        return;
      }

      const operation = action === 'upgrade' ? 'Upgrading' : 'Reinstalling';
      const target = selected.length === 1 ? selected[0] : `${selected.length} packages`;
      await runPackageOperation(ctx, agentId, `${operation} ${target}`, async (waitForJob, update) => {
        const r = await fetch(`/hosts/${encodeURIComponent(agentId)}/packages/action`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ action, packages: selected,
            ...(st.packagesCvesOnly ? { cves_only: true, cve_status: st.packagesCveSeverity } : {}) }),
        });
        const raw = await r.text();
        let d = null; try { d = raw ? JSON.parse(raw) : null; } catch {}
        if (!r.ok) throw new Error((d && (d.detail || d.error)) || raw || `${action} failed (${r.status})`);
        if (!await waitForJob(d?.job_id, 30 * 60 * 1000, 'The package manager did not complete the action.')) return;

        // Refresh installed package inventory first (HostPackage.version), then update metadata.
        let refreshed = false;
        try {
          update({ status: 'Package job finished. Refreshing inventory…' });
          const inventoryOk = await refreshPackageData(agentId, 'refresh?wait=false', 180000);
          update({ status: 'Package job finished. Refreshing available updates…' });
          const updatesOk = await refreshPackageData(agentId, 'check-updates?refresh=true&wait=false', 180000);
          refreshed = inventoryOk && updatesOk;
        } catch (_) {
          // Best-effort only; package action already succeeded.
        }

        if (isPackagesOpen(ctx, agentId)) {
          setState(ctx, { selectedPackages: new Set() });
          if (selectVisibleEl) selectVisibleEl.checked = false;
          await loadPackages(ctx, agentId);
        }

        // One delayed refresh to absorb any late-arriving inventory/update events.
        setTimeout(() => {
          if (isPackagesOpen(ctx, agentId)) void loadPackages(ctx, agentId);
        }, 1500);
        const completion = action === 'upgrade' ? 'Upgrade completed.' : 'Reinstall completed.';
        return refreshed ? completion : completion + ' Package information could not be fully refreshed.';
      });
    }

    upgradeBtn?.addEventListener('click', (e) => { e.preventDefault(); void runPackageAction('upgrade'); });
    reinstallBtn?.addEventListener('click', (e) => { e.preventDefault(); void runPackageAction('reinstall'); });

    w.__updatePkgActionControls = updatePkgActionControls;
    updatePkgActionControls();
  }

  function initAutoremove(ctx) {
    const button = document.getElementById('packages-autoremove');
    const dialog = document.getElementById('packages-autoremove-dialog');
    if (!button || !dialog) return;
    const host = document.getElementById('packages-autoremove-host');
    const status = document.getElementById('packages-autoremove-status');
    const plan = document.getElementById('packages-autoremove-plan');
    const confirm = document.getElementById('packages-autoremove-confirm');
    const close = document.getElementById('packages-autoremove-cancel');
    let preview = null;
    let request = 0;

    async function post(agentId, action, payload) {
      const response = await fetch(`/hosts/${encodeURIComponent(agentId)}/packages/autoremove/${action}`, {
        method: 'POST',
        ...(payload ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) } : {}),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || `HTTP ${response.status}`);
      return result;
    }

    function checkRun(result, agentId) {
      const run = result.runs?.find(entry => entry.agent_id === agentId);
      if (run?.status !== 'success') {
        throw new Error(run?.error || run?.stderr_tail || 'The package manager could not complete the request.');
      }
    }

    dialog.addEventListener('close', () => {
      ++request;
      status.classList?.remove('is-busy');
      preview = null;
    });

    button.addEventListener('click', async () => {
      const agentId = getState(ctx).currentAgentId;
      if (!agentId || packageOperationActive(agentId) || !ctx.canManagePackages?.() || dialog.open) return;
      const id = ++request;
      preview = null;
      host.textContent = document.querySelector('#packages-tab .host-context-name')?.textContent || agentId;
      w.showActivity(status, 'Checking which dependencies are no longer needed…',
        'You can review the list before confirming removal.');
      plan.hidden = true;
      plan.textContent = '';
      confirm.hidden = true;
      confirm.disabled = true;
      close.textContent = 'No, cancel';
      dialog.showModal();
      try {
        const queued = await post(agentId, 'preview');
        const result = await w.pollJob(queued.job_id, null, 90000);
        if (id !== request || !dialog.open) return;
        checkRun(result, agentId);
        const { count, manager, plan: summary } = result.result || {};
        if (!Number.isInteger(count) || count < 0 || !['apt', 'dnf'].includes(manager)) {
          throw new Error('No removal plan was returned.');
        }
        if (queued.hostname) host.textContent = queued.hostname;
        if (count === 0) {
          status.textContent = 'No unused dependencies to remove.';
          close.textContent = 'Close';
          return;
        }
        if (!summary) throw new Error('No removal plan was returned.');
        const packages = count === 1 ? '1 package' : `${count} packages`;
        status.textContent = `${manager.toUpperCase()} would remove ${packages}. Review the list before confirming.`;
        plan.textContent = summary;
        plan.hidden = false;
        preview = { agentId, jobId: queued.job_id, packages };
        confirm.textContent = `Yes, remove ${packages}`;
        confirm.hidden = false;
        confirm.disabled = false;
      } catch (error) {
        if (id === request && dialog.open) {
          status.textContent = `Could not preview removal. ${error.message}`;
          close.textContent = 'Close';
        }
      } finally {
        if (id === request) status.classList?.remove('is-busy');
      }
    });

    confirm.addEventListener('click', async () => {
      if (!preview || confirm.disabled || packageOperationActive(preview.agentId)) return;
      const { agentId, jobId, packages } = preview;
      confirm.disabled = true;
      close.disabled = true;
      w.showActivity(status, 'Confirming removal…', 'The package manager will verify the selected dependencies.');
      try {
        const queued = await post(agentId, 'apply', { preview_job_id: jobId, confirmed: true });
        close.disabled = false;
        dialog.close();
        await runPackageOperation(ctx, agentId, 'Removing unused dependencies', async (waitForJob, update) => {
          if (!await waitForJob(queued.job_id, 330000, 'The package manager could not confirm the removal.')) return;
          update({ status: 'Removal finished. Refreshing inventory…' });
          const refreshed = await refreshPackageData(agentId, 'refresh?wait=false', 120000).catch(() => false);
          if (isPackagesOpen(ctx, agentId)) await loadPackages(ctx, agentId);
          return `Removed ${packages}.` + (refreshed ? '' : ' Package inventory could not be refreshed.');
        });
      } catch (error) {
        if (dialog.open) {
          status.classList?.remove('is-busy');
          status.textContent = `Could not confirm removal. ${error.message}`;
          confirm.disabled = false;
        }
      } finally {
        close.disabled = false;
      }
    });
    dialog.addEventListener('cancel', event => {
      if (close.disabled) event.preventDefault();
    });
  }

  async function loadPackages(ctx, agentId, { refreshIfMissing = false } = {}) {
    const listEl = document.getElementById('packages-list');
    const metaEl = document.getElementById('packages-meta');
    const infoEl = document.getElementById('package-info');
    if (!listEl || !metaEl || !infoEl) return;
    const autoremoveButton = document.getElementById('packages-autoremove');
    if (autoremoveButton) autoremoveButton.hidden = !ctx.canManagePackages?.();

    const request = ++packageListRequest;
    const st = getState(ctx);
    if (isPackagesOpen(ctx, agentId)) {
      showPackageProgress(agentId);
      w.__updatePkgActionControls?.();
    }
    if (!focusedPackage(listEl)) {
      listEl.innerHTML = w.activityNotice('Loading packages…', 'Installed versions and available updates will appear below.');
      metaEl.textContent = '';
    }

    try {
      const q = (st.packagesSearchQuery || '').trim();
      const params = new URLSearchParams();
      if (q) params.set('search', q);
      if (st.packagesUpdateFilter === 'all') params.set('upgradable_only', 'true');
      else if (st.packagesUpdateFilter) params.set('update_type', st.packagesUpdateFilter);
      if (st.packagesCvesOnly) {
        params.set('cves_only', 'true');
        if (st.packagesCveSeverity === 'urgent') params.set('cve_severity', 'urgent');
        else if (st.packagesCveSeverity) params.set('cve_status', st.packagesCveSeverity);
      }
      params.set('limit', '2000');
      const resp = await fetch(`/hosts/${agentId}/packages?${params.toString()}`);
      if (!resp.ok) throw new Error(resp.statusText);

      const data = await resp.json();
      if (request !== packageListRequest) return;
      if (getState(ctx).currentAgentId === agentId) setState(ctx, { packageManager: data.package_manager || null });
      let pkgs = data.packages || [];
      if (st.packagesCvesOnly) {
        pkgs = pkgs.filter((p) => Array.isArray(p && p.cves) && p.cves.length > 0);
      }
      if (st.packagesSortBy === 'cve-desc') {
        pkgs = [...pkgs].sort((a, b) => {
          const ac = Array.isArray(a && a.cves) ? a.cves.length : 0;
          const bc = Array.isArray(b && b.cves) ? b.cves.length : 0;
          if (bc !== ac) return bc - ac;
          return String(a?.name || '').localeCompare(String(b?.name || ''));
        });
      } else if (st.packagesSortBy === 'cve-asc') {
        pkgs = [...pkgs].sort((a, b) => {
          const ac = Array.isArray(a && a.cves) ? a.cves.length : 0;
          const bc = Array.isArray(b && b.cves) ? b.cves.length : 0;
          if (ac !== bc) return ac - bc;
          return String(a?.name || '').localeCompare(String(b?.name || ''));
        });
      } else {
        pkgs = [...pkgs].sort((a, b) => String(a?.name || '').localeCompare(String(b?.name || '')));
      }
      const total = data.total ?? pkgs.length;
      const collectedAt = data.collected_at;
      const updatesCheckedAt = data.updates_checked_at;
      const rpmMissing = data.package_manager === 'rpm' && !data.rpm_cves_checked_at;
      inventory = { agentId, pkgs, rpmMissing, scheduled: data.scheduled_cves || {} };

      metaEl.textContent = `Showing ${pkgs.length} of ${total}${collectedAt ? ` (inventory: ${new Date(collectedAt).toLocaleString()})` : ''}${updatesCheckedAt ? ` • updates checked: ${new Date(updatesCheckedAt).toLocaleString()}` : ''}.`;

      if (data.repository) {
        const { state, checked_at } = data.repository;
        const stamp = checked_at ? ' · ' + new Date(checked_at * 1000).toLocaleString() : '';
        metaEl.textContent += ' Repositories: ' + state.replaceAll('_', ' ') + stamp + '.';
        if (state !== 'current') metaEl.textContent += ' Cached results only. Check updates to retry.';
      }
      if (rpmMissing) metaEl.textContent += ' No recent DNF CVE scan available.';
      if (st.packagesCvesOnly) {
        const eligible = pkgs.filter(p => p.update_available && p.cve_upgrade_available);
        const selection = getState(ctx).selectedPackages;
        setState(ctx, { selectedPackages: new Set(eligible.filter(p => selection?.has(p.name)).map(p => p.name)) });
        metaEl.textContent += ' ' + eligible.length + ' selectable. Only packages with an applicable fix can be selected.';
      }
      const current = getState(ctx);
      const activePackage = pkgs.find(p => p.name === current.currentPackageName && (!selectedArch || p.arch === selectedArch));
      if (activePackage && openDetails?.agentId === agentId && openDetails.pkgName === activePackage.name) {
        renderPackageInfo(openDetails);
      } else if (current.currentPackageName && !activePackage) {
        setState(ctx, { currentPackageName: null });
        hidePackageInfo();
      }
      const selected = (current.selectedPackages instanceof Set) ? current.selectedPackages : new Set();
      const focused = focusedPackage(listEl);
      if (!pkgs.length) {
        const message = !data.collected_at ? 'No package inventory available yet'
          : st.packagesCvesOnly && rpmMissing ? 'CVE results unavailable until the next successful DNF scan'
          : st.packagesCvesOnly ? 'No packages with CVEs match the current filters'
            : 'No packages match your search';
        listEl.innerHTML = `<div class="empty-state">${message}</div>`;
        if (focused) document.getElementById('packages-search')?.focus();
        w.__updatePkgActionControls?.();
        // The agent already reports inventory periodically. Queue a collection only
        // for hosts without a snapshot so it does not delay package detail jobs.
        if (refreshIfMissing && !data.collected_at && isPackagesOpen(ctx, agentId)) {
          void refreshPackagesNow(ctx, agentId);
        }
        return;
      }

      const focusedIndex = focused ? pkgs.findIndex(p =>
        p.name === focused.dataset.pkg && (p.arch || '') === focused.dataset.arch
      ) : -1;
      listEl.innerHTML = pkgs.map((p, index) => {
        const name = w.escapeHtml(p.name || '');
        const version = w.escapeHtml(p.version || '');
        const arch = w.escapeHtml(p.arch || '');
        const isActive = activePackage === p;
        const up = !!p.update_available;
        const cand = p.candidate_version ? w.escapeHtml(p.candidate_version) : '';
        const disabled = st.packagesCvesOnly && !(up && p.cve_upgrade_available);
        const checked = !disabled && selected.has(p.name);
        const states = [...new Set((p.cve_details || []).map(d => d.label))].map(w.escapeHtml).join(' · ');
        const cveCount = Array.isArray(p.cves) ? p.cves.length : 0;
        const cveIds = st.packagesCvesOnly && cveCount
          ? `<div class="package-cves">${p.cves.map((id) => `<code>${w.escapeHtml(id)}</code>`).join(' ')}</div>`
          : '';
        return `
          <div class="package-card ${isActive ? 'active' : ''} ${up ? 'upgradable' : ''}" data-pkg="${name}" data-arch="${arch}"
               tabindex="${index === Math.max(0, focusedIndex) ? 0 : -1}" role="group" aria-label="${name}" aria-keyshortcuts="ArrowUp ArrowDown Enter">
            <div class="package-select-wrap">
              <input class="package-checkbox" type="checkbox" data-pkg="${name}" aria-label="Select ${name}" ${disabled ? 'disabled title="No applicable CVE fix in this view"' : ''} ${checked ? 'checked' : ''} />
              <div style="min-width:0;">
                <div class="package-name">${name}${up ? `<span class="pkg-up-arrow">↑</span>` : ''}${cveCount ? `<button type="button" class="btn" style="margin-left:0.4rem;padding:0.08rem 0.35rem;font-size:0.72rem;line-height:1.2;vertical-align:middle;" title="${cveCount} linked CVE(s)">CVE ${cveCount}</button>` : ''}</div>
                <div class="package-meta">${version}${cand ? ` → ${cand}` : ''}${arch ? ` • ${arch}` : ''}</div>
                ${states ? '<div class="package-cve-state">' + states + '</div>' : ''}
                ${cveIds}
              </div>
            </div>
          </div>
        `;
      }).join('');

      if (focusedIndex >= 0) listEl.querySelector('.package-card[tabindex="0"]').focus();
      else if (focused) document.getElementById('packages-search')?.focus();

      document.querySelectorAll('.package-card[data-pkg]').forEach(card => {
        card.addEventListener('click', (e) => {
          e.preventDefault();
          const pkgName = card.getAttribute('data-pkg');
          if (!pkgName) return;
          focusPackage(listEl, card);
          void selectPackage(ctx, pkgName, card.dataset.arch);
        });
      });

      document.querySelectorAll('.package-checkbox[data-pkg]').forEach(cb => {
        cb.addEventListener('click', (e) => e.stopPropagation());
        cb.addEventListener('change', (e) => {
          e.stopPropagation();
          const name = cb.getAttribute('data-pkg');
          if (!name) return;
          const st2 = getState(ctx);
          const next = (st2.selectedPackages instanceof Set) ? new Set(st2.selectedPackages) : new Set();
          if (cb.checked) next.add(name); else next.delete(name);
          setState(ctx, { selectedPackages: next });
          if (w.__updatePkgActionControls) w.__updatePkgActionControls(pkgs);
        });
      });

      if (w.__updatePkgActionControls) w.__updatePkgActionControls(pkgs);
    } catch (e) {
      if (request !== packageListRequest) return;
      const focused = focusedPackage(listEl);
      inventory = null;
      listEl.innerHTML = `<div class="error">Error loading packages: ${w.escapeHtml(e.message || String(e))}</div>`;
      w.__updatePkgActionControls?.();
      if (focused) document.getElementById('packages-search')?.focus();
    }
  }

  async function refreshPackagesNow(ctx, agentId) {
    await runPackageOperation(ctx, agentId, 'Refreshing package inventory', async waitForJob => {
      const jobId = await queuePackageRefresh(agentId, 'refresh?wait=false');
      if (!await waitForJob(jobId, 120000, 'Inventory update could not be confirmed.')) return;
      if (isPackagesOpen(ctx, agentId)) await loadPackages(ctx, agentId);
      return 'Package inventory refreshed.';
    });
  }

  async function selectPackage(ctx, pkgName, arch = '') {
    const st = getState(ctx);
    if (!st.currentAgentId) return;
    selectedArch = arch;
    setState(ctx, { currentPackageName: pkgName });
    document.querySelectorAll('.package-card').forEach(el => {
      el.classList.toggle('active', el.getAttribute('data-pkg') === pkgName && (!arch || el.getAttribute('data-arch') === arch));
    });
    await loadPackageInfo(ctx, st.currentAgentId, pkgName, arch);
  }

  function hidePackageInfo() {
    packageInfoRequest++;
    openDetails = null;
    const infoEl = document.getElementById('package-info');
    if (!infoEl) return;
    infoEl.hidden = true;
    const contentEl = document.getElementById('package-info-content');
    if (contentEl) contentEl.innerHTML = '';
  }

  function renderPackageCves(cves, scheduled, rpmMissing, details = []) {
    if (!cves.length) {
      return rpmMissing ? '<div>Linked CVEs: no recent DNF scan available</div>' : '<div>Linked CVEs: none</div>';
    }
    const info = new Map(details.map(d => [d.id, d]));
    function describe(id) {
      const d = info.get(id);
      const token = '<code>' + w.escapeHtml(id) + '</code>';
      if (!d) return token;
      const evidence = [d.source ? 'Source package: ' + d.source : '', d.source_only ? 'Exposure not confirmed' : '',
        d.watched ? 'Monitoring active' : '', d.fix_available ? 'Applicable update available'
          : d.state === 'reboot_required' ? 'Installed · awaiting restart' : 'No applicable fix available'];
      return `<div class="package-cve-detail">${token} · <strong>${w.escapeHtml(d.label)}</strong>
        <div class="status-muted">${w.escapeHtml(evidence.filter(Boolean).join(' · '))}</div></div>`;
    }
    const groups = new Map();
    for (const id of cves) {
      const when = !info.has(id) || info.get(id).state === 'scheduled' ? scheduled[id] || '' : '';
      if (!groups.has(when)) groups.set(when, []);
      groups.get(when).push(id);
    }
    const sections = Array.from(groups, ([when, ids]) => {
      const heading = when
        ? `<div>Scheduled by CVE patch policy · <time datetime="${w.escapeHtml(when)}">${w.escapeHtml(new Date(when).toLocaleString(undefined, { timeZoneName: 'short' }))}</time></div>`
        : groups.size > 1 ? '<div>Other linked CVEs</div>' : '';
      return `${heading}<div class="package-cves">${ids.map(describe).join(' ')}</div>`;
    });
    return `<div style="margin-top:0.45rem;"><b>Linked CVEs: ${cves.length}</b>${sections.join('')}</div>`;
  }

  function renderPackageInfo({ agentId, pkgName, arch, data }) {
    const contentEl = document.getElementById('package-info-content');
    const name = w.escapeHtml(data.name || pkgName);
    const snapshot = inventory?.agentId === agentId ? inventory : null;
    const row = snapshot?.pkgs.find(p => p.name === pkgName && (!arch || p.arch === arch));
    const installedVersion = row?.version || data.installed_version;
    const installed = installedVersion ? `<code>${w.escapeHtml(installedVersion)}</code>` : '<code>not installed</code>';
    const version = row?.candidate_version || data.candidate_version;
    const candidate = version ? `<code>${w.escapeHtml(version)}</code>` : '<code>n/a</code>';
    const summary = w.escapeHtml(data.summary || '');
    const desc = w.escapeHtml(data.description || '');
    const cveHtml = renderPackageCves(row?.cves || [], snapshot?.scheduled || {}, snapshot?.rpmMissing, row?.cve_details);
    contentEl.innerHTML = `<h3>${name}</h3><p>${summary}</p><div>Installed: ${installed}</div><div><b>Candidate:</b> <b>${candidate}</b></div>${cveHtml}<pre>${desc}</pre>`;
  }

  async function loadPackageInfo(ctx, agentId, pkgName, arch = '') {
    const infoEl = document.getElementById('package-info');
    const contentEl = document.getElementById('package-info-content');
    if (!infoEl || !contentEl) return;
    const request = ++packageInfoRequest;
    openDetails = null;
    infoEl.hidden = false;
    contentEl.innerHTML = w.activityNotice('Loading package info…', `Looking up installed versions and CVEs for ${pkgName}.`);
    try {
      const resp = await fetch(`/hosts/${agentId}/packages/${encodeURIComponent(pkgName)}/info`);
      if (!resp.ok) throw new Error(resp.statusText);
      const data = await resp.json();
      if (request !== packageInfoRequest) return;
      openDetails = { agentId, pkgName, arch, data };
      renderPackageInfo(openDetails);
    } catch (e) {
      if (request !== packageInfoRequest) return;
      // A slow or offline agent must not hide evidence already in the inventory.
      openDetails = { agentId, pkgName, arch, data: {} };
      renderPackageInfo(openDetails);
      const error = document.createElement('div');
      error.className = 'error';
      error.textContent = 'Live package details unavailable: ' + (e.message || String(e));
      contentEl.append(error);
    }
  }

  w.phase3Packages = {
    buildInteractivePackageCommand,
    initPackagesSearch,
    loadPackages,
    refreshPackagesNow,
    selectPackage,
    hidePackageInfo,
    loadPackageInfo,
  };
})(window);
