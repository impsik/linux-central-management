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
  const inventoryRefreshes = new Set();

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
        if (!event.repeat) void selectPackage(ctx, card.dataset.pkg);
      } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const next = event.key === 'ArrowDown' ? card.nextElementSibling : card.previousElementSibling;
        if (next) focusPackage(packageList, next);
      }
    });

    function syncClearVisibility() {
      if (clearBtn) clearBtn.style.display = el.value ? 'inline-flex' : 'none';
    }

    function updatePkgActionControls() {
      const st = getState(ctx);
      const totalSelected = (st.selectedPackages instanceof Set) ? st.selectedPackages.size : 0;
      if (reinstallBtn) reinstallBtn.disabled = totalSelected === 0;
      if (upgradeBtn) upgradeBtn.disabled = totalSelected === 0;
      if (statusEl) statusEl.textContent = totalSelected ? `Selected: ${totalSelected} package(s).` : '';
    }

    el.addEventListener('input', () => {
      const st = getState(ctx);
      setState(ctx, { packagesSearchQuery: el.value || '' });
      syncClearVisibility();
      if (packageList && isPackagesOpen(ctx, st.currentAgentId)) {
        packageListRequest++;
        packageList.innerHTML = '<div class="loading">Loading packages...</div>';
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
      setState(ctx, { packagesCvesOnly: cvesOnlyEl.checked, packagesCveSeverity: '', currentPackageName: null });
      hidePackageInfo();
      if (st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
        void loadPackages(ctx, st.currentAgentId);
      }
    });

    cveSeverityEl?.addEventListener('change', () => {
      const st = getState(ctx);
      setState(ctx, { packagesCveSeverity: cveSeverityEl.value, currentPackageName: null });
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
          if (!name) return;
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
      const st = getState(ctx);
      if (!st.currentAgentId) return;
      try {
        if (statusEl) statusEl.textContent = 'Checking updates…';
        const resp = await fetch(`/hosts/${st.currentAgentId}/packages/check-updates?refresh=true&wait=false`, { method: 'POST' });
        if (!resp.ok) throw new Error(resp.statusText);
        const out = await resp.json();
        await w.pollJob(out.job_id, statusEl, 180000);
        await loadPackages(ctx, st.currentAgentId);
      } catch (e2) {
        if (statusEl) statusEl.textContent = `Update check error: ${e2.message || e2}`;
      }
    });

    async function runPackageAction(action) {
      const st = getState(ctx);
      if (!st.currentAgentId) return;
      const selected = (st.selectedPackages instanceof Set) ? Array.from(st.selectedPackages) : [];
      if (!selected.length) {
        if (statusEl) statusEl.textContent = 'Select at least one package.';
        return;
      }

      try {
        if (st.pkgInteractiveTerminal) {
          ctx.openPackageTerminal(buildInteractivePackageCommand(st.packageManager, action, selected));
          if (statusEl) statusEl.textContent = `Interactive ${action} command ready in Console.`;
          return;
        }

        if (statusEl) statusEl.textContent = `${action} in progress…`;
        const r = await fetch(`/hosts/${encodeURIComponent(st.currentAgentId)}/packages/action`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ action, packages: selected }),
        });
        const raw = await r.text();
        let d = null; try { d = raw ? JSON.parse(raw) : null; } catch {}
        if (!r.ok) throw new Error((d && (d.detail || d.error)) || raw || `${action} failed (${r.status})`);
        const job = await w.pollJob((d && d.job_id) || '', statusEl, 180000);
        const run = job?.runs?.find(run => run.agent_id === st.currentAgentId);
        if (run?.status !== 'success') {
          throw new Error(run?.error || run?.stderr_tail || 'The package manager did not complete the action.');
        }

        // Refresh installed package inventory first (HostPackage.version), then update metadata.
        try {
          if (statusEl) statusEl.textContent = 'Refreshing package inventory…';
          const inv = await fetch(`/hosts/${encodeURIComponent(st.currentAgentId)}/packages/refresh?wait=false`, { method: 'POST', credentials: 'include' });
          const invRaw = await inv.text();
          let invData = null; try { invData = invRaw ? JSON.parse(invRaw) : null; } catch {}
          if (inv.ok && invData && invData.job_id) {
            await w.pollJob(invData.job_id, statusEl, 180000);
          }

          if (statusEl) statusEl.textContent = 'Refreshing package update state…';
          const r2 = await fetch(`/hosts/${encodeURIComponent(st.currentAgentId)}/packages/check-updates?refresh=true&wait=false`, { method: 'POST', credentials: 'include' });
          const raw2 = await r2.text();
          let d2 = null; try { d2 = raw2 ? JSON.parse(raw2) : null; } catch {}
          if (r2.ok && d2 && d2.job_id) {
            await w.pollJob(d2.job_id, statusEl, 180000);
          }
        } catch (_) {
          // Best-effort only; package action already succeeded.
        }

        setState(ctx, { selectedPackages: new Set() });
        const sel = document.getElementById('select-visible-packages');
        if (sel) sel.checked = false;
        await loadPackages(ctx, st.currentAgentId);

        // One delayed refresh to absorb any late-arriving inventory/update events.
        setTimeout(() => {
          const st3 = getState(ctx);
          if (st3.currentAgentId === st.currentAgentId && document.getElementById('packages-tab')?.classList.contains('active')) {
            void loadPackages(ctx, st.currentAgentId);
          }
        }, 1500);
      } catch (err) {
        if (statusEl) statusEl.textContent = `${action} failed: ${err.message || err}`;
      }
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
    const packageStatus = document.getElementById('pkg-actions-status');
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
      preview = null;
    });

    button.addEventListener('click', async () => {
      const agentId = getState(ctx).currentAgentId;
      if (!agentId || !ctx.canManagePackages?.() || dialog.open) return;
      const id = ++request;
      preview = null;
      host.textContent = document.querySelector('#packages-tab .host-context-name')?.textContent || agentId;
      status.textContent = 'Checking which dependencies are no longer needed…';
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
      }
    });

    confirm.addEventListener('click', async () => {
      if (!preview || confirm.disabled) return;
      const { agentId, jobId, packages } = preview;
      confirm.disabled = true;
      close.disabled = true;
      status.textContent = 'Confirming removal…';
      try {
        const queued = await post(agentId, 'apply', { preview_job_id: jobId, confirmed: true });
        close.disabled = false;
        dialog.close();
        button.disabled = true;
        if (isPackagesOpen(ctx, agentId)) packageStatus.textContent = 'Removing unused dependencies…';
        const result = await w.pollJob(queued.job_id, null, 330000);
        checkRun(result, agentId);
        if (isPackagesOpen(ctx, agentId)) {
          await refreshPackagesNow(ctx, agentId);
          if (isPackagesOpen(ctx, agentId)) packageStatus.textContent = `Removed ${packages}.`;
        }
      } catch (error) {
        if (dialog.open) {
          status.textContent = `Could not confirm removal. ${error.message}`;
          confirm.disabled = false;
        } else if (isPackagesOpen(ctx, agentId)) {
          packageStatus.textContent = `Removal could not be confirmed. ${error.message}`;
        }
      } finally {
        close.disabled = false;
        button.disabled = false;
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
    if (refreshIfMissing) {
      const refreshBtn = document.getElementById('packages-refresh-inventory');
      if (refreshBtn) refreshBtn.disabled = inventoryRefreshes.has(agentId);
      const statusEl = document.getElementById('pkg-actions-status');
      if (statusEl) statusEl.textContent = inventoryRefreshes.has(agentId) ? 'Refreshing package inventory…' : '';
    }
    if (!focusedPackage(listEl)) {
      listEl.innerHTML = '<div class="loading">Loading packages...</div>';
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
        if (st.packagesCveSeverity) params.set('cve_severity', st.packagesCveSeverity);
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
      w.__lastPackagesList = pkgs;

      metaEl.textContent = `Showing ${pkgs.length} of ${total}${collectedAt ? ` (inventory: ${new Date(collectedAt).toLocaleString()})` : ''}${updatesCheckedAt ? ` • updates checked: ${new Date(updatesCheckedAt).toLocaleString()}` : ''}.`;

      const current = getState(ctx);
      const activePackage = pkgs.some(p => p.name === current.currentPackageName) ? current.currentPackageName : null;
      if (current.currentPackageName && !activePackage) {
        setState(ctx, { currentPackageName: null });
        hidePackageInfo();
      }
      const selected = (current.selectedPackages instanceof Set) ? current.selectedPackages : new Set();
      const focused = focusedPackage(listEl);
      if (!pkgs.length) {
        const message = !data.collected_at ? 'No package inventory available yet'
          : st.packagesCvesOnly ? 'No packages with CVEs match the current filters'
            : 'No packages match your search';
        listEl.innerHTML = `<div class="empty-state">${message}</div>`;
        if (focused) document.getElementById('packages-search')?.focus();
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
        const isActive = activePackage === p.name;
        const up = !!p.update_available;
        const cand = p.candidate_version ? w.escapeHtml(p.candidate_version) : '';
        const checked = selected.has(p.name);
        const cveCount = Array.isArray(p.cves) ? p.cves.length : 0;
        const cveIds = st.packagesCvesOnly && cveCount
          ? `<div class="package-cves">${p.cves.map((id) => `<code>${w.escapeHtml(id)}</code>`).join(' ')}</div>`
          : '';
        return `
          <div class="package-card ${isActive ? 'active' : ''} ${up ? 'upgradable' : ''}" data-pkg="${name}" data-arch="${arch}"
               tabindex="${index === Math.max(0, focusedIndex) ? 0 : -1}" role="group" aria-label="${name}" aria-keyshortcuts="ArrowUp ArrowDown Enter">
            <div class="package-select-wrap">
              <input class="package-checkbox" type="checkbox" data-pkg="${name}" aria-label="Select ${name}" ${checked ? 'checked' : ''} />
              <div style="min-width:0;">
                <div class="package-name">${name}${up ? `<span class="pkg-up-arrow">↑</span>` : ''}${cveCount ? `<button type="button" class="btn" style="margin-left:0.4rem;padding:0.08rem 0.35rem;font-size:0.72rem;line-height:1.2;vertical-align:middle;" title="${cveCount} linked CVE(s)">CVE ${cveCount}</button>` : ''}</div>
                <div class="package-meta">${version}${cand ? ` → ${cand}` : ''}${arch ? ` • ${arch}` : ''}</div>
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
          void selectPackage(ctx, pkgName);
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
      listEl.innerHTML = `<div class="error">Error loading packages: ${w.escapeHtml(e.message || String(e))}</div>`;
      if (focused) document.getElementById('packages-search')?.focus();
    }
  }

  async function refreshPackagesNow(ctx, agentId) {
    if (inventoryRefreshes.has(agentId)) return;
    inventoryRefreshes.add(agentId);
    const statusEl = document.getElementById('pkg-actions-status');
    const refreshBtn = document.getElementById('packages-refresh-inventory');
    if (refreshBtn) refreshBtn.disabled = true;
    try {
      if (statusEl) statusEl.textContent = 'Refreshing package inventory…';
      const resp = await fetch(`/hosts/${encodeURIComponent(agentId)}/packages/refresh?wait=false`, { method: 'POST' });
      if (!resp.ok) throw new Error(resp.statusText);
      const out = await resp.json();
      const result = await w.pollJob(out.job_id, statusEl, 120000);
      const run = result.runs?.find((entry) => entry.agent_id === agentId);
      if (run?.status !== 'success') {
        throw new Error(run?.error || run?.stderr_tail || 'Inventory update could not be confirmed.');
      }
      if (isPackagesOpen(ctx, agentId)) {
        await loadPackages(ctx, agentId);
        if (statusEl && isPackagesOpen(ctx, agentId)) statusEl.textContent = 'Package inventory refreshed.';
      }
    } catch (e) {
      if (statusEl && isPackagesOpen(ctx, agentId)) statusEl.textContent = `Package refresh failed: ${e.message || e}`;
    } finally {
      inventoryRefreshes.delete(agentId);
      if (refreshBtn && isPackagesOpen(ctx, agentId)) refreshBtn.disabled = false;
    }
  }

  async function selectPackage(ctx, pkgName) {
    const st = getState(ctx);
    if (!st.currentAgentId) return;
    setState(ctx, { currentPackageName: pkgName });
    document.querySelectorAll('.package-card').forEach(el => {
      el.classList.toggle('active', el.getAttribute('data-pkg') === pkgName);
    });
    await loadPackageInfo(ctx, st.currentAgentId, pkgName);
  }

  function hidePackageInfo() {
    packageInfoRequest++;
    const infoEl = document.getElementById('package-info');
    if (!infoEl) return;
    infoEl.hidden = true;
    const contentEl = document.getElementById('package-info-content');
    if (contentEl) contentEl.innerHTML = '';
  }

  async function loadPackageInfo(ctx, agentId, pkgName) {
    const infoEl = document.getElementById('package-info');
    const contentEl = document.getElementById('package-info-content');
    if (!infoEl || !contentEl) return;
    const request = ++packageInfoRequest;
    infoEl.hidden = false;
    contentEl.innerHTML = `<div class="loading">Loading package info for <code>${w.escapeHtml(pkgName)}</code>…</div>`;
    try {
      const resp = await fetch(`/hosts/${agentId}/packages/${encodeURIComponent(pkgName)}/info`);
      if (!resp.ok) throw new Error(resp.statusText);
      const data = await resp.json();
      if (request !== packageInfoRequest) return;
      const name = w.escapeHtml(data.name || pkgName);
      const installed = data.installed_version ? `<code>${w.escapeHtml(data.installed_version)}</code>` : '<code>not installed</code>';
      const candidate = data.candidate_version ? `<code>${w.escapeHtml(data.candidate_version)}</code>` : '<code>n/a</code>';
      const summary = w.escapeHtml(data.summary || '');
      const desc = w.escapeHtml(data.description || '');
      const row = Array.isArray(w.__lastPackagesList) ? w.__lastPackagesList.find((p) => p && p.name === pkgName) : null;
      const cves = Array.isArray(row && row.cves) ? row.cves : [];
      const cveHtml = cves.length
        ? `<div style="margin-top:0.45rem;"><b>Linked CVEs:</b> ${cves.map((c) => `<code>${w.escapeHtml(c)}</code>`).join(' ')}</div>`
        : '<div style="margin-top:0.45rem;color:var(--muted-2);">Linked CVEs: none</div>';
      contentEl.innerHTML = `<h3>${name}</h3><p>${summary}</p><div>Installed: ${installed}</div><div><b>Candidate:</b> <b>${candidate}</b></div>${cveHtml}<pre>${desc}</pre>`;
    } catch (e) {
      if (request !== packageInfoRequest) return;
      contentEl.innerHTML = `<div class="error">${w.escapeHtml(e.message || String(e))}</div>`;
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
