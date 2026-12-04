(function (w) {
  function initHostFiltersUi(ctx) {
    const api = ctx || {};
    const getState = typeof api.getState === 'function' ? api.getState : function () { return {}; };
    const setState = typeof api.setState === 'function' ? api.setState : function () { };
    const syncSelectionState = typeof api.syncSelectionState === 'function' ? api.syncSelectionState : function (_, v) { return v; };
    const applyHostFilters = typeof api.applyHostFilters === 'function' ? api.applyHostFilters : function () { };
    const reloadHosts = api.reloadHosts || (() => {});
    const clearVulnerability = api.clearVulnerability || (() => {});
    const getCurrentPermissions = typeof api.getCurrentPermissions === 'function' ? api.getCurrentPermissions : function () { return {}; };

    const searchEl = document.getElementById('host-search');
    const envSel = document.getElementById('label-env');
    const roleSel = document.getElementById('label-role');
    const ownerSel = document.getElementById('label-owner');
    const labelsClearBtn = document.getElementById('labels-clear');
    const teamSel = document.getElementById('label-team');
    const distributionSel = document.getElementById('host-distribution');
    const statusSel = document.getElementById('host-status');
    const attentionSel = document.getElementById('host-attention');
    const sortSel = document.getElementById('hosts-sort');
    const orderSel = document.getElementById('hosts-order');
    const activeFiltersEl = document.getElementById('hosts-active-filters');
    const chipsEl = document.getElementById('hosts-filter-chips');
    const clearAllBtn = document.getElementById('hosts-clear-filters');

    const savedViewNameEl = document.getElementById('saved-view-name');
    const savedViewSelectEl = document.getElementById('saved-view-select');
    const savedViewSaveBtn = document.getElementById('saved-view-save');
    const savedViewDeleteBtn = document.getElementById('saved-view-delete');
    const savedViewSharedEl = document.getElementById('saved-view-shared');
    const savedViewDefaultEl = document.getElementById('saved-view-default');
    const savedViewStatusEl = document.getElementById('saved-view-status');

    function st() { return getState() || {}; }
    function setPatch(patch) { setState(patch || {}); }

    function bindDisclosure(buttonId, panelId) {
      const button = document.getElementById(buttonId);
      const panel = document.getElementById(panelId);
      const setOpen = (open) => {
        if (!button || !panel) return;
        panel.hidden = !open;
        button.setAttribute('aria-expanded', String(open));
      };
      if (button && panel) button.addEventListener('click', () => setOpen(panel.hidden));
      return setOpen;
    }

    bindDisclosure('labels-toggle-btn', 'labels-filter-body');
    bindDisclosure('hosts-views-toggle', 'hosts-views-panel');
    const setVulnOpen = bindDisclosure('vuln-toggle-btn', 'vuln-filter-body');

    const facetControls = [
      [distributionSel, 'Distribution'], [statusSel, 'Status'], [attentionSel, 'Needs attention'],
      [teamSel, 'Team'], [ownerSel, 'Owner'], [envSel, 'Environment'], [roleSel, 'Role'],
    ];

    function renderFilterChips() {
      if (!activeFiltersEl || !chipsEl) return;
      const chips = [];
      const query = (searchEl?.value || '').trim();
      if (query) chips.push([searchEl.id, 'Search: ' + query, () => {
        searchEl.value = '';
        updateSearch();
      }]);
      for (const [control, label] of facetControls) {
        if (!control?.value) continue;
        const text = control.selectedOptions[0]?.textContent || control.value;
        chips.push([control.id, label + ': ' + text, () => {
          control.value = '';
          onLabelsChanged();
        }]);
      }
      if (st().vulnFilterLabel) chips.push(['vulnerability', st().vulnFilterLabel, () => clearVulnerability()]);
      activeFiltersEl.hidden = !chips.length;
      const focus = document.activeElement?.dataset?.hostFilterChip;
      chipsEl.replaceChildren(...chips.map(([key, label, remove]) => {
        const button = document.createElement('button');
        button.className = 'btn hosts-filter-chip';
        button.type = 'button';
        button.dataset.hostFilterChip = key;
        button.textContent = label + ' ×';
        button.setAttribute('aria-label', 'Remove filter ' + label);
        button.addEventListener('click', remove);
        return button;
      }));
      if (focus) {
        const chip = Array.from(chipsEl.children).find((button) => button.dataset.hostFilterChip === focus);
        (chip || (chips.length ? chipsEl.firstElementChild : searchEl))?.focus();
      }
    }

    let savedViewsCache = [];

    function setSavedViewStatus(msg, kind) {
      if (!savedViewStatusEl) return;
      savedViewStatusEl.textContent = msg || '';
      savedViewStatusEl.style.color = (kind === 'error') ? 'var(--danger)' : (kind === 'success' ? 'var(--success)' : 'var(--muted-2)');
    }

    function canShareSavedViews() {
      const perms = getCurrentPermissions() || {};
      return String(perms.role || '').toLowerCase() === 'admin' || !!perms.can_manage_users;
    }

    function canEditSelectedView(view) {
      return !view || !!view.can_edit;
    }

    function syncSavedViewPermissionControls(view) {
      const mayEdit = canEditSelectedView(view);
      const mayShare = canShareSavedViews();
      if (savedViewSharedEl) {
        savedViewSharedEl.disabled = !mayEdit || !mayShare;
        savedViewSharedEl.checked = !!(view && view.is_shared);
      }
      if (savedViewDefaultEl) {
        savedViewDefaultEl.disabled = !mayEdit;
        savedViewDefaultEl.checked = !!(view && view.is_default_startup);
      }
      if (savedViewDeleteBtn) savedViewDeleteBtn.disabled = !view?.can_edit;
    }

    syncSavedViewPermissionControls(null);

    async function fetchSavedViews() {
      const r = await fetch('/auth/views?scope=hosts', { credentials: 'include', cache: 'no-store' });
      if (!r.ok) throw new Error(`saved views fetch failed (${r.status})`);
      const d = await r.json();
      savedViewsCache = Array.isArray(d?.items) ? d.items : [];
      return savedViewsCache;
    }

    function viewKey(it) {
      const name = String((it && it.name) || '').trim();
      const owner = String((it && it.owner_username) || '').trim();
      const shared = !!(it && it.is_shared);
      return `${name}@@${owner}@@${shared ? '1' : '0'}`;
    }

    function refreshSavedViewsUi() {
      if (!savedViewSelectEl) return;
      const items = Array.isArray(savedViewsCache) ? savedViewsCache : [];
      const prev = savedViewSelectEl.value || '';
      savedViewSelectEl.innerHTML = '<option value="">Select saved view</option>' + items.map((it) => {
        const name = String((it && it.name) || '').trim();
        if (!name) return '';
        const shared = !!(it && it.is_shared);
        const owner = String((it && it.owner_username) || '').trim();
        const suffix = shared ? ` (shared${owner ? ` by ${owner}` : ''})` : '';
        return `<option value="${w.escapeHtml(viewKey(it))}">${w.escapeHtml(name + suffix)}</option>`;
      }).join('');
      if (prev && items.some((x) => x && viewKey(x) === prev)) savedViewSelectEl.value = prev;
    }

    function captureCurrentView() {
      return {
        hostSearchQuery: searchEl?.value || '',
        labelEnvFilter: envSel?.value || '',
        labelRoleFilter: roleSel?.value || '',
        labelOwnerFilter: ownerSel?.value || '',
        team: teamSel?.value || '',
        distribution: distributionSel?.value || '',
        status: statusSel?.value || '',
        attention: attentionSel?.value || '',
        sort: sortSel?.value || 'hostname',
        order: orderSel?.value || 'asc',
      };
    }

    function setViewInUrl(name, owner) {
      try {
        const u = new URL(window.location.href);
        if (name) u.searchParams.set('view', name);
        else u.searchParams.delete('view');
        if (name && owner) u.searchParams.set('viewOwner', owner);
        else u.searchParams.delete('viewOwner');
        window.history.replaceState({}, '', u.toString());
      } catch (_) { }
    }

    function setSelectValue(select, value) {
      if (!select) return;
      if (value && select.options && !Array.from(select.options).some((option) => option.value === value)) {
        const option = document.createElement('option');
        option.value = value;
        option.textContent = value;
        select.appendChild(option);
      }
      select.value = value;
    }

    function applySavedView(view, opts) {
      if (!view || typeof view !== 'object') return;
      const options = opts || {};
      const hostSearchQuery = String(view.hostSearchQuery || '');
      const labelEnv = String(view.labelEnvFilter || '');
      const labelRole = String(view.labelRoleFilter || '');
      const labelOwner = String(view.labelOwnerFilter || '');

      if (searchEl) searchEl.value = hostSearchQuery;
      setSelectValue(envSel, labelEnv);
      setSelectValue(roleSel, labelRole);
      setSelectValue(ownerSel, labelOwner);
      setSelectValue(teamSel, String(view.team || ''));
      setSelectValue(distributionSel, String(view.distribution || ''));
      if (statusSel) statusSel.value = String(view.status || '');
      if (attentionSel) attentionSel.value = String(view.attention || '');

      // Legacy views store no sort and retain the current table sort.
      const previousSort = sortSel?.value;
      const previousOrder = orderSel?.value;
      if (sortSel && Array.from(sortSel.options || []).some((o) => o.value === view.sort)) sortSel.value = view.sort;
      if (orderSel && ['asc', 'desc'].includes(view.order)) orderSel.value = view.order;

      syncSelectionState('hostSearchQuery', hostSearchQuery);
      syncSelectionState('labelEnvFilter', labelEnv);
      syncSelectionState('labelRoleFilter', labelRole);
      syncSelectionState('labelOwnerFilter', labelOwner);
      setPatch({ hostSearchQuery, labelEnvFilter: labelEnv, labelRoleFilter: labelRole, labelOwnerFilter: labelOwner });
      if (st().vulnFilterLabel || st().vulnFilteredAgentIds) clearVulnerability(false);
      applyHostFilters();
      if (previousSort !== sortSel?.value || previousOrder !== orderSel?.value) reloadHosts();

      if (options.setUrl !== false) setViewInUrl(String(options.viewName || view.name || ''), options.owner);
    }

    function clearSavedViewSelection() {
      if (savedViewSelectEl) savedViewSelectEl.value = '';
      setViewInUrl('');
      syncSavedViewPermissionControls(null);
      setSavedViewStatus('', null);
    }

    function markSavedViewEdited() {
      if (!savedViewSelectEl?.value) return;
      setViewInUrl('');
      setSavedViewStatus('View changed. Save current to keep these settings.', null);
    }

    sortSel?.addEventListener('change', markSavedViewEdited);
    orderSel?.addEventListener('change', markSavedViewEdited);

    function updateSearch() {
      const val = searchEl?.value || '';
      syncSelectionState('hostSearchQuery', val);
      setPatch({ hostSearchQuery: val });
      markSavedViewEdited();
      applyHostFilters();
    }
    searchEl?.addEventListener('input', updateSearch);

    function onLabelsChanged() {
      const env = envSel?.value || '';
      const role = roleSel?.value || '';
      const owner = ownerSel?.value || '';
      syncSelectionState('labelEnvFilter', env);
      syncSelectionState('labelRoleFilter', role);
      syncSelectionState('labelOwnerFilter', owner);
      setPatch({ labelEnvFilter: env, labelRoleFilter: role, labelOwnerFilter: owner });
      markSavedViewEdited();
      applyHostFilters();
    }
    envSel?.addEventListener('change', onLabelsChanged);
    roleSel?.addEventListener('change', onLabelsChanged);
    ownerSel?.addEventListener('change', onLabelsChanged);
    for (const control of [teamSel, distributionSel, statusSel, attentionSel]) {
      control?.addEventListener('change', onLabelsChanged);
    }
    labelsClearBtn?.addEventListener('click', () => {
      for (const control of [envSel, roleSel, ownerSel, teamSel]) if (control) control.value = '';
      onLabelsChanged();
      clearSavedViewSelection();
    });
    clearAllBtn?.addEventListener('click', () => {
      if (searchEl) searchEl.value = '';
      syncSelectionState('hostSearchQuery', '');
      setPatch({ hostSearchQuery: '' });
      for (const [control] of facetControls) if (control) control.value = '';
      clearVulnerability(false);
      onLabelsChanged();
      clearSavedViewSelection();
      searchEl?.focus();
    });

    savedViewSaveBtn?.addEventListener('click', async function (e) {
      e.preventDefault();
      const name = String(savedViewNameEl?.value || '').trim();
      if (!name) {
        setSavedViewStatus('Enter a name first.', 'error');
        return;
      }
      const current = captureCurrentView();
      try {
        const r = await fetch('/auth/views', {
          method: 'POST',
          credentials: 'include',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            scope: 'hosts',
            name,
            payload: current,
            is_shared: !!(savedViewSharedEl && !savedViewSharedEl.disabled && savedViewSharedEl.checked),
            is_default_startup: !!(savedViewDefaultEl && !savedViewDefaultEl.disabled && savedViewDefaultEl.checked),
          }),
        });
        if (!r.ok) throw new Error(`save failed (${r.status})`);
        await fetchSavedViews();
        refreshSavedViewsUi();
        const saved = (savedViewsCache || []).find((it) => it && it.name === name && !!it.can_edit);
        if (savedViewSelectEl && saved) {
          savedViewSelectEl.value = viewKey(saved);
          setViewInUrl(saved.name, saved.owner_username);
          syncSavedViewPermissionControls(saved);
        }
        setSavedViewStatus(`Saved view "${name}".`, 'success');
      } catch (err) {
        setSavedViewStatus((err && err.message) ? err.message : 'Failed to save view', 'error');
      }
    });

    savedViewDeleteBtn?.addEventListener('click', async function (e) {
      e.preventDefault();
      const key = String(savedViewSelectEl?.value || '').trim();
      if (!key) {
        setSavedViewStatus('Select a saved view to delete.', 'error');
        return;
      }
      const view = (savedViewsCache || []).find((it) => viewKey(it) === key);
      if (!view) {
        setSavedViewStatus('Saved view not found.', 'error');
        return;
      }
      try {
        const r = await fetch('/auth/views', {
          method: 'DELETE',
          credentials: 'include',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ scope: 'hosts', name: String(view.name || ''), owner_username: String(view.owner_username || '') }),
        });
        if (!r.ok) throw new Error(`delete failed (${r.status})`);
        await fetchSavedViews();
        refreshSavedViewsUi();
        clearSavedViewSelection();
        if (savedViewNameEl) savedViewNameEl.value = '';
        setSavedViewStatus(`Deleted view "${String(view.name || '')}".`, 'success');
      } catch (err) {
        setSavedViewStatus((err && err.message) ? err.message : 'Failed to delete view', 'error');
      }
    });

    savedViewSelectEl?.addEventListener('change', function () {
      const key = String(savedViewSelectEl?.value || '').trim();
      if (!key) {
        clearSavedViewSelection();
        return;
      }
      const view = (savedViewsCache || []).find((it) => viewKey(it) === key);
      if (!view) return;
      if (savedViewNameEl) savedViewNameEl.value = String(view.name || '');
      syncSavedViewPermissionControls(view);
      applySavedView(view.payload || {}, { viewName: view.name, owner: view.owner_username });
      setSavedViewStatus(`Applied view "${view.name}".`, 'success');
    });

    (async () => {
      try {
        await fetchSavedViews();
        refreshSavedViewsUi();

        let target = null;
        try {
          const { searchParams } = new URL(window.location.href);
          const name = searchParams.get('view');
          const owner = searchParams.get('viewOwner');
          if (name) target = savedViewsCache.find((view) => view.name === name && (!owner || view.owner_username === owner));
        } catch (_) { }

        if (!target) {
          target = (savedViewsCache || []).find((it) => !!it?.can_edit && !!it?.is_default_startup) || null;
        }

        if (target) {
          applySavedView(target.payload || {}, { viewName: target.name, owner: target.owner_username });
          if (savedViewSelectEl) savedViewSelectEl.value = viewKey(target);
          if (savedViewNameEl) savedViewNameEl.value = String(target.name || '');
          syncSavedViewPermissionControls(target);
          setSavedViewStatus(`Applied view "${String(target.name || '')}".`, 'success');
        }
      } catch (_) {
        setSavedViewStatus('Saved views unavailable.', 'error');
      }
    })();

    return { renderFilterChips, setVulnOpen };
  }

  w.phase3HostFiltersUi = { initHostFiltersUi };
})(window);
