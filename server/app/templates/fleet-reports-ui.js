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

  function initCvePatchHistory(ctx) {
    const form = document.getElementById('reports-cve-history-form');
    if (!form) return () => {};
    const field = (name) => document.getElementById(`reports-cve-history-${name}`);
    const htmlReport = field('html');
    const pdfReport = field('pdf');
    const actions = field('exports');
    const matchingActions = field('matching-actions');
    const selectedActions = field('selected-actions');
    const selection = field('selection');
    const selectPage = field('select-page');
    const body = field('body');
    const status = field('status');
    const pages = field('pages');
    const previous = field('prev');
    const next = field('next');
    const limit = 50;
    const selected = new Set();
    const blankFilters = { cve: '', host: '', distribution: '' };
    let filters = blankFilters;
    let offset = 0;
    let total = 0;
    let loading = false;
    let requestId = 0;

    const visibleCheckboxes = () => Array.from(body.querySelectorAll('[data-history-record]'));
    const timeZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const readFilters = () => ({
      cve: field('query').value.trim().toUpperCase(),
      host: field('host').value.trim(),
      distribution: field('distribution').value.trim(),
    });

    function syncSelection() {
      const visible = visibleCheckboxes();
      const count = visible.filter(box => {
        box.checked = selected.has(box.value);
        return box.checked;
      }).length;
      selectPage.disabled = !visible.length;
      selectPage.checked = count > 0 && count === visible.length;
      selectPage.indeterminate = count > 0 && count < visible.length;
      actions.hidden = loading || (!total && !selected.size);
      matchingActions.hidden = selected.size > 0;
      selectedActions.hidden = selected.size === 0;
      selection.textContent = selected.size
        ? `${selected.size} selected`
        : `All ${total} matching records`;
    }

    async function load(query, start = 0) {
      const id = ++requestId;
      if (Object.keys(query).some(key => query[key] !== filters[key])) selected.clear();
      filters = query;
      offset = start;
      total = 0;
      loading = true;
      pages.hidden = true;
      body.innerHTML = '';
      syncSelection();
      if (filters.cve && !/^CVE-\d{4}-\d{4,}$/.test(filters.cve)) {
        status.classList?.remove('is-busy');
        status.textContent = 'Enter a CVE ID such as CVE-2026-66046.';
        loading = false;
        return;
      }
      window.showActivity(status, 'Loading patch history…', 'Matching CVE fixes and installation times will appear below.');
      try {
        const params = new URLSearchParams({ ...filters, limit: String(limit), offset: String(offset) });
        const response = await fetch(`/reports/cve-patch-history?${params}`, { credentials: 'include' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = await response.json();
        if (id !== requestId) return;
        const rows = data.items || [];
        total = data.total;
        const reportParams = new URLSearchParams({ ...filters, tz: timeZone() });
        htmlReport.href = `/reports/cve-patch-history.html?${reportParams}`;
        pdfReport.href = `/reports/cve-patch-history.pdf?${reportParams}`;
        const results = {
          applied: ['Packages upgraded', 'status-ok'],
          rolled_back: ['Update rolled back', 'status-warn'],
          unconfirmed: ['Review required', 'status-error'],
          no_change: ['No package changes', 'status-muted'],
          failed: ['Failed', 'status-error'],
          completed: ['Completed, change unverified', 'status-warn'],
        };
        body.innerHTML = rows.map((row) => {
          const [label, style] = results[row.outcome] || results.completed;
          const stamp = row.installed_at || row.finished_at;
          const date = new Date(stamp);
          const event = row.installed_at ? 'Installed' : 'Job finished';
          const distro = [row.os_id, row.os_version].filter(Boolean).join(' ') ||
            ({ apt: 'Debian family (APT)', rpm: 'RPM family' })[row.package_manager] || '—';
          return `<tr>
            <td><input type="checkbox" data-history-record value="${esc(row.record_id)}" aria-label="Select ${esc(row.cve)} on ${esc(row.hostname)}" /></td>
            <td><time datetime="${esc(stamp)}" title="${esc(stamp)}">${esc(date.toLocaleString())}</time><div class="status-muted">${event}</div></td>
            <td><code>${esc(row.cve)}</code></td>
            <td><b>${esc(row.hostname)}</b>${row.ip_address ? `<div class="status-muted">${esc(row.ip_address)}</div>` : ''}${row.host_removed ? '<div class="status-muted">Removed from inventory</div>' : ''}</td>
            <td>${esc(distro)}</td>
            <td>${row.packages.map(pkg => `<code>${esc(pkg)}</code>`).join('<br>') || '—'}${row.before_version ? `<div class="status-muted">${esc(row.before_version)} → ${esc(row.after_version)}</div>` : ''}</td>
            <td><span class="${style}">${esc(label)}</span></td>
            <td>${row.source === 'portal' ? 'Portal' : esc(row.source)}</td>
            <td>${esc(row.initiated_by)}</td>
            <td>${row.job_id ? `<button class="btn" type="button" data-cve-history-job="${esc(row.job_id)}">View job</button>` : '—'}</td>
          </tr>`;
        }).join('');
        status.textContent = rows.length
          ? `${offset + 1}–${offset + rows.length} of ${total} records`
          : 'No matching CVE patch history found.';
        previous.disabled = offset === 0;
        next.disabled = offset + rows.length >= total;
        pages.hidden = previous.disabled && next.disabled;
        loading = false;
        syncSelection();
      } catch (e) {
        if (id === requestId) {
          loading = false;
          status.textContent = 'Could not load CVE patch history.';
        }
      } finally {
        if (id === requestId) status.classList?.remove('is-busy');
      }
    }

    async function downloadSelection(button) {
      const format = button.dataset.historyExport;
      const snapshot = { ...filters, tz: timeZone(), format, record_ids: Array.from(selected) };
      button.disabled = true;
      button.classList?.add('is-busy');
      try {
        const response = await fetch('/reports/cve-patch-history/export', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': ctx.getCookie?.('fleet_csrf') || '' },
          body: JSON.stringify(snapshot),
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement('a');
        link.href = url;
        link.download = `${snapshot.cve || 'cve'}-patch-report.${format}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (error) {
        ctx.showToast?.('Could not export the selected CVE history.', 'error');
      } finally {
        button.classList?.remove('is-busy');
        button.disabled = false;
      }
    }

    form.addEventListener('submit', (event) => {
      event.preventDefault();
      void load(readFilters());
    });
    form.addEventListener('reset', () => {
      selected.clear();
      void load(blankFilters);
    });
    previous.addEventListener('click', () => { void load(filters, Math.max(0, offset - limit)); });
    next.addEventListener('click', () => { void load(filters, offset + limit); });
    body.addEventListener('change', (event) => {
      const box = event.target.closest('[data-history-record]');
      if (!box) return;
      if (box.checked) selected.add(box.value);
      else selected.delete(box.value);
      syncSelection();
    });
    selectPage.addEventListener('change', () => {
      for (const box of visibleCheckboxes()) {
        if (selectPage.checked) selected.add(box.value);
        else selected.delete(box.value);
      }
      syncSelection();
    });
    field('clear-selection').addEventListener('click', () => {
      selected.clear();
      syncSelection();
    });
    selectedActions.querySelectorAll('[data-history-export]').forEach(button => {
      button.addEventListener('click', () => { void downloadSelection(button); });
    });
    body.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-cve-history-job]');
      if (button) window.openJobDetailModal?.(button.dataset.cveHistoryJob);
    });
    return () => load(readFilters());
  }

  function initPackageHistory() {
    const field = (name) => document.getElementById(`reports-pkg-history-${name}`);
    const form = field('form');
    if (!form) return () => {};
    const status = field('status');
    const pageSize = 50;
    let filters = new URLSearchParams({ tz: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' });
    let offset = 0;
    let request = 0;

    async function load(start = offset) {
      const id = ++request;
      offset = start;
      window.showActivity(status, 'Loading package history…', 'Matching package changes and installation times will appear below.');
      field('body').innerHTML = '';
      field('exports').hidden = true;
      field('pages').hidden = true;
      try {
        const query = new URLSearchParams(filters);
        query.set('limit', String(pageSize));
        query.set('offset', String(offset));
        const response = await fetch(`/reports/package-history?${query}`, { credentials: 'include' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const { items, total, hosts, export_limit: exportLimit } = await response.json();
        if (id !== request) return;
        field('body').innerHTML = items.map(row => {
          const stamp = new Date(row.occurred_at);
          const versions = [row.before_version, row.after_version].map(version => esc(version || '—'));
          const transaction = row.transaction_id ? `<div class="status-muted">Transaction ${esc(row.transaction_id)}</div>` : '';
          const count = row.dependency_count;
          const dependencyLabel = `+ ${count} ${count === 1 ? 'dependency' : 'dependencies'}`;
          let dependencies = '';
          if (row.dependencies?.length) {
            dependencies = `<details class="report-history-dependencies">
              <summary title="Dependencies installed in the same transaction">${dependencyLabel}</summary>
              <ul>${row.dependencies.map(name => `<li><code>${esc(name)}</code></li>`).join('')}</ul>
            </details>`;
          } else if (count) {
            dependencies = `<div class="report-history-dependencies status-muted" title="Search by package name to see dependency names">${dependencyLabel}</div>`;
          }
          return `<tr>
            <td><time datetime="${esc(row.occurred_at)}" title="${esc(row.occurred_at)}">${esc(stamp.toLocaleString())}</time></td>
            <td><b>${esc(row.hostname)}</b>${row.ip_address ? `<div class="status-muted">${esc(row.ip_address)}</div>` : ''}</td>
            <td>${esc(row.distribution)}</td>
            <td><code>${esc(row.package)}</code>${row.arch ? `<div class="status-muted">${esc(row.arch)}</div>` : ''}${dependencies}</td>
            <td>${esc(row.action_label)}</td>
            <td><code>${versions.join(' → ')}</code></td>
            <td>${esc(row.source)}${transaction}</td>
            <td>${esc(row.initiated_by)}</td>
          </tr>`;
        }).join('');
        status.textContent = items.length
          ? `${offset + 1}–${offset + items.length} of ${total} records · ${hosts} ${hosts === 1 ? 'host' : 'hosts'}`
          : 'No matching package events. History appears after agents upload available package logs.';
        if (total > exportLimit) status.textContent += `. Refine the search to export up to ${exportLimit} records.`;
        field('html').href = `/reports/package-history.html?${filters}`;
        field('pdf').href = `/reports/package-history.pdf?${filters}`;
        field('exports').hidden = !total || total > exportLimit;
        field('prev').disabled = offset === 0;
        field('next').disabled = offset + pageSize >= total;
        field('pages').hidden = total <= pageSize && offset === 0;
      } catch (error) {
        if (id === request) status.textContent = `Could not load package history (${error.message}).`;
      } finally {
        if (id === request) status.classList?.remove('is-busy');
      }
    }

    function search() {
      const next = new URLSearchParams({ tz: filters.get('tz') });
      for (const [name, value] of new FormData(form)) {
        if (value.trim()) next.set(name, value.trim());
      }
      if (next.has('since') && next.has('until') && next.get('since') > next.get('until')) {
        ++request;
        status.classList?.remove('is-busy');
        status.textContent = 'Choose a start date on or before the end date.';
        field('body').innerHTML = '';
        field('exports').hidden = true;
        field('pages').hidden = true;
        return;
      }
      filters = next;
      void load(0);
    }

    form.addEventListener('submit', (event) => {
      event.preventDefault();
      search();
    });
    form.addEventListener('reset', () => setTimeout(search, 0));
    field('prev').addEventListener('click', () => { void load(Math.max(0, offset - pageSize)); });
    field('next').addEventListener('click', () => { void load(offset + pageSize); });
    return load;
  }

  function initHistoryTabs(loadCve, loadPackages) {
    const tabs = Array.from(document.querySelectorAll('.report-history-tabs [role="tab"]'));
    let activeIndex = 0;
    const loaders = [loadCve, loadPackages];
    function select(index) {
      if (index === activeIndex) return;
      activeIndex = index;
      tabs.forEach((tab, i) => {
        const selected = i === index;
        tab.setAttribute('aria-selected', String(selected));
        tab.tabIndex = selected ? 0 : -1;
        tab.classList.toggle('btn-primary', selected);
        document.getElementById(tab.getAttribute('aria-controls')).hidden = !selected;
      });
      void loaders[index]();
    }
    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => select(index));
      tab.addEventListener('keydown', (event) => {
        const indices = { ArrowLeft: 1 - index, ArrowRight: 1 - index, Home: 0, End: 1 };
        if (!Object.hasOwn(indices, event.key)) return;
        event.preventDefault();
        select(indices[event.key]);
        tabs[indices[event.key]].focus();
      });
    });
    return () => loaders[activeIndex]();
  }

  async function loadHighSeverityCveReport(ctx, showToastOnManual = false) {
    const bodyEl = document.getElementById('reports-cve-table-body');
    const statusEl = document.getElementById('reports-cve-status');
    const minSeverity = String(document.getElementById('reports-cve-min-severity')?.value || '7.0').trim() || '7.0';
    if (!bodyEl) return;
    bodyEl.innerHTML = '';
    window.showActivity(statusEl, 'Loading CVE report…', 'Matching vulnerabilities will appear below.');
    try {
      const qs = new URLSearchParams({ min_severity: minSeverity, sort: 'severity', order: 'desc', limit: '200' }).toString();
      const r = await fetch(`/reports/cve-high-severity?${qs}`, { credentials: 'include' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const data = await r.json();
      const items = Array.isArray(data?.items) ? data.items : [];
      if (!items.length) {
        bodyEl.innerHTML = '<tr><td colspan="10" class="status-ok" style="text-align:center;">No high severity CVEs found on online hosts.</td></tr>';
      } else {
        bodyEl.innerHTML = items.map((it) => {
          const sev = Number(it?.severity || 0);
          const sevCls = sev >= 9 ? 'status-error' : 'status-warn';
          const remediation = it.candidate_fixes === true ? 'Upgrade fixes' : (it.candidate_fixes === false ? 'No fixed candidate' : 'Candidate unknown');
          const remediationCls = it.candidate_fixes === true ? 'status-ok' : (it.candidate_fixes === false ? 'status-error' : 'status-warn');
          return `<tr>
            <td><b>${esc(it.hostname || it.agent_id || '')}</b><div class="status-muted">${esc(it.agent_id || '')}</div></td>
            <td><code>${esc(it.package_name || '')}</code></td>
            <td>${(Array.isArray(it.cve_ids) ? it.cve_ids : []).map((cve) => `<a href="https://ubuntu.com/security/${encodeURIComponent(cve)}" target="_blank" rel="noopener noreferrer"><code>${esc(cve)}</code></a>`).join('<br>') || '-'}</td>
            <td style="text-align:right;"><span class="${sevCls}">${esc(sev.toFixed ? sev.toFixed(1) : sev)}</span></td>
            <td style="text-align:right;">${esc(it.cve_count || 0)}</td>
            <td><code>${esc(it.installed_version || '')}</code></td>
            <td><code>${esc(it.candidate_version || '-')}</code></td>
            <td><span class="${remediationCls}">${esc(remediation)}</span></td>
            <td><code>${esc(it.fixed_version || '')}</code></td>
            <td>${esc(it.release || '')}</td>
          </tr>`;
        }).join('');
      }
      if (statusEl) statusEl.textContent = `${items.length} finding${items.length === 1 ? '' : 's'} shown`;
      if (showToastOnManual && typeof ctx.showToast === 'function') ctx.showToast('CVE report refreshed', 'success');
    } catch (e) {
      console.error('[loadHighSeverityCveReport failed]', e);
      bodyEl.innerHTML = '<tr><td colspan="10" class="status-error" style="text-align:center;">Failed to load CVE report.</td></tr>';
      if (statusEl) statusEl.textContent = 'Load failed';
      if (showToastOnManual && typeof ctx.showToast === 'function') ctx.showToast('Failed to load CVE report', 'error');
    } finally {
      statusEl?.classList?.remove('is-busy');
    }
  }

  function initReportsControls(ctx) {
    const loadHistory = initHistoryTabs(initCvePatchHistory(ctx), initPackageHistory());
    document.getElementById('reports-cve-refresh')?.addEventListener('click', (e) => {
      e.preventDefault();
      void loadHighSeverityCveReport(ctx, true);
    });

    document.getElementById('reports-cve-html')?.addEventListener('click', (e) => {
      e.preventDefault();
      const minSeverity = String(document.getElementById('reports-cve-min-severity')?.value || '7.0').trim() || '7.0';
      const qs = new URLSearchParams({ min_severity: minSeverity, sort: 'severity', order: 'desc' }).toString();
      window.open(`/reports/cve-high-severity.html?${qs}`, '_blank', 'noopener');
    });

    const btn = document.getElementById('reports-user-presence-open');
    if (btn) {
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        const u = String(document.getElementById('reports-user-presence-username')?.value || '').trim();
        const exact = !!document.getElementById('reports-user-presence-exact')?.checked;
        const liveScan = !!document.getElementById('reports-user-presence-live')?.checked;
        if (!u) {
          if (typeof ctx.showToast === 'function') ctx.showToast('Enter username', 'error');
          return;
        }
        const qs = new URLSearchParams({ username: u, exact: String(exact), live_scan: String(liveScan) }).toString();
        window.open(`/reports/user-presence.html?${qs}`, '_blank', 'noopener');
      });
    }

    document.getElementById('nav-reports')?.addEventListener('click', () => {
      void loadHistory();
      void loadHighSeverityCveReport(ctx, false);
    });
  }

  window.fleetReportsUi = {
    initReportsControls,
    loadHighSeverityCveReport,
  };
})();
