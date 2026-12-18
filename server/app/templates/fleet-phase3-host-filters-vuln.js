(function (w) {
  function initHostFiltersVuln(ctx) {
    const api = ctx || {};
    const getState = typeof api.getState === 'function' ? api.getState : function () { return {}; };
    const setState = typeof api.setState === 'function' ? api.setState : function () { };
    const syncSelectionState = typeof api.syncSelectionState === 'function' ? api.syncSelectionState : function (_, v) { return v; };
    const applyHostFilters = typeof api.applyHostFilters === 'function' ? api.applyHostFilters : function () { };
    const pollJob = typeof api.pollJob === 'function' ? api.pollJob : async function () { return null; };
    const escapeHtml = typeof api.escapeHtml === 'function' ? api.escapeHtml : function (v) { return String(v || ''); };
    const matchesGlob = typeof api.matchesGlob === 'function' ? api.matchesGlob : function () { return false; };
    const setVulnOpen = typeof api.setVulnOpen === 'function' ? api.setVulnOpen : function () { };

    const cveEl = document.getElementById('vuln-cve');
    const pkgEl = document.getElementById('vuln-package');
    const verEl = document.getElementById('vuln-version');
    const applyBtn = document.getElementById('vuln-apply');
    const clearBtn = document.getElementById('vuln-clear');
    const statusEl = document.getElementById('vuln-status');
    const liveBtn = document.getElementById('vuln-check-live');
    const upgradeBtn = document.getElementById('upgrade-selected');
    const upgradeStatusEl = document.getElementById('upgrade-status');
    const progressCard = document.getElementById('hosts-package-progress');
    const upgradeProgressEl = document.getElementById('upgrade-progress');
    const verificationEl = document.getElementById('upgrade-verification');
    const cvePackagesPanel = document.getElementById('cve-packages-panel');
    const cvePackagesList = document.getElementById('cve-packages-list');
    const cvePlanSummaryEl = document.getElementById('cve-plan-summary');

    const getLiveTargets = api.getLiveTargets || (() => (st().allHosts || []).map((host) => host.agent_id));
    const canCheckLive = () => api.getCurrentPermissions ? !!api.getCurrentPermissions()?.can_manage_packages : true;
    const reviewHostTargets = api.reviewHostTargets || (async () => true);
    const validCve = /^CVE-\d{4}-\d{4,}$/;
    let lookupRequest = 0;
    let lookupInProgress = false;
    let upgradeInProgress = false;

    function st() { return getState() || {}; }
    function setPatch(patch) { setState(patch || {}); }

    function normalizePackageToken(raw) {
      let s = String(raw || '').trim();
      if (!s) return '';
      if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) s = s.slice(1, -1).trim();
      const annIdx = s.indexOf(' (');
      if (annIdx > 0) s = s.slice(0, annIdx).trim();
      if (/\s/.test(s)) return '';
      if (!/^[a-z0-9][a-z0-9+._:~-]*$/i.test(s)) return '';
      return s;
    }

    function renderCvePackagesPanel(cve) {
      const state = st();
      if (!cvePackagesPanel || !cvePackagesList) return;
      if (!cve || !state.lastCveCheck || state.lastCveCheck.cve !== cve || !Array.isArray(state.lastCveUnionPackages) || state.lastCveUnionPackages.length === 0) {
        cvePackagesPanel.style.display = 'none';
        cvePackagesList.innerHTML = '';
        if (cvePlanSummaryEl) cvePlanSummaryEl.innerHTML = '';
        setPatch({ selectedCvePackages: new Set() });
        return;
      }

      cvePackagesPanel.style.display = 'block';
      const selected = state.selectedCvePackages instanceof Set
        ? new Set(state.selectedCvePackages)
        : new Set(state.lastCveUnionPackages);
      setPatch({ selectedCvePackages: selected });

      cvePackagesList.innerHTML = state.lastCveUnionPackages.map(function (p) {
        const checked = selected.has(p);
        return '<label style="display:flex;gap:0.5rem;align-items:center;">' +
          '<input type="checkbox" class="cve-pkg-cb" data-pkg="' + escapeHtml(p) + '" ' + (checked ? 'checked' : '') + ' />' +
          '<span style="font-family:ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;font-size:0.9rem;">' + escapeHtml(p) + '</span>' +
          '</label>';
      }).join('');

      cvePackagesList.querySelectorAll('input.cve-pkg-cb[data-pkg]').forEach(function (cb) {
        cb.addEventListener('change', function () {
          const p = cb.getAttribute('data-pkg');
          if (!p) return;
          const cur = new Set((st().selectedCvePackages || new Set()));
          if (cb.checked) cur.add(p); else cur.delete(p);
          setPatch({ selectedCvePackages: cur });
          updateUpgradeControls();
        });
      });
    }

    function getCveUpgradePlan(state, cve) {
      const packagesByAgent = Object.create(null);
      const checksNeeded = [];
      const check = state.lastCveCheck;
      if (!cve || check?.cve !== cve) return { packagesByAgent, checksNeeded };

      const selected = state.selectedAgentIds;
      const savedAffected = new Set(check.savedAffectedAgentIds || []);
      for (const aid of getLiveTargets()) {
        if (selected?.size && !selected.has(aid)) continue;
        const result = Object.hasOwn(check.resultsByAgentId, aid) ? check.resultsByAgentId[aid] : null;
        if (result?.affected) {
          const packages = result.packages.filter((pkg) => state.selectedCvePackages?.has(pkg));
          if (packages.length) packagesByAgent[aid] = packages;
        } else if (savedAffected.has(aid)) {
          checksNeeded.push(aid);
        }
      }
      return { packagesByAgent, checksNeeded };
    }

    function updateUpgradeControls() {
      const state = st();
      const pkgName = (pkgEl?.value || '').trim();
      const cve = (cveEl?.value || '').trim().toUpperCase();
      const totalSelected = (state.selectedAgentIds || new Set()).size;
      const lastRendered = Array.isArray(state.lastRenderedAgentIds) ? state.lastRenderedAgentIds : [];
      const selectedIds = state.selectedAgentIds || new Set();
      const visibleSelected = lastRendered.filter(function (aid) { return selectedIds.has(aid); }).length;

      renderCvePackagesPanel(cve);
      const { packagesByAgent, checksNeeded } = getCveUpgradePlan(state, cve);
      const entries = Object.entries(packagesByAgent);
      const needsCheck = cve && !entries.length && checksNeeded.length > 0;
      const canRun = cve ? entries.length > 0 || needsCheck : totalSelected > 0 && !!normalizePackageToken(pkgName);
      const busy = lookupInProgress || upgradeInProgress;
      if (upgradeBtn) {
        upgradeBtn.textContent = cve ? (needsCheck ? 'Check for a fix' : 'Review CVE fix…') : 'Review package upgrade…';
        upgradeBtn.disabled = !canCheckLive() || !canRun || busy;
      }
      if (applyBtn) applyBtn.disabled = busy;
      if (liveBtn) liveBtn.disabled = !canCheckLive() || !validCve.test(cve) || busy;
      if (clearBtn) clearBtn.disabled = upgradeInProgress || !(cve || pkgName || verEl?.value || state.vulnFilterLabel);
      for (const field of [pkgEl, cveEl, verEl]) {
        if (field) field.disabled = upgradeInProgress;
      }

      if (cvePlanSummaryEl) {
        const rows = entries.map(([aid, packages]) =>
          '<div><code>' + escapeHtml(aid) + '</code> · ' + packages.length + ' package(s)</div>'
        ).join('');
        cvePlanSummaryEl.innerHTML = rows ? '<details><summary>Per-host package counts</summary>' + rows + '</details>' : '';
      }

      if (!upgradeStatusEl) return;
      if (!canCheckLive()) {
        upgradeStatusEl.textContent = 'Operator or admin access is required to apply package updates.';
      } else if (!cve) {
        const selection = 'Selected: ' + visibleSelected + ' visible / ' + totalSelected + ' total host(s).';
        upgradeStatusEl.textContent = selection + (pkgName ? ' Package: ' + pkgName : ' Enter a CVE or package name.');
      } else if (entries.length) {
        const count = entries.length;
        const packages = state.selectedCvePackages?.size || 0;
        const scope = totalSelected ? 'selected online' : 'matching online';
        upgradeStatusEl.textContent = `CVE: ${cve}. Ready to review ${count} ${scope} host(s). Packages selected: ${packages}.`;
      } else if (needsCheck) {
        upgradeStatusEl.textContent = `Check ${checksNeeded.length} affected online host(s) for an available fix.`;
      } else if (state.lastCveCheck?.cve !== cve) {
        upgradeStatusEl.textContent = 'Search for this CVE to find affected hosts.';
      } else if (state.lastCveUnionPackages?.length && !state.selectedCvePackages?.size) {
        upgradeStatusEl.textContent = 'Select at least one package to review the fix.';
      } else {
        upgradeStatusEl.textContent = totalSelected
          ? 'No fixes ready for the selected hosts. Select a matching online host or clear the selection.'
          : 'No matching online hosts have a fix ready to review.';
      }
    }

    async function applyVulnFilter(live = false, agentIds = null) {
      const cve = (cveEl?.value || '').trim().toUpperCase();
      const name = (pkgEl?.value || '').trim();
      const version = (verEl?.value || '').trim();
      if (!cve && !name) {
        if (statusEl) statusEl.textContent = 'Enter a CVE or a package name.';
        return;
      }
      if (cve && !validCve.test(cve)) {
        if (statusEl) statusEl.textContent = 'Enter a CVE identifier like CVE-2021-45105.';
        return;
      }

      const request = ++lookupRequest;
      lookupInProgress = true;
      w.showActivity(statusEl, live ? 'Running live CVE check…' : 'Searching inventory…',
        live ? 'Contacting matching online hosts.' : 'Matching hosts will appear in the table below.');
      updateUpgradeControls();

      try {
        let rows = [];
        if (!cve || !live || agentIds) {
          const params = cve ? new URLSearchParams({ cve, affected: 'false' }) : new URLSearchParams({ name });
          if (!cve && version) params.set('version', version);
          const resp = await fetch((cve ? '/search/cve?' : '/search/packages?') + params);
          if (!resp.ok) throw new Error(resp.statusText);
          rows = await resp.json();
          if (request !== lookupRequest) return;
        }
        // Saved names are display evidence only. A fix still needs a live check.
        const watchByAgent = live && !agentIds && st().lastCveCheck?.cve === cve
          ? new Map(st().lastCveCheck.watchByAgent) : new Map();
        const savedPackagesByAgent = new Map();
        for (const row of rows) {
          if (row.watch) watchByAgent.set(row.agent_id, row.watch);
          if (!cve && row.watch_matches?.length) {
            const matches = watchByAgent.get(row.agent_id) || new Map();
            for (const match of row.watch_matches) matches.set(match.id, match.label);
            watchByAgent.set(row.agent_id, matches);
          }
          if (cve && row.affected && Array.isArray(row.packages)) {
            savedPackagesByAgent.set(row.agent_id, row.packages.map(normalizePackageToken).filter(Boolean));
          }
        }
        const recordedIds = new Set(rows.map((row) => row.agent_id));
        const targets = cve && canCheckLive()
          ? (agentIds || getLiveTargets()).filter((id) => live || !recordedIds.has(id))
          : [];
        if (cve && (live || targets.length)) {
          if (!canCheckLive()) throw new Error('This account can only view saved CVE results.');
          if (!targets.length) throw new Error('No online hosts match the current filters.');
          const resp0 = await fetch('/jobs/cve-check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agent_ids: targets, cve: cve }) });
          if (request !== lookupRequest) return;
          if (!resp0.ok) {
            let msg = resp0.statusText;
            try { const err = await resp0.json(); msg = err.detail || err.message || msg; } catch (_) { }
            throw new Error(msg);
          }
          const { job_id: jobId } = await resp0.json();
          if (request !== lookupRequest) return;
          w.showActivity(statusEl, `Checking ${cve} on ${targets.length} online ${targets.length === 1 ? 'host' : 'hosts'}…`,
            'The host list and available fixes will update automatically when the check finishes.');
          const data = await pollJob(jobId, null, 180000);
          if (request !== lookupRequest) return;
          const checkedIds = new Set(targets);
          const resultsByAgentId = Object.create(null);
          const previous = st().lastCveCheck;
          if (agentIds && previous?.cve === cve) {
            for (const [aid, result] of Object.entries(previous.resultsByAgentId)) {
              if (!checkedIds.has(aid)) resultsByAgentId[aid] = result;
            }
          }
          let newlyAffected = 0;
          let awaitingFix = 0;
          let noUpdate = 0;
          let installedAdvisory = 0;
          for (const r of (data?.runs || [])) {
            if (!checkedIds.has(r.agent_id) || r.status !== 'success' || !r.stdout) continue;
            try {
              const j = JSON.parse(r.stdout);
              const pkgs = Array.isArray(j?.packages)
                ? j.packages.map(normalizePackageToken).filter(Boolean)
                : [];
              const affected = j?.affected === true && pkgs.length > 0;
              const isWaiting = j?.status === 'awaiting_fix';
              if (isWaiting) awaitingFix += 1;
              if (j?.status === 'no_update') noUpdate += 1;
              if (j?.status === 'fix_installed') installedAdvisory += 1;
              resultsByAgentId[r.agent_id] = { affected, isWaiting, packages: Array.from(new Set(pkgs)) };
              if (affected) newlyAffected += 1;
            } catch (_) { }
          }
          const affectedIds = Object.keys(resultsByAgentId).filter((aid) => resultsByAgentId[aid].affected);
          const union = new Set();
          affectedIds.forEach(function (aid) {
            const pk = Array.isArray(resultsByAgentId?.[aid]?.packages) ? resultsByAgentId[aid].packages : [];
            pk.forEach(function (p) { if (p) union.add(p); });
          });

          const unionPkgs = Array.from(union).sort();
          const savedAffectedAgentIds = rows.filter((row) => row.affected && !Object.hasOwn(resultsByAgentId, row.agent_id))
            .map((row) => row.agent_id);
          const waitingIds = Object.keys(resultsByAgentId).filter((aid) => resultsByAgentId[aid].isWaiting);
          const affectedSet = new Set([...affectedIds, ...waitingIds, ...savedAffectedAgentIds, ...watchByAgent.keys()]);
          syncSelectionState('vulnFilteredAgentIds', affectedSet);
          setPatch({
            vulnFilteredAgentIds: affectedSet,
            vulnFilterLabel: `CVE: ${cve} (live)`,
            lastCveCheck: { cve, resultsByAgentId, savedAffectedAgentIds, savedPackagesByAgent, watchByAgent },
            lastCveAffectedAgentIds: affectedIds,
            lastCveUnionPackages: unionPkgs,
            selectedCvePackages: new Set(unionPkgs),
          });
          const unresolved = Math.max(0, targets.length - newlyAffected - awaitingFix - noUpdate - installedAdvisory);
          const waiting = awaitingFix ? ` · Awaiting an available fix on ${awaitingFix}` : '';
          const monitored = watchByAgent.size ? ' · Watchlist matches: ' + watchByAgent.size : '';
          const saved = savedAffectedAgentIds.length ? ` · Saved affected results: ${savedAffectedAgentIds.length}` : '';
          if (statusEl) statusEl.textContent = cve + ' · Fix available on ' + newlyAffected + '/' + targets.length + ' hosts · Installed advisory on ' + installedAdvisory + ' · No installed match on ' + noUpdate + ' · No confirmed result on ' + unresolved + waiting + saved + monitored + '.';
        } else {
          const matches = cve && !rows.length ? null : new Set(rows.filter((row) => !cve || row.affected).map((row) => row.agent_id));
          const affected = [...(matches || [])];
          for (const id of watchByAgent.keys()) matches?.add(id);
          const label = cve ? (matches ? `CVE: ${cve} (last recorded)` : '') : `Package: ${name}${version ? ' ' + version : ''}`;
          syncSelectionState('vulnFilteredAgentIds', matches);
          setPatch({ vulnFilteredAgentIds: matches, vulnFilterLabel: label,
            lastCveCheck: cve || watchByAgent.size
              ? { cve, resultsByAgentId: {}, savedPackagesByAgent, watchByAgent, savedAffectedAgentIds: cve ? affected : [] } : null,
            lastCveAffectedAgentIds: [], lastCveUnionPackages: [], selectedCvePackages: new Set() });
          if (statusEl && cve) {
            const stamps = rows.map((row) => Date.parse(row.checked_at)).filter(Number.isFinite);
            const latest = stamps.length ? ' · Latest result ' + new Date(Math.max(...stamps)).toLocaleString() : '';
            statusEl.textContent = rows.length
              ? `${cve} · Reported affected: ${affected.length}${watchByAgent.size ? ' · Watchlist matches: ' + watchByAgent.size : ''} · Recorded results: ${rows.length}${latest}.`
              : `${cve} · No recorded results. ${canCheckLive() ? 'No online hosts match the current filters.' : 'A live check requires operator or admin access.'}`;
          } else if (statusEl) statusEl.textContent = `Package ${name}: ${matches.size} matching hosts in inventory.`;
        }

        setPatch({ lastPkgVerification: null });
        applyHostFilters();
        setVulnOpen(true);
        return true;
      } catch (e) {
        if (request === lookupRequest && statusEl) statusEl.textContent = 'Search failed: ' + (e.message || e);
      } finally {
        if (request === lookupRequest) {
          lookupInProgress = false;
          statusEl?.classList.toggle('is-busy', false);
          updateUpgradeControls();
        }
      }
    }

    function clearVulnFilter(render = true) {
      ++lookupRequest;
      statusEl?.classList.toggle('is-busy', false);
      lookupInProgress = false;
      syncSelectionState('vulnFilteredAgentIds', null);
      setPatch({ vulnFilteredAgentIds: null, vulnFilterLabel: '', lastPkgVerification: null,
        lastCveCheck: null, lastCveAffectedAgentIds: [], lastCveUnionPackages: [], selectedCvePackages: new Set() });
      if (statusEl) statusEl.textContent = '';
      if (cveEl) cveEl.value = '';
      if (pkgEl) pkgEl.value = '';
      if (verEl) verEl.value = '';
      if (render) applyHostFilters();
      updateUpgradeControls();
    }

    async function pollUpgradeJob(jobId, targets, title, statusNode) {
      const startedAt = Date.now();
      const timeoutMs = 30 * 60 * 1000;
      let intervalMs = 1000;
      let summary = w.summarizeJobRuns([], targets);
      function showRunCounts() {
        const { counts, done, total, allDone } = summary;
        const status = [
          `${done} / ${total} ${total === 1 ? 'host' : 'hosts'} finished`,
          counts.running ? `${counts.running} running` : '',
          counts.queued ? `${counts.queued} queued` : '',
          counts.success ? `${counts.success} succeeded` : '',
          counts.failed ? `${counts.failed} failed` : '',
          counts.cancelled ? `${counts.cancelled} cancelled` : '',
        ].filter(Boolean).join(' · ');
        const outcome = allDone ? (counts.failed || counts.cancelled ? 'failed' : 'success') : 'active';
        w.renderJobProgress(progressCard, { title, jobId, summary, outcome, status });
      }
      showRunCounts();

      while (Date.now() - startedAt < timeoutMs) {
        try {
          const resp = await fetch('/jobs/' + encodeURIComponent(jobId));
          if (!resp.ok) throw new Error(resp.statusText);
          const data = await resp.json();
          const runs = data.runs || [];
          summary = w.summarizeJobRuns(runs, targets);
          showRunCounts();
          if (statusNode) statusNode.textContent = '';
          if (summary.allDone) {
            if (statusNode) {
              const byAgent = new Map();
              runs.forEach(function (r) { byAgent.set(r.agent_id, r); });
              const rowsHtml = targets.map(function (aid) {
                const r = byAgent.get(aid) || { status: 'queued' };
                const st = r.is_cancelled ? 'cancelled' : (r.status || 'queued');
                const stdoutUrl = '/jobs/' + encodeURIComponent(jobId) + '/runs/' + encodeURIComponent(aid) + '/stdout.txt';
                const stderrUrl = '/jobs/' + encodeURIComponent(jobId) + '/runs/' + encodeURIComponent(aid) + '/stderr.txt';
                return '<tr><td><code>' + escapeHtml(aid) + '</code></td><td>' + escapeHtml(st) + '</td><td><a href="' + stdoutUrl + '" target="_blank" rel="noopener noreferrer">stdout</a></td><td><a href="' + stderrUrl + '" target="_blank" rel="noopener noreferrer">stderr</a></td></tr>';
              }).join('');
              statusNode.innerHTML =
                '<details style="margin-top:6px"><summary>Per-host logs</summary><div style="overflow:auto; max-height:220px; border:1px solid var(--border); padding:6px; margin-top:6px"><table style="width:100%; border-collapse:collapse"><thead><tr><th align="left">Host</th><th align="left">Status</th><th align="left">stdout</th><th align="left">stderr</th></tr></thead><tbody>' + rowsHtml + '</tbody></table></div></details>';
            }
            return summary;
          }
        } catch {
          if (statusNode) statusNode.textContent = 'Could not refresh job status. Retrying…';
        }
        const elapsed = Date.now() - startedAt;
        if (elapsed > 60000) intervalMs = 5000;
        else if (elapsed > 15000) intervalMs = 2000;
        await new Promise(function (r) { setTimeout(r, intervalMs); });
      }
      if (statusNode) statusNode.textContent = '';
      w.renderJobProgress(progressCard, { title, jobId, summary, outcome: 'unavailable',
        status: `${summary.done} / ${summary.total} hosts finished when tracking stopped. The job may still be running.` });
    }

    async function verifyPackageVersions(targets, pkgName, vulnVersion, statusNode) {
      try {
        const resp = await fetch('/jobs/pkg-query', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agent_ids: targets, packages: [pkgName] }) });
        if (!resp.ok) throw new Error(resp.statusText);
        const out = await resp.json();
        const jobId = out.job_id;
        const queryTargets = out.targets || targets;
        const startedAt = Date.now();
        const timeoutMs = 2 * 60 * 1000;
        let intervalMs = 500;

        while (Date.now() - startedAt < timeoutMs) {
          const s = await fetch('/jobs/' + encodeURIComponent(jobId));
          if (!s.ok) throw new Error(s.statusText);
          const data = await s.json();
          const runs = data.runs || [];
          const byAgent = new Map();
          runs.forEach(function (r) { byAgent.set(r.agent_id, r); });
          const done = queryTargets.filter(function (aid) {
            const r = byAgent.get(aid);
            return r && (r.status === 'success' || r.status === 'failed');
          }).length;
          if (statusNode) statusNode.textContent = 'Verifying ' + pkgName + ' version — ' + done + '/' + queryTargets.length + ' hosts checked…';

          if (done === queryTargets.length) {
            const rows = queryTargets.map(function (aid) {
              const r = byAgent.get(aid);
              if (!r || r.status !== 'success' || !r.stdout) return { aid: aid, ok: false, version: null };
              try {
                const parsed = JSON.parse(r.stdout);
                const pkg = (parsed.packages || [])[0];
                return { aid: aid, ok: true, version: (pkg && pkg.found) ? pkg.version : null };
              } catch (_) { return { aid: aid, ok: false, version: null }; }
            });

            const resultsByAgentId = {};
            rows.forEach(function (x) {
              const found = !!(x.ok && x.version);
              let status = 'unknown';
              if (!x.ok) status = 'unknown';
              else if (!found) status = 'not-installed';
              else if (vulnVersion && matchesGlob(x.version, vulnVersion)) status = 'vulnerable';
              else if (vulnVersion && !matchesGlob(x.version, vulnVersion)) status = 'upgraded';
              else status = 'installed';
              resultsByAgentId[x.aid] = { ok: x.ok, found: found, version: x.version, status: status };
            });
            setPatch({ lastPkgVerification: { packageName: pkgName, vulnVersion: vulnVersion || '', resultsByAgentId: resultsByAgentId } });
            applyHostFilters();
            const stillVuln = vulnVersion
              ? rows.filter(function (x) { return x.ok && x.version && matchesGlob(x.version, vulnVersion); }).map(function (x) { return x.aid; })
              : [];
            const upgraded = vulnVersion
              ? rows.filter(function (x) { return x.ok && x.version && !matchesGlob(x.version, vulnVersion); }).map(function (x) { return x.aid; })
              : rows.filter(function (x) { return x.ok; }).map(function (x) { return x.aid; });
            if (statusNode) {
              if (vulnVersion) statusNode.textContent = 'Verified ' + pkgName + '. Upgraded: ' + upgraded.length + '/' + rows.length + '. Still vulnerable (= ' + vulnVersion + '): ' + stillVuln.length + '.';
              else statusNode.textContent = 'Verified ' + pkgName + ' installed versions for ' + rows.length + ' host(s). (Provide vulnerable version to auto-classify).';
            }
            return;
          }

          await new Promise(function (r) { setTimeout(r, intervalMs); });
          if (Date.now() - startedAt > 10000) intervalMs = 1000;
        }
        if (statusNode) statusNode.textContent = 'Timed out verifying installed version of ' + pkgName + '.';
      } catch (e) {
        if (statusNode) statusNode.textContent = 'Verification failed: ' + (e.message || e);
      }
    }

    async function refreshPackageUpdateCache(targets, statusNode) {
      const ids = Array.isArray(targets) ? targets.filter(Boolean) : [];
      if (!ids.length) return;
      const doWait = ids.length <= 20;

      let done = 0;
      let okCount = 0;
      const total = ids.length;

      const setProgress = () => {
        if (!statusNode) return;
        const mode = doWait ? 'Refreshing update cache' : 'Queueing update cache refresh';
        statusNode.textContent = `${mode}: ${done}/${total} hosts (${okCount} ok)`;
      };
      setProgress();

      const work = ids.map(async function (aid) {
        const url = '/hosts/' + encodeURIComponent(aid) + '/packages/refresh?wait=' + (doWait ? 'true' : 'false');
        try {
          const r = await fetch(url, { method: 'POST' });
          if (r.ok) okCount += 1;
        } catch (_) { }
        done += 1;
        setProgress();
      });

      try {
        await Promise.allSettled(work);
      } catch (_) { }

      if (statusNode) {
        if (doWait) statusNode.textContent = `Update cache refreshed on ${okCount}/${total} hosts.`;
        else statusNode.textContent = `Refresh queued for ${okCount}/${total} hosts (background).`;
      }
    }

    async function confirmBlastRadius(agentIds, actionLabel, threshold = 5) {
      const resp = await fetch('/jobs/preflight', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_ids: agentIds })
      });
      if (!resp.ok) throw new Error(`preflight failed (${resp.status})`);
      const pre = await resp.json();
      const targeted = Array.isArray(pre?.targeted_hosts) ? pre.targeted_hosts : [];
      const excluded = Array.isArray(pre?.excluded_by_scope) ? pre.excluded_by_scope : [];
      const offline = Array.isArray(pre?.offline_or_unreachable) ? pre.offline_or_unreachable : [];
      if (!targeted.length) throw new Error('No targeted hosts after preflight');
      const msg = `${actionLabel}\n\nTargeted: ${targeted.length}\nExcluded by scope: ${excluded.length}\nOffline/unreachable: ${offline.length}`;
      if (targeted.length > threshold) {
        const typed = prompt(`${msg}\n\nType APPLY to continue:`);
        if ((typed || '').trim().toUpperCase() !== 'APPLY') return { ok: false, preflight: pre };
      } else if (!confirm(`${msg}\n\nProceed?`)) {
        return { ok: false, preflight: pre };
      }
      return { ok: true, preflight: pre };
    }

    async function upgradeSelected() {
      if (!canCheckLive() || upgradeInProgress || lookupInProgress) return;
      const pkgName = normalizePackageToken(pkgEl?.value || '');
      const vulnVersion = (verEl?.value || '').trim();
      const cve = (cveEl?.value || '').trim().toUpperCase();
      const state = st();
      const { packagesByAgent, checksNeeded } = getCveUpgradePlan(state, cve);
      const plannedIds = cve ? Object.keys(packagesByAgent) : Array.from(state.selectedAgentIds || []);
      if (cve && !plannedIds.length && checksNeeded.length) {
        await applyVulnFilter(true, checksNeeded);
        return;
      }
      if (!plannedIds.length || (!cve && !pkgName)) return;
      upgradeInProgress = true;
      updateUpgradeControls();

      const title = cve ? 'Applying fix for ' + cve : 'Upgrading ' + pkgName;
      try {
        if (!await reviewHostTargets(plannedIds, cve ? 'Review fix for ' + cve : 'Upgrade ' + pkgName)) return;
        const check = await confirmBlastRadius(plannedIds, cve ? cve + ' preflight' : 'pkg-upgrade preflight');
        if (!check.ok) return;

        if (upgradeProgressEl) upgradeProgressEl.textContent = '';
        if (verificationEl) verificationEl.textContent = '';
        w.renderJobProgress(progressCard, { title, status: 'Submitting job…' });

        const body = cve
          ? { agent_ids: plannedIds, packages_by_agent: packagesByAgent, cve: cve }
          : { agent_ids: plannedIds, packages: [pkgName] };

        const resp = await fetch('/jobs/pkg-upgrade', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
        });
        if (!resp.ok) {
          let msg = resp.statusText;
          try { const err = await resp.json(); msg = err.detail || err.message || msg; } catch (_) { }
          throw new Error(msg);
        }
        const out = await resp.json();
        const jobId = out.job_id;
        const targets = out.targets || plannedIds;
        if (!jobId) throw new Error('The server did not return a job ID.');

        const result = await pollUpgradeJob(jobId, targets, title, upgradeProgressEl);
        if (!result) return;

        if (!cve) {
          if (verificationEl) verificationEl.textContent = 'Verifying installed version of ' + pkgName + '…';
          await verifyPackageVersions(targets, pkgName, vulnVersion, verificationEl);
          await refreshPackageUpdateCache(targets, verificationEl);
          // Re-apply package vulnerability search so stale update rows disappear quickly.
          await applyVulnFilter();
        } else {
          if (verificationEl) verificationEl.textContent = 'Re-checking ' + cve + '…';
          const refreshed = await applyVulnFilter(true, targets);
          if (verificationEl) verificationEl.textContent = refreshed ? 'See the latest CVE results above.' : 'CVE recheck failed.';
        }
      } catch (e) {
        if (upgradeProgressEl) upgradeProgressEl.textContent = '';
        if (verificationEl) verificationEl.textContent = '';
        w.renderJobProgress(progressCard, { title, outcome: 'failed', status: 'Upgrade could not be started: ' + (e.message || e) });
      } finally {
        upgradeInProgress = false;
        updateUpgradeControls();
      }
    }

    applyBtn?.addEventListener('click', function (e) { e.preventDefault(); applyVulnFilter(); });
    liveBtn?.addEventListener('click', () => applyVulnFilter(true));
    clearBtn?.addEventListener('click', function (e) { e.preventDefault(); if (!upgradeInProgress) clearVulnFilter(); });
    upgradeBtn?.addEventListener('click', function (e) { e.preventDefault(); upgradeSelected(); });
    for (const field of [pkgEl, cveEl, verEl]) {
      field?.addEventListener('input', () => {
        setPatch({ lastPkgVerification: null });
        updateUpgradeControls();
      });
      field?.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' || lookupInProgress || upgradeInProgress) return;
        event.preventDefault();
        applyVulnFilter();
      });
    }

    updateUpgradeControls();

    return {
      updateUpgradeControls: updateUpgradeControls,
      applyVulnFilter: applyVulnFilter,
      clearVulnFilter: clearVulnFilter,
      upgradeSelected: upgradeSelected,
    };
  }

  w.phase3HostFiltersVuln = {
    initHostFiltersVuln: initHostFiltersVuln,
  };
})(window);
