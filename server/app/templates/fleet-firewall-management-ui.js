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

  async function boundedJsonFetch(url, options = {}, timeoutMs = 15000) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { ...options, signal: controller.signal });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        const error = new Error((typeof data.detail === 'string' && data.detail) || `HTTP ${response.status}`);
        error.httpStatus = response.status;
        throw error;
      }
      return await response.json();
    } catch (error) {
      if (error.name === 'AbortError') throw new Error('Request timed out');
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  }

  // Render each host as soon as its agent responds, even if another host in
  // the batch is still offline. The client never commits a change on timeout.
  function showFirewallTrial(host, trial, refresh) {
    const id = host.agent_id;
    if (!trial?.trial_id || !Number.isFinite(trial.expires_ms)) return;
    let tray = document.getElementById('firewall-trials');
    if (!tray) {
      tray = document.createElement('aside');
      tray.id = 'firewall-trials';
      tray.setAttribute('aria-label', 'Firewall changes awaiting confirmation');
      document.body.append(tray);
    }
    const card = document.createElement('section');
    card.className = 'firewall-trial';
    card.dataset.trialHost = id;
    card.innerHTML = `<strong></strong><p role="status">Test a new connection before keeping these rules. Without confirmation the host restores the previous firewall.</p>
      <div class="firewall-clock"><progress max="60"></progress><span role="timer"></span></div>
      <div class="firewall-edit-actions">
        <button type="button" class="btn" data-decision="rollback">Revert now</button>
        <button type="button" class="btn btn-primary" data-decision="confirm">Access works · Keep changes</button>
      </div>`;
    card.querySelector('strong').textContent = host.hostname || host.ip_address || id;
    const message = card.querySelector('[role=status]');
    const clock = card.querySelector('.firewall-clock');
    const actions = card.querySelector('.firewall-edit-actions');
    const timer = card.querySelector('[role=timer]');
    const progress = card.querySelector('progress');
    const stop = () => {
      clearInterval(interval);
      clock.hidden = true;
      actions.replaceChildren();
    };
    const finish = (text, success) => {
      message.classList.remove('is-busy');
      message.textContent = text;
      card.dataset.outcome = success ? 'success' : 'error';
      const close = document.createElement('button');
      close.type = 'button';
      close.className = 'btn';
      close.textContent = 'Close';
      close.onclick = () => {
        card.remove();
        if (!tray.childElementCount) tray.remove();
      };
      actions.append(close);
      refresh();
    };
    async function checkReceipt() {
      window.showActivity(message, 'Confirmation window closed', 'Checking the result with the agent…');
      try {
        for (let i = 0; i < 3; i++) {
          const report = await boundedJsonFetch(`/hosts/${encodeURIComponent(id)}/firewall`, {}, 25000);
          if (report.last_trial?.trial_id === trial.trial_id) {
            if (report.last_trial.status === 'restored') return finish('Previous firewall restored by the agent.', true);
            if (report.last_trial.status === 'confirmed') return finish('Firewall change confirmed.', true);
          }
          await new Promise(resolve => setTimeout(resolve, 2000));
        }
      } catch { /* Do not claim a rollback without evidence from the host. */ }
      finish('Could not verify the result. Scan the host again before retrying.', false);
    }
    const tick = () => {
      const remaining = Math.min(60, Math.ceil((trial.expires_ms - Date.now()) / 1000));
      if (remaining <= 0) {
        stop();
        void checkReceipt();
        return;
      }
      timer.textContent = `Auto-revert in ${remaining}s`;
      progress.value = remaining;
    };
    actions.querySelectorAll('button').forEach(button => button.addEventListener('click', async () => {
      const decision = button.dataset.decision;
      stop();
      window.showActivity(message, decision === 'confirm' ? 'Confirming access…' : 'Restoring firewall…', 'Waiting for the agent to verify the result.');
      try {
        const response = await boundedJsonFetch(`/reports/firewall-rules/${encodeURIComponent(id)}/trials/${encodeURIComponent(trial.trial_id)}/${decision}`, { method: 'POST' }, 50000);
        finish(response.message, true);
      } catch (error) {
        finish(`${error.message} Check the host before retrying.`, false);
      }
    }));
    tray.append(card);
    const interval = setInterval(tick, 500);
    tick();
  }

  async function waitForJobDone(jobId, timeoutMs = 70000, onTrial) {
    const shown = new Set();
    const start = Date.now();
    let runs = [];
    const summarize = (done) => ({
      done,
      success: runs.filter((run) => run.status === 'success').map((run) => run.agent_id).filter(Boolean),
      failed: runs.filter((run) => run.status === 'failed').map((run) => run.agent_id).filter(Boolean),
      successDetails: runs.filter((run) => run.status === 'success').map((run) => {
        const stdout = run.stdout_tail || run.stdout || '';
        try { return { agentId: run.agent_id, message: JSON.parse(stdout).message || '' }; }
        catch { return { agentId: run.agent_id, message: stdout.slice(0, 600) }; }
      }).filter((detail) => detail.message),
      failureDetails: runs.filter((run) => run.status === 'failed').map((run) => ({
        agentId: run.agent_id,
        message: [...new Set([run.error, run.stderr_tail || run.stderr || run.stdout_tail || run.stdout].filter(Boolean))]
          .join(': ').slice(0, 600) || 'Operation failed',
      })),
      total: runs.length,
    });
    while (Date.now() - start < timeoutMs) {
      const data = await boundedJsonFetch(`/jobs/${encodeURIComponent(jobId)}`, {}, Math.max(1, Math.min(15000, timeoutMs - (Date.now() - start))));
      runs = Array.isArray(data.runs) ? data.runs : [];
      if (onTrial) for (const run of runs) {
        if (run.status !== 'success' || shown.has(run.agent_id)) continue;
        let trial;
        try { trial = JSON.parse(run.stdout_tail || run.stdout); } catch { continue; }
        if (trial?.trial_id === jobId) {
          shown.add(run.agent_id);
          onTrial(run.agent_id, trial);
        }
      }
      if (data.done) {
        if (!runs.length) throw new Error('Job completed without host results');
        return summarize(true);
      }
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    return summarize(false);
  }

  function editButton(agentId, rule, index, text) {
    return `<button type="button" class="firewall-edit-link" data-edit-rule="${index}" data-edit-host="${esc(agentId)}"
      title="Edit firewall rule"><span>${text}</span> <small>Edit</small></button>`;
  }

  function openRuleEditor(host, rule, refresh) {
    const { key, ...original } = rule.edit;
    const profile = !!original.service;
    const family = host.backend === 'ufw' && host.status === 'active'
      ? (original.source.includes(':') ? 'IPv6' : 'IPv4') : '';
    const dialog = document.createElement('dialog');
    dialog.className = 'firewall-remove-dialog firewall-edit-dialog';
    dialog.id = 'firewall-edit-dialog';
    dialog.setAttribute('aria-labelledby', 'firewall-edit-title');
    dialog.innerHTML = `
      <form>
        <h3 id="firewall-edit-title">Edit firewall rule</h3>
        <p class="admin-note" data-host></p>
        <div class="firewall-original"><small>Current rule</small><code></code></div>
        <div class="firewall-edit-fields">
          <label>Action<select class="host-search" name="verdict">
            <option value="allow">Allow</option><option value="deny">Deny</option>
          </select></label>
          ${profile ? '<label>Profile / service<input class="host-search" name="service" maxlength="64" required></label>' :
          `<label>Port<input class="host-search" type="number" name="port" min="1" max="65535" required></label>
          <label>Protocol<select class="host-search" name="protocol">
            <option value="tcp">TCP</option><option value="udp">UDP</option>
          </select></label>`}
        </div>
        <label>Source ${family} address or CIDR
          <input class="host-search" name="source" maxlength="128" required autofocus autocomplete="off">
        </label>
        ${family ? '' : '<label><input type="checkbox" name="anywhere"> Any source (IPv4 and IPv6)</label>'}
        <p class="admin-note">Check the rule order and test access after saving. Confirm within 60 seconds or the host will restore the previous rules.</p>
        <p data-warning></p>
        <label data-confirm hidden><input name="confirmChange" type="checkbox"> I have checked the access change.</label>
        <div role="status" aria-live="polite"></div>
        <div class="firewall-edit-actions">
          <button type="button" class="btn" data-cancel>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled>Save rule</button>
        </div>
      </form>`;
    const form = dialog.querySelector('form');
    const fields = form.elements;
    const save = form.querySelector('[type=submit]');
    const cancel = form.querySelector('[data-cancel]');
    const status = form.querySelector('[role=status]');
    form.querySelector('[data-host]').textContent = [host.hostname || host.agent_id, host.ip_address, host.backend, host.zone, host.status].filter(Boolean).join(' · ');
    form.querySelector('code').textContent = rule.raw;
    fields.verdict.value = original.action;
    if (profile) fields.service.value = original.service;
    else {
      fields.port.value = original.port;
      fields.protocol.value = original.protocol;
    }
    fields.source.value = original.source;
    if (fields.anywhere) fields.anywhere.checked = !original.source;

    function readForm() {
      return {
        action: fields.verdict.value, port: profile ? 0 : Number(fields.port.value),
        protocol: profile ? 'tcp' : fields.protocol.value,
        service: profile ? fields.service.value.trim() : '',
        source: fields.anywhere?.checked ? '' : fields.source.value.trim(),
      };
    }
    function update(event) {
      fields.source.disabled = !!fields.anywhere?.checked;
      const next = readForm();
      const warnings = [];
      if ([original, next].some(r => r.port === 22 || /^(open)?ssh$/i.test(r.service))) {
        warnings.push('SSH access may be lost. Add and test a second allow rule first if you need both sources.');
      }
      if ([original, next].some(r => r.port === 18080)) warnings.push('Changing this rule can interrupt Console access.');
      if (next.action === 'allow' && (!next.source || next.source.endsWith('/0'))) warnings.push('This allows connections from any address in scope.');
      form.querySelector('[data-warning]').textContent = warnings.join(' ');
      form.querySelector('[data-confirm]').hidden = !warnings.length;
      if (event?.target !== fields.confirmChange) fields.confirmChange.checked = false;
      save.disabled = !Object.keys(next).some(k => next[k] !== original[k]) ||
        (!next.source && !fields.anywhere?.checked) || (!!warnings.length && !fields.confirmChange.checked);
    }

    let pending = false;
    form.addEventListener('input', update);
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('cancel', event => { if (pending) event.preventDefault(); });
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (pending || save.disabled) return;
      pending = true;
      const replacement = readForm();
      for (const control of fields) control.disabled = true;
      window.showActivity(status, 'Updating firewall rule…', 'Checking the original, applying the change and verifying the result.');
      try {
        const response = await boundedJsonFetch(`/reports/firewall-rules/${encodeURIComponent(host.agent_id)}/edit`, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ key, replacement }),
        }, 215000);
        dialog.close();
        showFirewallTrial(host, response, refresh);
      } catch (error) {
        status.classList.remove('is-busy');
        pending = false;
        cancel.disabled = false;
        if (error.httpStatus === 422 || error.httpStatus === 400) {
          status.textContent = error.httpStatus === 422 ? 'Check the port, profile and source IP or network CIDR.' : error.message;
          for (const control of fields) control.disabled = false;
          update();
          return;
        }
        status.textContent = error.httpStatus ? error.message : 'Result unknown. Check the rules before retrying.';
        cancel.textContent = 'Close';
      }
      await refresh();
    });
    update();
    document.body.append(dialog);
    dialog.showModal();
  }

  function initFirewallManagementControls(ctx) {
    const refreshBtn = document.getElementById('firewall-management-refresh');
    const selectAllBtn = document.getElementById('firewall-management-select-all');
    const checkAllEl = document.getElementById('firewall-management-check-all');
    const allowBtn = document.getElementById('firewall-management-allow');
    const denyBtn = document.getElementById('firewall-management-deny');
    const deleteBtn = document.getElementById('firewall-management-delete');
    const enableBtn = document.getElementById('firewall-management-enable');
    const disableBtn = document.getElementById('firewall-management-disable');
    const statusEl = document.getElementById('firewall-management-status');
    const resultEl = document.getElementById('firewall-management-result');
    const bodyEl = document.getElementById('firewall-management-table-body');
    const ruleTypeEl = document.getElementById('firewall-management-rule-type');
    const portEl = document.getElementById('firewall-management-port');
    const serviceEl = document.getElementById('firewall-management-service');
    const protoEl = document.getElementById('firewall-management-protocol');
    const sourceEl = document.getElementById('firewall-management-source');
    if (!bodyEl) return;
    const removeDialog = document.getElementById('firewall-remove-dialog');
    const removeRulesEl = document.getElementById('firewall-remove-rules');
    const removeConfirm = document.getElementById('firewall-remove-confirm');
    const removeCount = document.getElementById('firewall-remove-count');
    let removalChoices = [];
    let busy = false;
    let firewallItems = new Map();

    function updateRuleInputState() {
      const profileMode = ruleTypeEl?.value === 'service';
      if (portEl) portEl.disabled = profileMode;
      if (serviceEl) serviceEl.disabled = !profileMode;
      if (protoEl) protoEl.disabled = profileMode;
    }
    ruleTypeEl?.addEventListener('change', updateRuleInputState);
    updateRuleInputState();

    function selectedFirewallAgentIds() {
      return Array.from(bodyEl.querySelectorAll('input[data-firewall-agent-id]:checked'))
        .map((el) => el.getAttribute('data-firewall-agent-id') || '')
        .filter(Boolean);
    }

    function canEnable(agentId) {
      const item = firewallItems.get(agentId);
      return item && ['ufw', 'firewalld'].includes(String(item.backend).toLowerCase())
        && ['inactive', 'stopped', 'not running', 'disabled'].includes(String(item.status).toLowerCase());
    }

    function canDisable(agentId) {
      const item = firewallItems.get(agentId);
      return item && ['ufw', 'firewalld'].includes(String(item.backend).toLowerCase())
        && ['active', 'running', 'enabled'].includes(String(item.status).toLowerCase());
    }

    function updateFirewallActionState() {
      const currentPermissions = ctx.getCurrentPermissions();
      const canManage = !!currentPermissions?.can_manage_services;
      const selected = selectedFirewallAgentIds();
      const disabled = busy || !canManage || selected.length === 0;
      [allowBtn, denyBtn, deleteBtn].forEach((btn) => {
        if (!btn) return;
        btn.disabled = disabled;
        btn.title = canManage ? '' : 'Service management permission required';
      });
      if (enableBtn) {
        enableBtn.disabled = busy || !canManage || !selected.some(canEnable);
        enableBtn.title = !canManage ? 'Service management permission required' : 'Enable inactive firewalls on selected hosts';
      }
      if (disableBtn) {
        disableBtn.disabled = busy || !canManage || !selected.some(canDisable);
        disableBtn.title = !canManage ? 'Service management permission required' : 'Disable active firewalls on selected hosts; keep saved rules';
      }
      statusEl?.classList?.toggle('is-busy', busy);
      [refreshBtn, selectAllBtn, checkAllEl].forEach((el) => { if (el) el.disabled = busy; });
      bodyEl.querySelectorAll('input[data-firewall-agent-id]').forEach((cb) => { cb.disabled = busy || !canManage; });
      if (statusEl && !canManage) statusEl.textContent = 'Service management permission required';
    }

    function formatRule(rule) {
      if (rule.raw && !rule.service && !rule.port && !rule.source) return esc(rule.raw);
      const parts = [];
      if (rule.service) parts.push(`service ${rule.service}`);
      if (rule.port) parts.push(`${rule.port}${rule.protocol ? '/' + rule.protocol : ''}`);
      if (rule.action) parts.push(String(rule.action).toUpperCase());
      if (rule.source) parts.push(`from ${rule.source}`);
      return esc(parts.length ? parts.join(' ') : (rule.raw || '-'));
    }

    function renderFirewallItems(items, selected = []) {
      const rows = Array.isArray(items) ? items : [];
      firewallItems = new Map(rows.map((item) => [String(item.agent_id || ''), item]));
      if (checkAllEl) checkAllEl.checked = rows.length > 0 && rows.every((item) => selected.includes(String(item.agent_id)));
      if (!rows.length) {
        bodyEl.innerHTML = '<tr><td colspan="6" class="status-muted" style="text-align:center;">No firewall data from visible online hosts.</td></tr>';
        updateFirewallActionState();
        return;
      }
      const currentPermissions = ctx.getCurrentPermissions();
      const canManage = !!currentPermissions?.can_manage_services;
      bodyEl.innerHTML = rows.map((it) => {
        const agentId = String(it.agent_id || '');
        const osName = `${it.os_id || ''} ${it.os_version || ''}`.trim();
        const rules = Array.isArray(it.rules) ? it.rules : [];
        const ruleText = rules.length ? rules.map((rule, index) => {
          const label = formatRule(rule) + (rule.scope ? ` [${esc(rule.scope)}]` : '');
          return canManage && rule.edit ? editButton(agentId, rule, index, label) : label;
        }).join('<br>') : '<span class="status-muted">No user rules saved/reported</span>';
        const disabled = canManage ? '' : 'disabled';
        return `<tr>
          <td><input type="checkbox" data-firewall-agent-id="${esc(agentId)}" aria-label="Select firewall on ${esc(it.hostname || agentId)}" ${disabled} ${selected.includes(agentId) ? 'checked' : ''} /></td>
          <td><b>${esc(it.hostname || agentId)}</b><div class="status-muted">${esc(agentId)}${it.ip_address ? ` • ${esc(it.ip_address)}` : ''}${osName ? ` • ${esc(osName)}` : ''}</div></td>
          <td>${esc(it.backend || '-')}</td>
          <td>${esc(it.status || '-')}${it.zone ? `<div class="status-muted">zone ${esc(it.zone)}</div>` : ''}</td>
          <td>${ruleText}${it.notice ? `<div class="status-muted">${esc(it.notice)}</div>` : ''}</td>
          <td class="status-muted">${esc(it.last_seen || '')}</td>
        </tr>`;
      }).join('');
      bodyEl.querySelectorAll('input[data-firewall-agent-id]').forEach((cb) => {
        cb.addEventListener('change', updateFirewallActionState);
      });
      updateFirewallActionState();
    }

    bodyEl.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-edit-rule]');
      if (!button || busy || !ctx.getCurrentPermissions()?.can_manage_services) return;
      const host = firewallItems.get(button.dataset.editHost);
      const rule = host?.rules[Number(button.dataset.editRule)];
      if (rule?.edit) openRuleEditor(host, rule, () => {
        if (resultEl) resultEl.textContent = '';
        return scanFirewalls();
      });
    });

    async function loadFirewalls() {
      const selection = selectedFirewallAgentIds();
      bodyEl.innerHTML = '';
      updateFirewallActionState();
      window.showActivity(statusEl, 'Scanning online hosts…',
        'Firewall status and rules will appear below when the scan finishes.');
      const data = await boundedJsonFetch('/reports/firewall-rules?max_hosts=300', {}, 45000);
      renderFirewallItems(data.items || [], selection);
      const failed = Array.isArray(data.failed_hosts) && data.failed_hosts.length ? `; failed scan: ${data.failed_hosts.length}` : '';
      const skipped = Array.isArray(data.skipped_offline) && data.skipped_offline.length ? `; offline skipped: ${data.skipped_offline.length}` : '';
      if (statusEl) statusEl.textContent = `${(data.items || []).length} host(s) scanned${failed}${skipped}`;
      return data;
    }

    async function scanFirewalls(showToastOnManual = false) {
      if (busy) return;
      busy = true;
      updateFirewallActionState();
      try {
        const data = await loadFirewalls();
        if (showToastOnManual && typeof ctx.showToast === 'function') {
          ctx.showToast(data.failed_hosts?.length ? 'Some hosts could not be scanned' : 'Firewall scan complete', data.failed_hosts?.length ? 'error' : 'success');
        }
      } catch (e) {
        console.error('[firewall management scan failed]', e);
        bodyEl.innerHTML = '<tr><td colspan="6" class="status-error" style="text-align:center;">Firewall scan failed.</td></tr>';
        if (statusEl) statusEl.textContent = 'Firewall scan failed';
        if (typeof ctx.showToast === 'function') ctx.showToast(e.message || 'Firewall scan failed', 'error');
      } finally {
        busy = false;
        updateFirewallActionState();
      }
    }

    function selectedRemovalRules() {
      const rulesByAgent = Object.create(null);
      removeRulesEl.querySelectorAll('input[data-remove-rule]:checked').forEach((checkbox) => {
        const choice = removalChoices[Number(checkbox.getAttribute('data-remove-rule'))];
        if (choice) (rulesByAgent[choice.agentId] ||= []).push(choice.rule);
      });
      return rulesByAgent;
    }

    function updateRemovalCount() {
      const selected = selectedRemovalRules();
      const count = Object.values(selected).reduce((total, rules) => total + rules.length, 0);
      removeConfirm.disabled = !count;
      removeCount.textContent = `${count} rule(s) selected for removal on ${Object.keys(selected).length} host(s). All other rules will be kept.`;
    }

    function openRemovalDialog() {
      if (busy || !ctx.getCurrentPermissions()?.can_manage_services || !removeDialog) return;
      removalChoices = [];
      removeRulesEl.innerHTML = selectedFirewallAgentIds().map((agentId) => {
        const item = firewallItems.get(agentId);
        if (!item) return '';
        const rules = Array.isArray(item.rules) ? item.rules : [];
        return `<fieldset style="margin:12px 0;padding:12px;border:1px solid var(--border);">
          <legend>${esc(item.hostname || agentId)} · ${esc(item.ip_address || agentId)} · ${esc(item.backend)}${item.zone ? ` · zone ${esc(item.zone)}` : ''}</legend>
          ${rules.length ? rules.map((rule) => {
            const index = removalChoices.length;
            const selectable = !!rule.raw && ['ufw', 'firewalld'].includes(item.backend) && (item.backend !== 'ufw' || !!rule.id);
            removalChoices.push({ agentId, rule: { backend: item.backend, raw: rule.raw, id: rule.id || '', zone: item.zone || '' } });
            return `<label style="display:flex;gap:10px;align-items:baseline;margin:8px 0;overflow-wrap:anywhere;">
              <input type="checkbox" data-remove-rule="${index}" ${selectable ? '' : 'disabled'} />
              <span>${rule.raw ? esc(rule.raw) : formatRule(rule)}${selectable ? '' : ' (Scan with an updated agent to select this rule)'}</span></label>`;
          }).join('') : '<p class="status-muted">No rules reported. Nothing will be removed from this host.</p>'}
        </fieldset>`;
      }).join('');
      updateRemovalCount();
      removeDialog.showModal();
    }

    removeRulesEl?.addEventListener('change', updateRemovalCount);
    document.getElementById('firewall-remove-cancel')?.addEventListener('click', () => removeDialog.close());
    removeConfirm?.addEventListener('click', () => {
      const selections = selectedRemovalRules();
      if (!Object.keys(selections).length) return;
      removeDialog.close();
      void runFirewallOperation('delete-rules', selections);
    });

    async function runFirewallOperation(action, selections = null) {
      if (busy || !ctx.getCurrentPermissions()?.can_manage_services) return;
      const enabling = action === 'enable';
      const disabling = action === 'disable';
      const changingState = enabling || disabling;
      const agentIds = (selections ? Object.keys(selections) : selectedFirewallAgentIds()).filter((id) => enabling ? canEnable(id) : disabling ? canDisable(id) : true);
      const profileMode = ruleTypeEl?.value === 'service';
      const port = profileMode ? 0 : Number(portEl?.value || '0');
      const service = profileMode ? String(serviceEl?.value || '').trim() : '';
      const protocol = protoEl?.value || 'tcp';
      const source = String(sourceEl?.value || '').trim();
      if (!agentIds.length) {
        if (typeof ctx.showToast === 'function') ctx.showToast(enabling ? 'Select a host with an inactive firewall' : disabling ? 'Select a host with an active firewall' : 'Select at least one host', 'error');
        return;
      }
      if (!selections && !changingState && profileMode && !service) {
        ctx.showToast?.('Enter an existing firewall profile or service name', 'error');
        return;
      }
      if (!selections && !changingState && !service && (!Number.isInteger(port) || port < 1 || port > 65535)) {
        if (typeof ctx.showToast === 'function') ctx.showToast('Enter a valid port or service', 'error');
        return;
      }
      const label = selections ? 'Remove rules' : enabling ? 'Enable' : disabling ? 'Disable' : action === 'delete' ? 'Remove allow' : action === 'allow' ? 'Allow' : 'Deny';
      const target = service ? `service ${service}` : `${port}/${protocol}`;
      const confirmation = changingState
        ? `${label} firewalls on ${agentIds.length} selected host(s)?\n\n${agentIds.map((id) => firewallItems.get(id)?.hostname || id).join('\n')}\n\n${enabling ? 'Saved rules will take effect. Master SSH/Console access rules are prepared before activation. Add a separate SSH allow rule for your workstation source IP to keep direct access.' : 'Host firewall protection will stop and automatic startup will be disabled. Saved rules will be kept. Runtime-only firewalld rules may be lost.'}`
        : `${label} ${target} on ${agentIds.length} selected host(s)?\n\nThis adds a rule without replacing conflicting rules. Existing rule order and policy still apply. Inactive firewalls save rules for later activation.`;
      if (!selections && !confirm(confirmation)) return;

      busy = true;
      updateFirewallActionState();
      if (resultEl) resultEl.textContent = '';
      let queuedJobId = null;
      try {
        window.showActivity(statusEl, `Queueing ${label.toLowerCase()} job…`, 'Preparing the firewall change on the selected hosts.');
        const data = await boundedJsonFetch(`/reports/firewall-rules/${encodeURIComponent(action)}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(selections ? { agent_ids: agentIds, rules_by_agent: selections } : changingState ? { agent_ids: agentIds } : { agent_ids: agentIds, port, protocol, source, service }),
        });
        if (!data.job_id) throw new Error('Server did not return a firewall job');
        queuedJobId = data.job_id;
        window.showActivity(statusEl, 'Applying firewall changes…', `Waiting for results from job ${data.job_id}.`);
        const summary = await waitForJobDone(data.job_id, 70000, (agentId, trial) => {
          showFirewallTrial(firewallItems.get(agentId) || { agent_id: agentId }, trial, () => scanFirewalls());
        });
        const lines = [summary.done
          ? `${label}: ${summary.success.length} succeeded, ${summary.failed.length} failed.`
          : `${label} still running: ${summary.success.length} succeeded, ${summary.failed.length} failed so far. Job: ${data.job_id}`];
        summary.successDetails.forEach((detail) => lines.push(`${firewallItems.get(detail.agentId)?.hostname || detail.agentId}: ${detail.message}`));
        summary.failureDetails.forEach((failure) => {
          lines.push(`${firewallItems.get(failure.agentId)?.hostname || failure.agentId}: ${failure.message}`);
        });
        const skipped = [...(data.skipped_offline || []), ...(data.unknown_or_unavailable || [])];
        if (skipped.length) lines.push(`${skipped.length} selected host(s) were skipped because they are offline or unavailable.`);
        if (resultEl) resultEl.textContent = lines.join('\n');
        if (typeof ctx.showToast === 'function') {
          ctx.showToast(lines[0], summary.failed.length ? 'error' : summary.done ? 'success' : 'info');
        }
        try {
          await loadFirewalls();
        } catch (refreshError) {
          bodyEl.innerHTML = '<tr><td colspan="6" class="status-error" style="text-align:center;">Could not refresh firewall status. Scan hosts to try again.</td></tr>';
          if (statusEl) statusEl.textContent = 'Status refresh failed';
          if (resultEl) resultEl.textContent += `\nStatus refresh failed: ${refreshError.message}`;
          if (typeof ctx.showToast === 'function') ctx.showToast('Firewall operation results received, but status refresh failed', 'error');
        }
      } catch (e) {
        console.error('[firewall management action failed]', e);
        const requestRejected = e.httpStatus >= 400 && e.httpStatus < 500;
        const message = queuedJobId
          ? `Could not confirm job ${queuedJobId}; it may still be running. ${e.message}`
          : requestRejected ? `${label} request failed: ${e.message}`
            : `Could not confirm ${label.toLowerCase()} request. Scan hosts again before retrying. ${e.message}`;
        if (statusEl) statusEl.textContent = queuedJobId ? 'Job status unavailable'
          : requestRejected ? `${label} request failed` : 'Request status unavailable';
        if (resultEl) resultEl.textContent = [resultEl.textContent, message].filter(Boolean).join('\n');
        if (typeof ctx.showToast === 'function') ctx.showToast(message, 'error');
      } finally {
        busy = false;
        updateFirewallActionState();
      }
    }

    refreshBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      void scanFirewalls(true);
    });
    selectAllBtn?.addEventListener('click', (e) => {
      e.preventDefault();
      bodyEl.querySelectorAll('input[data-firewall-agent-id]').forEach((cb) => {
        if (!cb.disabled) cb.checked = true;
      });
      updateFirewallActionState();
    });
    checkAllEl?.addEventListener('change', () => {
      const checked = !!checkAllEl.checked;
      bodyEl.querySelectorAll('input[data-firewall-agent-id]').forEach((cb) => {
        if (!cb.disabled) cb.checked = checked;
      });
      updateFirewallActionState();
    });
    allowBtn?.addEventListener('click', (e) => { e.preventDefault(); void runFirewallOperation('allow'); });
    denyBtn?.addEventListener('click', (e) => { e.preventDefault(); void runFirewallOperation('deny'); });
    deleteBtn?.addEventListener('click', (e) => { e.preventDefault(); openRemovalDialog(); });
    enableBtn?.addEventListener('click', (e) => { e.preventDefault(); void runFirewallOperation('enable'); });
    disableBtn?.addEventListener('click', (e) => { e.preventDefault(); void runFirewallOperation('disable'); });
    updateFirewallActionState();
  }

  window.fleetFirewallManagementUi = {
    initFirewallManagementControls,
    waitForJobDone, editButton, openRuleEditor, showFirewallTrial,
  };
})();
