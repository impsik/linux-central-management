(() => {
  'use strict';
  const defaults = [
    {minimum: 9, action: 'immediate', hours: 2},
    {minimum: 7, action: 'nightly', hours: 24},
    {minimum: 4, action: 'weekly', hours: 168},
    {minimum: 0, action: 'report', hours: 720},
  ];
  const actions = {immediate: 'Immediately', nightly: 'Nightly', weekly: 'Weekly', review: 'Manual review', report: 'Report only'};
  const days = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
  const list = (root, selector) => Array.from(root.querySelectorAll(selector));
  const field = (root, name) => root.querySelector('[data-field="' + name + '"]');
  const val = (root, name) => field(root, name).value;
  const control = (parent, name, title, type, value, props = {}) => {
    const label = document.createElement('label');
    label.textContent = title;
    const input = document.createElement(typeof type === 'string' ? 'input' : 'select');
    if (typeof type === 'string') input.type = type;
    else for (const [key, text] of Object.entries(type)) input.add(new Option(text, key));
    input.className = 'host-search';
    input.dataset.field = name;
    input.required = true;
    Object.assign(input, props);
    if (value != null) input.value = value;
    label.append(input);
    parent.append(label);
    return input;
  };
  function row(parent, kind) {
    const el = document.createElement('div');
    el.className = 'policy-grid ' + kind;
    parent.append(el);
    return el;
  }
  function button(parent, text, click) {
    const el = document.createElement('button');
    el.type = 'button';
    el.textContent = text;
    el.className = 'btn';
    el.addEventListener('click', click);
    parent.append(el);
  }
  window.guardianPolicyOptions = (root, hosts, options = {}, feeds = false) => {
    if (!root.childElementCount) root.innerHTML = `<details class="policy-options">
                    <summary>Risk profiles &amp; maintenance windows</summary>
                    <p class="status-muted">Profiles override the immediate threshold for scored CVEs on matching hosts. The first matching band wins. Enter descending thresholds ending at zero. Weekly and nightly runs use the configured local time. Target hours are advisory.</p>
                    <p class="status-muted">The minimum applies to every profile. With minimum 0, Critical vendor-only ratings use immediate priority and other rated findings use the nightly time. Profiles never approve hosts.</p>
                    <div data-profiles></div>
                    <button class="btn" type="button" data-add-profile>Add profile</button>
                  </details>
                  <details class="policy-options">
                    <summary>Temporary exceptions</summary>
                    <p class="status-muted">Skip a specific CVE on one host until expiry. Other updates may also fix it as a side effect.</p>
                    <div data-exceptions></div>
                    <button type="button" class="btn" data-add-exception>Add exception</button>
                  </details>`;
    if (!root.querySelector('[data-rollout]')) root.insertAdjacentHTML('beforeend', `
      <details class="policy-options" data-rollout>
        <summary>Staged rollout &amp; health checks</summary>
        <p>Roll out each window in waves, starting with the first matching hosts by agent ID. A failed health check can pause remaining work. Requires agent 1.2.0+.</p>
        <label><input type="checkbox" data-enable> Enable staged rollout</label>
        <div class="policy-grid"></div>
      </details>`);
    if (!root.querySelector('[data-threat]')) root.insertAdjacentHTML('beforeend', `
      <details class="policy-options" data-threat>
        <summary>Threat intelligence · CISA KEV &amp; FIRST EPSS</summary>
        <p data-feeds></p>
        <p>Expedite eligible nightly or weekly fixes only. Exclusions, review and report-only actions remain in effect. Global maintenance restrictions still apply.</p>
        <label><input type="checkbox" data-kev> Immediate priority for known exploited vulnerabilities</label>
        <div class="policy-grid"><label>Immediate priority at EPSS (%)<input class="host-search" type="number" min="1" max="100" step="1" placeholder="Off" data-epss></label></div>
      </details>`);
    const kev = root.querySelector('[data-kev]');
    const epss = root.querySelector('[data-epss]');
    kev.checked = Boolean(options.prioritize_kev);
    epss.value = options.epss_threshold ?? '';
    kev.disabled = epss.disabled = !feeds;
    root.querySelector('[data-feeds]').textContent = feeds ? 'Public advisory lookups enabled. Only CVE IDs are queried.' : 'Public advisory lookups disabled by the server.';
    const rollout = root.querySelector('[data-rollout]');
    const enable = rollout.querySelector('[data-enable]');
    enable.checked = Boolean(options.rollout);
    const controls = rollout.querySelector('.policy-grid');
    controls.replaceChildren();
    for (const [key,label,initial,min,max] of [
      ['canary','Canary hosts',1,1,500],['size','Parallel hosts',5,1,1000],
      ['soak','Observation minutes',5,0,90],['failure_percent','Allowed failure %',0,0,99],
    ]) control(controls,key,label,'number',options.rollout?.[key] ?? initial,{min,max});
    enable.onchange = () => { controls.hidden = !enable.checked;
      list(controls,'input').forEach(input => {input.disabled = !enable.checked;}); };
    enable.onchange();
    if (!document.getElementById('patch-navigation')) {
      const nav = document.createElement('nav');
      nav.className = 'automation-list-controls';
      nav.id = 'patch-navigation';
      nav.setAttribute('aria-label','Patch automation');
      const jump = (id,group) => {
        const node = document.getElementById(id);
        if (!node) return;
        if (group) {
          node.value = group;
          node.dispatchEvent(new Event('change'));
        }
        node.scrollIntoView({block:'center'});
        node.focus();
      };
      button(nav,'Overview',() => jump('cve-policy-report'));
      button(nav,'Patch policy',() => jump('cve-policy-mode'));
      button(nav,'Maintenance windows',() => {root.querySelector('details').open=true; jump('cve-policy-time');});
      button(nav,'Reboot windows',() => window.guardianReboots?.open(true));
      button(nav,'Scheduled reboots',() => window.guardianReboots?.open(false));
      button(nav,'Exceptions',() => {
        const section = root.querySelector('[data-exceptions]').closest('details');
        section.open=true;
        section.scrollIntoView({block:'center'});
      });
      for (const [key,label] of Object.entries({scheduled:'Scheduled jobs',active:'Running jobs',history:'History'})) {
        button(nav,label,() => jump('cron-filter-status',key));
      }
      root.closest('form').before(nav);
    }
    const minimum = document.getElementById('cve-policy-minimum');
    const immediate = document.getElementById('cve-policy-threshold');
    minimum.value = options.minimum_score ?? 0;
    if (!document.getElementById('policy-floor-help')) {
      document.getElementById('cve-policy-mode-help').insertAdjacentHTML('beforebegin', `
        <div class="policy-rule-bar">
          <button type="button" class="btn" id="policy-preset">Use risk levels</button>
          <div class="status-muted" id="policy-floor-help"></div>
        </div>`);
    }
    const preset = document.getElementById('policy-preset');
    const profiles = root.querySelector('[data-profiles]');
    const exceptions = root.querySelector('[data-exceptions]');
    const names = Object.fromEntries(hosts.map(h => [h.agent_id, h.hostname + (h.ip_address ? ' · ' + h.ip_address : '')]));
    profiles.replaceChildren();
    exceptions.replaceChildren();
    const fallback = () => list(profiles,'.policy-profile').find(p => val(p,'scope') === 'all');
    function explain() {
      const active = fallback();
      const floor = minimum.valueAsNumber;
      const limit = immediate.valueAsNumber;
      immediate.disabled = Boolean(active);
      preset.textContent = active ? 'Edit risk levels' : 'Use risk levels';
      const text = [
        floor > 0 ? `Scores below ${floor} cannot trigger an install. Missing scores require review or reporting.`
          : 'Minimum 0 keeps vendor-only ratings eligible.',
        active ? 'Risk profiles replace the immediate threshold for scored CVEs.'
          : 'Outside profiles, eligible scores at or above the immediate threshold install immediately. Lower scores use the nightly time.',
      ];
      if (!active && floor > limit) text.push('The minimum takes precedence. No scored findings qualify for the default nightly plan.');
      document.getElementById('policy-floor-help').textContent = text.join(' ');
    }
    minimum.oninput = immediate.oninput = explain;
    function profile(p) {
      const group = document.createElement('section');
      group.className = 'policy-profile';
      profiles.append(group);
      const header = row(group, 'profile-header');
      control(header, 'name', 'Profile', 'text', p.name, {maxLength:128});
      const scope = control(header, 'scope', 'Applies to', {group:'Specific hosts', all:'All other hosts'}, p.agents.length ? 'group':'all');
      control(header, 'weekday', 'Weekly start day', days, p.weekday);
      control(header, 'unknown', 'No risk rating', {review:'Manual review', report:'Report only'}, p.unknown);
      const choices = row(group, 'profile-choices');
      for (const [aid, name] of Object.entries(names)) {
        const label = document.createElement('label');
        const input = document.createElement('input');
        Object.assign(input, {type:'checkbox', value:aid, checked:p.agents.includes(aid)});
        label.append(input, document.createTextNode(name));
        choices.append(label);
      }
      const update = () => {
        choices.hidden = scope.value === 'all';
        scope.setCustomValidity(!choices.hidden && !choices.querySelector('input:checked') ? 'Select at least one host.' : '');
      };
      scope.onchange = () => { update(); explain(); };
      choices.onchange = update;
      update();
      const ranges = () => {
        const bands = list(group,'.policy-band');
        const levels = ['Critical', 'High', 'Medium', 'Low'];
        const standard = bands.length === defaults.length &&
          bands.every((b,i) => Number(val(b,'minimum')) === defaults[i].minimum);
        bands.forEach((b,i) => {
          const start = Number(val(b,'minimum'));
          const end = i ? Number(val(bands[i-1],'minimum')) - 0.1 : 10;
          const input = field(b,'minimum');
          input.setCustomValidity(start > end + 0.00001 || (i === bands.length-1 && start !== 0)
            ? 'Use descending minimum scores ending at zero.' : '');
          b.querySelector('strong').textContent = (standard ? levels[i] : 'CVSS') +
            ' · ' + start.toFixed(1) + '–' + end.toFixed(1);
        });
      };
      for (const band of p.bands) {
        const cells = row(group, 'policy-band');
        cells.append(document.createElement('strong'));
        control(cells, 'minimum', 'CVSS from', 'number', band.minimum, {min:0,max:10,step:0.1}).oninput = ranges;
        control(cells, 'action', 'Action', actions, band.action);
        control(cells, 'hours', 'Target hours', 'number', band.hours, {min:1,max:8760});
      }
      ranges();
      button(group, 'Remove profile', () => { group.remove(); explain(); });
      return group;
    }
    function exception(e) {
      const cells = row(exceptions, 'policy-exception');
      control(cells, 'cve', 'CVE ID', 'text', e.cve, {placeholder:'CVE-2026-1234', maxLength:64});
      control(cells, 'agent', 'Host', {'':'Choose a host', ...names}, e.agent);
      control(cells, 'reason', 'Reason', 'text', e.reason, {maxLength:128});
      const stamp = e.until ? new Date(e.until) : null;
      const date = stamp && new Date(stamp.getTime() - stamp.getTimezoneOffset()*60000).toISOString().slice(0,16);
      control(cells,'until','Until · browser time','datetime-local',date);
      if (e.actor) {
        const note = document.createElement('small');
        note.textContent = (stamp < new Date() ? 'Expired · ' : 'Approved by ') + e.actor;
        cells.append(note);
      }
      button(cells, 'Remove exception', () => cells.remove());
    }
    for (const p of options.profiles || []) profile(p);
    for (const e of options.exceptions || []) exception(e);
    root.querySelector('[data-add-profile]').onclick = () => profile({agents:[''],name:'',weekday:6,bands:defaults});
    preset.onclick = () => {
      const group = fallback() || profile({agents:[], name:'Risk levels', weekday:6, bands:defaults, unknown:'review'});
      profiles.closest('details').open = true;
      explain();
      group.scrollIntoView({block:'center'});
      field(group,'name').focus({preventScroll:true});
    };
    explain();
    root.querySelector('[data-add-exception]').onclick = () => exception({});
    return () => ({
      ...options, minimum_score:minimum.valueAsNumber, prioritize_kev:kev.checked, epss_threshold:epss.value ? Number(epss.value) : null,
      rollout:enable.checked ? Object.fromEntries(list(controls,'input').map(i => [i.dataset.field,Number(i.value)])) : null,
      profiles:list(profiles,'.policy-profile').map(p => ({
        name:val(p,'name'), weekday:Number(val(p,'weekday')), unknown:val(p,'unknown'),
        agents:val(p,'scope') === 'all' ? [] : list(p,'.profile-choices input:checked').map(i => i.value),
        bands:list(p,'.policy-band').map(b => ({minimum:Number(val(b,'minimum')),action:val(b,'action'),hours:Number(val(b,'hours'))})),
      })),
      exceptions:list(exceptions,'.policy-exception').map(e => ({
        cve:val(e,'cve').trim().toUpperCase(), agent:val(e,'agent'), reason:val(e,'reason'),
        until:new Date(val(e,'until')).toISOString(),
      })),
    });
  };
})();
