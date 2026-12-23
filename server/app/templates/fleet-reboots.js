(() => {
  'use strict';
  const by = id => document.getElementById('rb-' + id);
  if (!by('panel')) return;
  const endpoint = '/scheduled-reboots';
  const dialog = by('dialog');
  const selection = new Set();
  let selectable = [];
  document.body.append(dialog);
  let enabled = false, agent, data, revision, dirty = false, busy = false, seq = 0, pending, lastRender;
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const button = (label, action) => {
    const b = el('button',label,'btn');
    b.type = 'button';
    b.onclick = action;
    return b;
  };
  function option(root, value, title, checked) {
    const label = el('label');
    const box = el('input');
    box.type = 'checkbox';
    box.value = value;
    box.checked = checked;
    label.append(box, el('span',title));
    by(root).append(label);
  }
  const selected = id => Array.from(by(id).querySelectorAll('input:checked'), node => node.value);
  const zone = () => data.config.mode === 'custom' ? data.config.zone : data.zone;
  const stamp = at => new Date(at).toLocaleString(undefined, {timeZone: zone(),dateStyle:'medium',timeStyle:'short'});
  const windowText = item => !item.start || item.queued ? item.reason :
    stamp(item.start) + ' – ' + stamp(item.end) + ' ' + zone();
  const feedback = (msg,error=false) => {
    by('feedback').className = error ? 'status-error' : 'status-ok';
    by('feedback').textContent = msg;
  };
  function fields() {
    const custom = by('mode').value === 'custom';
    by('custom').disabled = by('custom').hidden = !custom;
    if (!custom) by('critical').checked = false;
    by('save').textContent = by('critical').checked ? 'Review automatic reboot policy…' : 'Save automatic reboot policy';
  }
  function populate() {
    const cfg = data.config;
    revision = data.revision;
    dirty = false;
    for (const id of ['mode','zone','parallel','start','end']) by(id).value = cfg[id];
    by('critical').checked = cfg.critical;
    by('services').value = cfg.services.join(', ');
    by('days').replaceChildren();
    by('hosts').replaceChildren();
    ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].forEach((day,i) => option('days',i,day,cfg.days.includes(i)));
    const teams = new Set();
    for (const h of data.hosts) {
      option('hosts', h.id, h.name + ' · ' + (h.ip || h.id), cfg.hosts.includes(h.id));
      if (h.team) teams.add(h.team);
    }
    by('team').replaceChildren(new Option('All hosts',''));
    for (const team of teams) by('team').add(new Option(team,team));
    fields();
  }
  function open(settings) {
    if (!document.getElementById('cronjobs-tab').classList.contains('active')) document.getElementById('nav-cronjobs').click();
    if (settings) by('settings').open = true;
    requestAnimationFrame(() => (settings ? by('settings') : by('panel')).scrollIntoView({block:'start'}));
    refresh();
  }
  function review(title, message, label, request, ack='', at=false) {
    pending = request;
    by('title').textContent = title;
    by('message').textContent = message;
    by('warning').hidden = !ack;
    by('ack-label').textContent = ack;
    by('ack').checked = false;
    by('ack').required = !!ack;
    by('error').textContent = '';
    by('picker').hidden = !at;
    by('picker').disabled = !at;
    by('confirm').classList.toggle('rb-immediate',request.body.action==='now');
    if (at) {
      const window = request.window;
      by('when').options[0].disabled = !window;
      by('when').value = window && request.preferWindow ? 'window' : 'at';
      by('window').textContent = window ? windowText(window) : 'No upcoming policy window covers this selection.';
      by('at').value = '';
      by('local-zone').textContent = Intl.DateTimeFormat().resolvedOptions().timeZone;
      picker();
    }
    by('confirm').textContent = label;
    by('confirm').disabled = !!ack;
    dialog.showModal();
  }
  function picker() {
    const specific = by('when').value === 'at';
    by('specific').hidden = by('at').disabled = !specific;
    by('at').required = specific;
    by('window').hidden = specific && !!pending.window;
    by('time-note').textContent = specific ?
      'The job can start within 15 minutes of the chosen time, including outside normal reboot hours. Global limits still apply.' :
      'The job can start only during this window. A missed one-time request does not repeat.';
  }
  by('when').onchange = picker;
  function action(items, key) {
    const names = items.map(i => i.name + ' (' + (i.ip || i.id) + ')').join(', ');
    const targets = items.map(i => ({id:i.id, requirement:i.requirement, jobs:i.jobs || []}));
    const body = {action:key, revision:data.revision, targets};
    const request = {path:'',body};
    if (key === 'now') {
      body.confirm = 'REBOOT_NOW';
      review('Reboot now?', names + '\n\nThis requests an immediate restart without waiting for the policy window. Active sessions and services will be interrupted. The agent checks readiness first. The OS normally starts the reboot about a minute after dispatch. The request expires in 15 minutes.',
        'Reboot now', request, 'I authorize an IMMEDIATE restart of the listed hosts.');
    } else if (key === 'at') {
      body.confirm = 'SCHEDULE_REBOOT';
      request.window = data.config.mode !== 'custom' || items.every(i=>data.config.hosts.includes(i.id)) ? data.next_window : null;
      request.preferWindow = items.every(i=>!i.jobs);
      review('Schedule reboot', names + '\n\nThis changes only the listed reboots. Active sessions and services will be interrupted at restart.',
        'Schedule reboot', request, '', true);
    } else if (key === 'cancel') {
      body.confirm = 'CANCEL_REBOOT';
      review('Cancel one-time reboot?', names + '\n\nThe reboot requirement stays visible. Automatic patch jobs keep their own schedules.',
        'Cancel one-time reboot', request);
    } else {
      const item = items[0];
      const single = {path:'/'+encodeURIComponent(item.id),body:{action:key,revision:data.revision,jobs:item.jobs}};
      if (key === 'postpone') {
        review('Postpone · ' + names, 'Skip the current appointment. Wait for the next eligible maintenance window.', 'Postpone', single);
      } else {
        review('Restore schedule · ' + names, 'Remove the one-time change. The saved schedule may allow a restart now.', 'Restore schedule', single);
      }
    }
  }
  const eligible = i => !i.queued && !i.blocked && !['Paused','Host not selected'].includes(i.reason);
  const chosen = () => selectable.filter(i=>selection.has(i.id));
  function updateSelection() {
    const picked = chosen();
    const count = picked.length;
    by('bulk').hidden = !selectable.length;
    by('selected').textContent = count + ' selected' + (count > 250 ? ' · Maximum 250' : '');
    by('all').checked = count > 0 && count === selectable.length;
    by('all').indeterminate = count > 0 && count < selectable.length;
    by('schedule').disabled = !count || count > 250;
    by('now').disabled = by('schedule').disabled || picked.some(i=>!i.online);
  }
  by('all').onchange = () => {
    for (const box of by('list').querySelectorAll('input[type=checkbox]')) {
      box.checked = by('all').checked;
      if (box.checked) selection.add(box.value); else selection.delete(box.value);
    }
    updateSelection();
  };
  by('now').onclick = () => action(chosen(),'now');
  by('schedule').onclick = () => action(chosen(),'at');
  function entry(item, bulk=false) {
    const node = el('div',null,'rb-entry rb-line');
    const info = el('div',null,'rb-info');
    const cves = item.cves || item.unscheduled_cves || [];
    if (bulk && eligible(item)) {
      const label = el('label');
      const box = el('input');
      box.type = 'checkbox';
      box.value = item.id;
      box.setAttribute('aria-label','Select ' + item.name);
      box.checked = selection.has(item.id);
      box.onchange = () => {
        if (box.checked) selection.add(item.id); else selection.delete(item.id);
        updateSelection();
      };
      label.append(box);
      node.append(label);
    }
    const status = !item.jobs ? 'Reboot required · No automatic reboot scheduled' :
      item.reason==='Reboot now' ? 'Immediate restart requested · Expires ' + stamp(item.end) + ' ' + zone() :
      item.queued ? item.reason : item.start ? item.reason+' · '+windowText(item) : item.reason;
    info.append(el('strong',[item.name,...cves].join(' · ')),
      el('span',status,item.missed ? 'status-error' : 'status-warn'));
    info.append(el('small',[item.ip || item.id, !item.online && 'Offline',item.missed && 'Missed window',
      item.blocked && 'Blocked by update management mode',item.checking && 'Checking reboot requirement…',
      item.one_time && 'One-time request', ...(item.packages || []).slice(0,3),
      item.packages?.length > 3 && '+' + (item.packages.length - 3)].filter(Boolean).join(' · ')));
    if (item.last_request_error) info.append(el('span',item.last_request_error,'status-error'));
    node.append(info);
    const row = el('span',null,'rb-line');
    function add(key,label) {
      const b = button(label, () => action([item],key));
      b.dataset.action = key;
      b.disabled = key==='now' && !item.online;
      row.append(b);
    }
    if (eligible(item)) {
      add('now','Reboot now…');
      add('at',item.jobs ? 'Reschedule…' : 'Schedule reboot…');
      if (item.end && !item.one_time) add('postpone','Postpone…');
      if (item.override && !item.one_time) add('reset','Restore schedule…');
    }
    if (item.one_time && !item.queued) add('cancel','Cancel one-time reboot…');
    if (row.children.length) node.append(row);
    return node;
  }
  function result(item) {
    const ok = item.status === 'success';
    return el('div',item.name + ' · ' + stamp(item.at) + ' ' + zone() + ' · ' +
      (ok ? 'Reboot verified' + (item.services.length ? ' · Services active: ' + item.services.join(', ') : '')
          : 'Verification failed · ' + (item.error || 'Check job logs')),ok?'status-ok':'status-error');
  }
  function renderHost() {
    const root = by('host');
    const item = data?.items.find(i => i.id === agent);
    const latest = data?.recent.find(i => i.id === agent);
    const manual = data?.hosts.find(h=>h.id === agent && h.required);
    root.hidden = !enabled || !(item || manual || latest);
    root.replaceChildren();
    if (item) root.append(el('strong','Reboot schedule'),entry(item));
    else if (manual) root.append(el('strong','Reboot schedule'),entry(manual));
    else if (latest) root.append(result(latest));
  }
  function render() {
    const {items,hosts,recent,config:cfg} = data;
    const upcoming = items.filter(i=>i.start && !i.queued).sort((a,b)=>a.start.localeCompare(b.start));
    const missed = items.filter(i=>i.missed).map(i=>i.name);
    const waiting = new Set([...hosts.filter(h=>h.required).map(h=>h.id),...items.map(i=>i.id)]);
    const scheduled = new Set(items.map(i => i.id));
    const manual = hosts.filter(h => h.required && !scheduled.has(h.id));
    const summary = by('dashboard');
    const group = el('div');
    group.append(el('strong','Reboots required · ' + waiting.size),
      el('div',upcoming.length ? 'Next window · ' + upcoming[0].name + ' · ' + windowText(upcoming[0]) : 'No upcoming reboot window','status-muted'));
    if (missed.length) group.append(el('div','Missed window · '+missed.join(', '),'status-error'));
    if (manual.length) group.append(el('div','No automatic job · '+manual.map(h=>h.name).join(', '),'status-warn'));
    summary.replaceChildren(group,button('Scheduled reboots',()=>open(false)));
    summary.hidden = false;
    by('panel').hidden = false;
    by('count').textContent = items.length + ' pending · ' + missed.length + ' missed' + (manual.length ? ' · ' + manual.length + ' unscheduled' : '');
    const mode = cfg.mode === 'custom' ? cfg.start+'–'+cfg.end+' '+cfg.zone+' · '+cfg.hosts.length+' selected · max '+cfg.parallel+' at once'
      : cfg.mode === 'paused' ? 'Automatic reboots paused' : 'Follow patch windows · ' + (data.guard || data.night+' '+data.zone+' · 2 hours for watch and policy jobs');
    by('summary').textContent = [mode, data.guard && 'Global limit '+data.guard, cfg.critical ? 'Immediate restart after future critical updates ON' : 'Immediate restart after future critical updates OFF'].filter(Boolean).join(' · ');
    const rows = [...items,...manual];
    selectable = rows.filter(eligible);
    const ids = new Set(selectable.map(i=>i.id));
    for (const id of selection) if (!ids.has(id)) selection.delete(id);
    by('list').replaceChildren(...rows.map(i=>entry(i,true)));
    updateSelection();
    if (!items.length && !manual.length) by('list').append(el('p','No pending automatic reboots.'));
    by('history').replaceChildren(...recent.map(result));
    if (!recent.length) by('history').append(el('p','No completed reboots in the last 24 hours.'));
    renderHost();
  }
  async function api(path='', options={}) {
    const res = await fetch(endpoint+path,{credentials:'include',signal:AbortSignal.timeout(15000),...options});
    const json = await res.json();
    if (!res.ok) throw new Error(typeof json.detail === 'string' ? json.detail :
      json.detail?.[0]?.msg || 'Check the window, time zone and service names.');
    return json;
  }
  async function refresh() {
    if (!enabled || document.hidden || busy) return;
    const token = ++seq;
    try {
      const next = await api();
      if (token !== seq || !enabled) return;
      const signature = JSON.stringify(next);
      if (signature === lastRender) return;
      data = next;
      if (!dirty) populate();
      render();
      lastRender = signature;
    } catch (e) {
      if (token === seq) {
        by('panel').hidden = false;
        feedback('Could not refresh reboot schedule. '+e.message,true);
      }
    }
  }
  async function submit({path,body}) {
    if (busy) return;
    busy = true;
    ++seq;
    by('save').disabled = by('confirm').disabled = true;
    try {
      await api(path,{method:body.action?'POST':'PUT',headers:{'Content-Type':'application/json','X-CSRF-Token':window.getCookie('fleet_csrf')},body:JSON.stringify(body)});
      if (dialog.open) dialog.close();
      if (!body.action) dirty = false;
      else selection.clear();
      lastRender = '';
      feedback(!body.action ? 'Reboot settings saved. Unscheduled hosts remain unscheduled.' :
        body.action==='now' ? 'Immediate restart requested. Waiting for host checks and verification.' :
        body.action==='cancel' ? 'One-time request canceled.' : 'Reboot schedule updated.');
    } catch(e) {
      if (dialog.open) by('error').textContent = e.message;
      else feedback(e.message,true);
    } finally {
      busy = false;
      by('save').disabled = by('confirm').disabled = false;
      refresh();
    }
  }
  function edit() {
    dirty = true;
    fields();
    feedback('Unsaved changes');
    by('feedback').className = 'status-warn';
  }
  by('form').addEventListener('change', edit);
  by('form').addEventListener('input', edit);
  by('add').onclick = () => {
    for (const box of by('hosts').querySelectorAll('input')) {
      if (!by('team').value || data.hosts.find(h=>h.id===box.value).team===by('team').value) box.checked=true;
    }
    edit();
  };
  by('clear').onclick = () => {
    for (const box of by('hosts').querySelectorAll('input')) box.checked=false;
    edit();
  };
  by('discard').onclick = () => {populate(); feedback('');};
  by('form').onsubmit = event => {
    event.preventDefault();
    const config = {mode:by('mode').value, start:by('start').value,end:by('end').value,
      zone:by('zone').value.trim(),days:selected('days').map(Number),parallel:Number(by('parallel').value),
      hosts:selected('hosts'),critical:by('critical').checked,services:by('services').value.split(',').map(s=>s.trim()).filter(Boolean)};
    if (config.mode==='custom' && (!config.days.length || !config.hosts.length)) return feedback('Choose at least one weekday and host.',true);
    const body = {revision,config};
    if (!config.critical) return submit({path:'',body});
    const names = data.hosts.filter(h=>config.hosts.includes(h.id)).map(h=>h.name+' ('+(h.ip||h.id)+')');
    body.confirm = 'IMMEDIATE_CRITICAL_REBOOT';
    review('Enable automatic reboots for future critical updates?', 'Saving this permission does not reboot any host now or schedule unscheduled hosts. After a new critical fix, the following hosts can restart IMMEDIATELY without waiting for a reboot window. Active connections and services will be interrupted. '+names.join(', '),
      'Enable for future updates', {path:'',body},'I authorize immediate restarts on these hosts without another prompt.');
  };
  by('ack').onchange = () => {by('confirm').disabled = !by('ack').checked;};
  by('cancel').onclick = () => dialog.close();
  by('confirmation').onsubmit = event => {
    event.preventDefault();
    if (!by('picker').hidden && by('when').value==='window') {
      pending.body.action = 'window';
      pending.body.at = pending.window.start;
    } else if (!by('picker').hidden) {
      pending.body.action = 'at';
      const date = new Date(by('at').value);
      if (!(date > new Date())) {by('error').textContent='Choose a future time.'; return;}
      const local = d => new Date(+d-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
      const later = new Date(+date+3600000);
      if (local(date)!==by('at').value || local(later)===by('at').value) {
        by('error').textContent='Choose an unambiguous time outside the clock change.'; return;
      }
      pending.body.at = date.toISOString();
    }
    submit(pending);
  };
  by('reload').onclick = refresh;
  document.addEventListener('visibilitychange',refresh);
  setInterval(()=>{if (enabled && ['panel','dashboard','host'].some(id=>by(id).getClientRects().length)) refresh();},15000);
  window.guardianReboots = {refresh,open,host(id){agent=id;renderHost();refresh();},enable(value){
    if (enabled === value) return;
    enabled = value;
    if (enabled) refresh();
    else {
      ++seq;
      if (dialog.open) dialog.close();
      for (const id of ['panel','dashboard','host']) by(id).hidden=true;
      selection.clear(); selectable=[];
      dirty=false; data=null; lastRender='';
    }
  }};
})();
