(() => {
  'use strict';
  const by = id => document.getElementById('rb-' + id);
  if (!by('panel')) return;
  const endpoint = '/scheduled-reboots';
  const dialog = by('dialog');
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
    by('save').textContent = by('critical').checked ? 'Review immediate reboot permission…' : 'Save reboot settings';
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
    by('at').disabled = !at;
    by('at').required = at;
    by('at').value = '';
    by('local-zone').textContent = Intl.DateTimeFormat().resolvedOptions().timeZone;
    by('confirm').textContent = label;
    by('confirm').disabled = !!ack;
    dialog.showModal();
  }
  function action(item, key) {
    const body = {action:key, revision:data.revision, jobs:item.jobs};
    const request = {path:'/'+encodeURIComponent(item.id),body};
    const host = item.name + ' (' + (item.ip || item.id) + ')';
    if (key === 'now') {
      body.confirm = 'REBOOT_NOW';
      review('Reboot now · ' + host, 'This bypasses the reboot schedule. Sessions and services will be interrupted as soon as the host is ready. This request expires in 15 minutes.',
        'Reboot now', request, 'I authorize an IMMEDIATE restart of ' + host);
    } else if (key === 'at') {
      review('Reschedule · ' + host, 'Choose a future time for this reboot only. The start window lasts 15 minutes and can override normal hours. Global restrictions apply.',
        'Schedule reboot', request, '', true);
    } else if (key === 'postpone') {
      review('Postpone · ' + host, 'Skip the current appointment. Wait for the next eligible maintenance window.', 'Postpone', request);
    } else {
      review('Restore schedule · ' + host, 'Remove the one-time change. The saved schedule may allow a restart now.', 'Restore schedule', request);
    }
  }
  function entry(item) {
    const node = el('div',null,'rb-entry rb-line');
    const info = el('div');
    info.append(el('strong',item.name + ' · ' + item.cves.join(', ')),
      el('span',windowText(item),item.missed ? 'status-error' : 'status-warn'));
    info.append(el('small',[!item.online && 'Offline',item.missed && 'Missed window',
      item.start && !item.queued && item.reason, ...item.packages.slice(0,3),
      item.packages.length > 3 && '+' + (item.packages.length - 3)].filter(Boolean).join(' · ')));
    node.append(info);
    if (!item.queued && !['Paused','Host not selected'].includes(item.reason)) {
      const row = el('span',null,'rb-line');
      for (const [key,label] of [['now','Reboot now…'],['at','Reschedule…'],['postpone','Postpone…'],['reset','Restore schedule…']]) {
        if ((key==='reset' && !item.override) || (key==='postpone' && !item.end)) continue;
        const b = button(label, () => action(item,key));
        b.dataset.action = key;
        b.disabled = key==='now' && !item.online;
        row.append(b);
      }
      node.append(row);
    }
    return node;
  }
  function result(item) {
    const ok = item.status === 'success';
    return el('div',item.name + ' · ' + stamp(item.at) + ' ' + zone() + ' · ' +
      (ok ? 'Reboot verified' + (item.services.length ? ' · Services active: ' + item.services.join(', ') : '')
          : 'Verification failed · ' + (item.error || 'Check job logs')),ok?'status-ok':'status-error');
  }
  function unscheduled(host) {
    const node = el('div',null,'rb-entry rb-line');
    const info = el('div');
    info.append(el('strong',[host.name, ...(host.unscheduled_cves || [])].join(' · ')),
      el('span','Reboot required · No automatic reboot scheduled','status-warn'));
    node.append(info);
    return node;
  }
  function renderHost() {
    const root = by('host');
    const item = data?.items.find(i => i.id === agent);
    const latest = data?.recent.find(i => i.id === agent);
    const manual = data?.hosts.find(h=>h.id === agent && h.required);
    root.hidden = !enabled || !(item || manual || latest);
    root.replaceChildren();
    if (item) root.append(el('strong','Reboot schedule'),entry(item));
    else if (manual) root.append(el('strong','Reboot schedule'),unscheduled(manual));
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
    by('summary').textContent = [mode, data.guard && 'Global limit '+data.guard, cfg.critical ? 'Immediate critical reboots ON' : 'Immediate critical reboots OFF'].filter(Boolean).join(' · ');
    by('list').replaceChildren(...items.map(entry));
    if (!items.length && !manual.length) by('list').append(el('p','No pending automatic reboots.'));
    by('list').append(...manual.map(unscheduled));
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
      await api(path,{method:path?'POST':'PUT',headers:{'Content-Type':'application/json','X-CSRF-Token':window.getCookie('fleet_csrf')},body:JSON.stringify(body)});
      if (dialog.open) dialog.close();
      if (!path) dirty = false;
      lastRender = '';
      feedback(path?'Reboot schedule updated.':'Reboot settings saved.');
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
    review('Allow immediate reboots?', 'After a new critical fix, the following hosts can restart IMMEDIATELY without waiting for a reboot window. Active connections and services will be interrupted. '+names.join(', '),
      'Allow immediate reboots', {path:'',body},'I authorize immediate restarts on these hosts without another prompt.');
  };
  by('ack').onchange = () => {by('confirm').disabled = !by('ack').checked;};
  by('cancel').onclick = () => dialog.close();
  by('confirmation').onsubmit = event => {
    event.preventDefault();
    if (pending.body.action==='at') {
      const date = new Date(by('at').value);
      if (!(date > new Date())) {by('error').textContent='Choose a future time.'; return;}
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
      dirty=false; data=null; lastRender='';
    }
  }};
})();
