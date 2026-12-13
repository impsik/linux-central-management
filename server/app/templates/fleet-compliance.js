(() => {
  const by = key => document.getElementById('bc-' + key);
  const tab = document.getElementById('compliance-tab');
  const element = (tag, text, cls = '') => {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = cls;
    return node;
  };
  const time = stamp => stamp ? new Date(stamp).toLocaleString() : '—';
  const date = d => [d.getFullYear(), d.getMonth()+1, d.getDate()].map(n => String(n).padStart(2, '0')).join('-');
  let report, timer, generation = 0, busy = false, scheduleEdited = false;

  async function request(path, body, file = false) {
    const options = {cache:'no-store'};
    if (body) Object.assign(options, {
      method:'POST', body:JSON.stringify(body),
      headers:{'Content-Type':'application/json', 'X-CSRF-Token':window.getCookie('fleet_csrf')}
    });
    const res = await fetch('/baseline' + path, options);
    if (!res.ok) {
      const error = await res.json().catch(() => ({}));
      throw new Error(typeof error.detail === 'string' ? error.detail : 'Request failed (' + res.status + ')');
    }
    return file ? res.blob() : res.json();
  }

  function edit(row, key, revoke) {
    const dialog = by('dialog');
    by('form').reset();
    by('error').textContent = '';
    by('title').textContent = row.host + ' · ' + report.controls[key];
    by('period').hidden = by('days').disabled = revoke;
    by('submit').textContent = revoke ? 'Revoke exception' : 'Save exception';
    by('form').onsubmit = async event => {
      event.preventDefault();
      by('submit').disabled = true;
      try {
        await request('/exceptions', {agent:row.agent, control:key, reason:by('reason').value.trim(),
          days:revoke ? 0 : Number(by('days').value)});
        dialog.close();
        await refresh(revoke ? 'Exception revoked.' : 'Exception saved.');
      } catch (error) {
        by('error').textContent = error.message;
      } finally {
        by('submit').disabled = false;
      }
    };
    dialog.showModal();
  }

  function matches(row, key) {
    const filter = by('result').value;
    if (by('control').value && by('control').value !== key) return false;
    if (filter === 'exception') return !!row.exceptions[key];
    if (filter === 'change') return !!row.changed[key];
    if (filter === 'fail' && row.exceptions[key]) return false;
    return !filter || row.checks[key] === filter;
  }

  function renderHosts() {
    if (!report) return;
    const hosts = by('hosts');
    const expanded = new Set([...hosts.querySelectorAll('details[open]')].map(d => d.dataset.agent));
    const query = by('search').value.toLowerCase().trim();
    const nodes = [];
    for (const row of report.rows) {
      if (![row.host,row.ip,row.agent].some(s => s?.toLowerCase().includes(query))) continue;
      const keys = Object.keys(report.controls).filter(key => matches(row,key));
      if (!keys.length) continue;
      const item = element('details', '', 'bc-block');
      item.dataset.agent = row.agent;
      item.open = expanded.has(row.agent);
      const summary = element('summary', '');
      const state = !row.supported ? 'Update agent' : row.pending ? 'Scanning…' : row.failed ? 'Scan failed'
        : row.stale ? 'Overdue' : !row.at ? 'Not scanned' : 'Checked ' + time(row.at);
      const failures = Object.keys(row.checks).filter(k => row.checks[k] === 'fail' && !row.exceptions[k]).length;
      summary.append(element('span',row.host || row.agent),element('span',row.ip || '', 'muted'),
        element('span',row.passed + '/' + Object.keys(report.controls).length + ' passed'),
        element('span',failures ? failures + ' open' : '', 'bc-fail'),
        element('span',state, row.failed || row.stale ? 'bc-fail' : 'muted'));
      item.append(summary,element('p',[row.online?'Online':'Offline',row.os,row.agent,
        'Last successful scan ' + time(row.at)].join(' · '),'muted'));
      for (const key of keys) {
        const check = element('div','','bc-line bc-check');
        const status = row.checks[key], exception = row.exceptions[key];
        check.append(element('strong',report.controls[key]));
        if (row.changed[key]) check.append(element('span','Previously ' + row.changed[key],'muted'));
        check.append(element('span', {pass:'Passed',fail:'Failed',unknown:'Unknown'}[status],'bc-'+status));
        if (report.admin && (exception || status === 'fail')) {
          const button = element('button',exception?'Revoke':'Add exception','btn');
          button.type = 'button';
          button.onclick = () => edit(row,key,!!exception);
          check.append(button);
        }
        if (exception) check.append(element('small', ['Exception until '+time(exception.until),
          exception.actor,exception.reason].filter(Boolean).join(' · ')));
        item.append(check);
      }
      nodes.push(item);
    }
    by('count').textContent = nodes.length + ' of ' + report.rows.length + ' hosts';
    hosts.replaceChildren(...(nodes.length ? nodes : [element('p','No hosts match these filters.')]));
  }

  function render() {
    for (const id of ['scan','settings','export']) by(id).hidden = !report.admin;
    if (report.admin) {
      const s = report.schedule;
      if (!scheduleEdited) by('hours').value = String(s.hours);
      by('next').textContent = s.hours ? 'Next scan ' + time(s.next) + ' · Last run ' + time(s.last) : 'Automatic scans are off.';
    }
    if (by('control').options.length === 1) {
      for (const [k,v] of Object.entries(report.controls)) by('control').add(new Option(v,k));
    }
    const checks = report.rows.flatMap(row => Object.keys(row.checks).map(k =>
      row.checks[k] === 'fail' && row.exceptions[k] ? 'exception' : row.checks[k]));
    const count = v => checks.filter(val => val === v).length;
    by('cards').replaceChildren(...[
      [count('pass') + ' / ' + checks.length,'Checks passed'],[count('fail'),'Open failures'],
      [count('unknown'),'Unknown'],[report.rows.reduce((n,r) => n + Object.keys(r.exceptions).length,0),'Active exceptions']
    ].map(([value,label]) => {
      const card = element('div','');
      card.append(element('strong',value,label === 'Open failures' && value ? 'bc-fail' : ''),element('span',label,'muted'));
      return card;
    }));
    const history = report.trend.slice().reverse().map(day => {
      const line = element('div','','bc-line');
      const bar = document.createElement('progress');
      bar.max = day.total;
      bar.value = day.passed;
      bar.setAttribute('aria-label','Checks passed on '+day.day);
      line.append(element('span',day.day),bar,element('span',day.passed+' / '+day.total+' passed · '+day.hosts+' hosts'));
      return line;
    });
    by('trend').replaceChildren(...(history.length ? history : [element('p','No scans recorded yet.')]));
    renderHosts();
  }

  function loading(label) {
    by('status').innerHTML = window.activityNotice(label, 'Results will update automatically.');
  }

  async function refresh(message = '', background = false) {
    clearTimeout(timer);
    const token = ++generation;
    if (!background) loading('Loading compliance checks…');
    try {
      const data = await request('');
      if (token !== generation) return;
      const changed = !report || JSON.stringify(data.rows) !== JSON.stringify(report.rows) ||
        JSON.stringify(data.schedule) !== JSON.stringify(report.schedule);
      report = data;
      if (changed || !background) render();
      const pending = data.rows.filter(row => row.pending).length;
      const due = data.schedule?.next && new Date(data.schedule.next) <= new Date(data.at);
      if (pending || due) loading(pending ? 'Scanning ' + pending + ' hosts…' : 'Waiting for the scheduled scan…');
      else by('status').textContent = message || 'Last refreshed ' + time(data.at);
      timer = setTimeout(() => {
        if (tab.classList.contains('active')) refresh('',true);
      },pending || due ? 3000 : 60000);
    } catch (error) {
      if (token === generation) by('status').textContent = 'Could not refresh. ' + error.message;
    }
  }

  async function action(label, callback) {
    if (busy) return;
    busy = true;
    clearTimeout(timer);
    ++generation;
    loading(label);
    const buttons = ['scan','save','zip','log','refresh'].map(by);
    buttons.forEach(b => b.disabled = true);
    try {
      await refresh(await callback());
    } catch (error) {
      by('status').textContent = error.message;
    } finally {
      buttons.forEach(b => b.disabled = false);
      busy = false;
    }
  }

  function download(signed) {
    return action('Preparing audit export…', async () => {
      const start = new Date(by('start').value+'T00:00:00'), end = new Date(by('end').value+'T00:00:00');
      end.setDate(end.getDate()+1);
      if (!(start < end)) throw new Error('Choose a valid date range.');
      const params = new URLSearchParams({start:start.toISOString(),end:end.toISOString(),signed});
      const blob = await request('/evidence?'+params,null,true);
      const link = document.createElement('a');
      link.download = signed ? 'guardian-evidence.zip' : 'guardian-audit.jsonl';
      link.href = URL.createObjectURL(blob);
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href),30000);
      return 'Download started.';
    });
  }

  by('search').oninput = renderHosts;
  for (const id of ['control','result']) by(id).onchange = renderHosts;
  by('start').value = by('end').value = date(new Date());
  by('cancel').onclick = () => by('dialog').close();
  by('refresh').onclick = () => refresh();
  by('scan').onclick = () => action('Starting read-only checks…', async () => {
    const result = await request('/scan',{});
    return result.queued ? 'Scan completed.' : 'No additional online hosts eligible for scanning.';
  });
  by('hours').onchange = () => { scheduleEdited = true; };
  by('save').onclick = () => action('Saving schedule…',async () => {
    await request('/schedule',{hours:Number(by('hours').value)});
    scheduleEdited = false;
    return 'Schedule saved.';
  });
  by('zip').onclick = () => download(true);
  by('log').onclick = () => download(false);
  window.guardianCompliance = {open:() => refresh()};
})();
