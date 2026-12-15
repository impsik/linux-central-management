(() => {
  const by = id => document.getElementById('perf-' + id);
  const panel = by('panel');
  const root = '/dashboard/performance';
  let timer, revision = 0, loaded = false, dirty = false, submitting = false, runningNow = false;
  const text = (tag, value, cls) => {
    const node = document.createElement(tag);
    node.textContent = value;
    if (cls) node.className = cls;
    return node;
  };
  const time = stamp => stamp ? new Date(stamp).toLocaleString() : '—';
  const display = (value, unit) => value == null ? '—' : value + unit;

  function fields() {
    for (const id of ['at', 'zone']) {
      by(id).disabled = by('mode').value !== 'daily';
      by(id).parentElement.hidden = by(id).disabled;
    }
  }

  function metric(label, sample) {
    const card = text('div', '', 'perf-metric');
    const cpu = text('strong', display(sample?.cpu, '%'));
    const bar = document.createElement('progress');
    bar.setAttribute('aria-label', label + ' CPU');
    bar.max = Math.max(100, sample?.cpu || 0);
    bar.value = sample?.cpu || 0;
    card.append(text('span', label), cpu, bar, text('span', 'Memory ' + display(sample?.memory, ' MiB'), 'status-muted'));
    if (sample?.limit) card.append(text('span', 'Limit ' + sample.limit + ' cores', 'status-muted'));
    return card;
  }

  function render(data) {
    const activity = data.activity, last = data.last;
    const running = activity.running || data.requested;
    runningNow = Boolean(running);
    const active = data.enabled && data.online;
    by('time').textContent = 'Updated ' + new Date().toLocaleTimeString();
    by('stats').replaceChildren(metric('Portal CPU', data.portal));
    if (data.external) by('stats').append(metric('CVE worker CPU', activity.usage));
    by('state').className = !active ? 'status-warn' : running ? 'is-busy' : 'status-ok';
    by('state').textContent = !data.enabled ? 'Disabled by server configuration' :
      !data.online ? 'Worker offline · last seen ' + time(data.heartbeat) :
      activity.running ? 'Syncing ' + activity.current + ' · ' + activity.done + ' of ' + activity.releases.length + ' complete' :
      data.requested ? 'Waiting for the worker…' : 'Idle';
    by('feeds').textContent = 'Feeds · ' + (data.releases.join(', ') || 'No matching releases') +
      (data.unknown ? ' · Some APT hosts have no matching feed' : '');
    by('next').textContent = 'Next sync · ' + (active && !running ? time(data.next) + ' (browser time)' : '—');
    by('last').textContent = !last.finished ? 'No completed sync yet' :
      'Last sync · ' + time(last.finished) + (last.empty ? ' · No matching releases' :
        ' · ' + last.seconds + ' s · ' + (last.processed || 0) + ' CVE records · ' +
        (last.unchanged || 0) + ' unchanged feeds' + (last.failed?.length ? ' · Failed: ' + last.failed.join(', ') : ''));
    by('last').className = last.failed?.length ? 'status-error' : 'perf-note';
    const jobs = data.jobs.map(job => text('div', job.type + ' · ' + job.count + ' ' + job.status));
    if (running) jobs.unshift(text('div', 'CVE metadata · ' + (activity.running ? 'running' : 'queued')));
    by('jobs').replaceChildren(...(jobs.length ? jobs : [text('div', 'No active jobs', 'status-muted')]));
    if (!loaded || !dirty) {
      for (const id of ['scope','mode','at','zone']) by(id).value = data.schedule[id];
      by('interval').textContent = 'Every ' + (data.interval / 60) + ' min';
      fields();
    }
    loaded = true;
    by('save').disabled = !!(submitting || running || !dirty);
    by('sync').disabled = !!(submitting || running || !active || dirty || !data.releases.length);
  }

  async function refresh() {
    clearTimeout(timer);
    const ticket = ++revision;
    if (panel.hidden) return;
    if (document.hidden || !panel.getClientRects().length) {
      timer = setTimeout(refresh, 5000);
      return;
    }
    try {
      const res = await fetch(root, {cache:'no-store'});
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (ticket === revision) render(data);
    } catch {
      if (ticket !== revision) return;
      by('state').className = 'status-error';
      by('state').textContent = 'Performance data unavailable. Retrying…';
      by('sync').disabled = by('save').disabled = true;
    } finally {
      if (ticket === revision) timer = setTimeout(refresh, 5000);
    }
  }

  async function submit(save) {
    if (submitting || !loaded) return;
    submitting = true;
    ++revision;
    clearTimeout(timer);
    by('sync').disabled = by('save').disabled = true;
    const feedback = by('feedback');
    feedback.className = 'is-busy';
    feedback.textContent = save ? 'Saving…' : 'Requesting sync…';
    const body = Object.fromEntries(['scope','mode','at','zone'].map(id => [id,by(id).value]));
    try {
      const res = await fetch(root + (save ? '/schedule' : '/sync'), {
        method: save ? 'PUT' : 'POST',
        headers: {'Content-Type':'application/json','X-CSRF-Token':window.getCookie('fleet_csrf')},
        body: save ? JSON.stringify(body) : undefined
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(typeof err.detail === 'string' ? err.detail : 'Check the start time and IANA time zone.');
      }
      if (save) dirty = false;
      feedback.className = 'status-ok';
      feedback.textContent = save ? 'Schedule saved.' : 'Sync requested.';
    } catch (e) {
      feedback.className = 'status-error';
      feedback.textContent = e.message;
    } finally {
      submitting = false;
      refresh();
    }
  }
  function close() {
    ++revision;
    clearTimeout(timer);
    if (by('open').hidden) {
      loaded = dirty = false;
      by('stats').replaceChildren();
      for (const id of ['time','feeds','next','last','jobs','feedback','state']) by(id).textContent = '';
    }
    panel.hidden = true;
    by('open').setAttribute('aria-expanded','false');
  }
  by('open').onclick = () => {
    if (!panel.hidden) return close();
    panel.hidden = false;
    by('open').setAttribute('aria-expanded','true');
    refresh();
  };
  by('form').oninput = by('form').onchange = () => {
    fields();
    dirty = true;
    by('feedback').textContent = 'Unsaved changes';
    by('feedback').className = 'status-muted';
    by('sync').disabled = true;
    by('save').disabled = !loaded || submitting || runningNow;
  };
  by('form').onsubmit = event => { event.preventDefault(); submit(true); };
  by('sync').onclick = () => submit(false);
  window.guardianPerformance = {close};
})();
