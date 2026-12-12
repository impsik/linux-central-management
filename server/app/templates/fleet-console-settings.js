(function () {
  'use strict';

  const byId = id => document.getElementById(id);
  const endpoint = '/sshkeys/console';

  async function request(path = '', method = 'GET', payload) {
    const csrf = document.cookie.split('; ').find(part => part.startsWith('fleet_csrf='))?.slice(11) || '';
    const response = await fetch(endpoint + path, {
      method, credentials: 'same-origin',
      headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const result = await response.json();
    if (!response.ok) throw new Error(typeof result.detail === 'string' ? result.detail : 'Unable to save Console SSH settings.');
    return result;
  }

  function label(text, input) {
    const element = document.createElement('label');
    element.append(text + ' ', input);
    return element;
  }

  function slotFieldset(slot, key) {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'console-key-slot';
    const legend = document.createElement('legend');
    legend.textContent = 'Key ' + slot + (key ? ' · ' + key.fingerprint : '');
    fieldset.append(legend);
    return fieldset;
  }

  async function openSettings() {
    const dialog = byId('console-settings');
    const slots = byId('console-settings-slots');
    const status = byId('console-settings-status');
    if (!dialog.open) dialog.showModal();
    slots.replaceChildren();
    status.innerHTML = window.activityNotice('Loading Console settings…', 'Checking the keys saved in your profile.');
    try {
      const profile = await request();
      for (let slot = 1; slot <= profile.limit; slot++) {
        const key = profile.keys[slot];
        const group = slotFieldset(slot, key);
        const input = document.createElement('textarea');
        input.rows = 2;
        input.maxLength = 8192;
        input.placeholder = 'ssh-ed25519 AAAA…';
        input.value = key?.public_key || '';
        group.append(label('Public key', input));
        const save = document.createElement('button');
        save.type = 'button';
        save.className = 'btn btn-primary';
        save.textContent = key ? 'Replace' : 'Save';
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'btn';
        remove.textContent = 'Remove';
        async function update(method, payload) {
          save.disabled = remove.disabled = true;
          try {
            await request('/' + slot, method, payload);
            if (dialog.open) await openSettings();
            status.textContent = 'Console keys updated.';
          } catch (error) {
            status.textContent = error.message;
            save.disabled = remove.disabled = false;
          }
        }
        save.addEventListener('click', () => update('PUT', { public_key: input.value.trim() }));
        remove.addEventListener('click', () => update('DELETE'));
        group.append(save);
        if (key) group.append(remove);
        slots.append(group);
      }
      status.textContent = '';
    } catch (error) {
      status.textContent = error.message;
    }
  }

  function openLogin(onConnect) {
    const dialog = byId('console-ssh-login');
    const status = byId('console-ssh-login-status');
    const slots = byId('console-ssh-login-slots');
    const username = byId('console-ssh-username');
    const submit = byId('console-ssh-submit');
    const form = byId('console-ssh-login-form');
    const inputs = [];
    slots.replaceChildren();
    form.reset();
    status.innerHTML = window.activityNotice('Loading Console settings…', 'Checking the keys saved in your profile.');
    submit.disabled = true;
    dialog.showModal();
    byId('console-ssh-cancel').onclick = () => dialog.close();
    dialog.onclose = () => {
      slots.replaceChildren();
      form.reset();
      inputs.length = 0;
    };
    request().then(profile => {
      if (!dialog.open) return;
      for (const [slot, key] of Object.entries(profile.keys)) {
        const group = slotFieldset(slot, key);
        const file = document.createElement('input');
        file.type = 'file';
        const passphrase = document.createElement('input');
        passphrase.type = 'password';
        passphrase.autocomplete = 'off';
        group.append(label('Private key file', file), label('Passphrase (if set)', passphrase));
        slots.append(group);
        inputs.push({ slot, key, file, passphrase });
      }
      submit.disabled = !inputs.length;
      status.textContent = inputs.length ? '' : 'Save a public key under My settings first.';
    }).catch(error => { status.textContent = error.message; });
    form.onsubmit = async event => {
      event.preventDefault();
      submit.disabled = true;
      const name = username.value.trim();
      const signers = new Map();
      const selected = [];
      try {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/.test(name)) throw new Error('Enter a valid Linux username.');
        for (const { slot, key, file, passphrase } of inputs) {
          if (!file.files[0]) continue;
          signers.set(key.fingerprint, await window.fleetConsoleCrypto.importSigner(file.files[0], passphrase.value, key.public_key));
          selected.push(slot);
        }
        if (!selected.length) throw new Error('Select a private key file.');
        if (dialog.open) {
          dialog.close();
          onConnect({ username: name, slots: selected, signers });
        }
      } catch (error) {
        status.textContent = error.message;
      } finally {
        submit.disabled = false;
        for (const input of inputs) input.passphrase.value = '';
      }
    };
  }

  window.fleetConsoleSettings = { openSettings, openLogin };
})();
