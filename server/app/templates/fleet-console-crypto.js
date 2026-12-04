(function () {
  'use strict';

  const utf8 = new TextEncoder();
  const decoder = new TextDecoder();
  const rsaHashes = { 'rsa-sha2-256': 'SHA-256', 'rsa-sha2-512': 'SHA-512' };

  function unbase64(value) {
    return Uint8Array.from(atob(value), char => char.charCodeAt(0));
  }

  function base64(bytes) {
    return btoa(String.fromCharCode(...bytes));
  }

  function base64url(bytes) {
    return base64(bytes).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  }

  function equal(a, b) {
    return a.length === b.length && a.every((value, index) => value === b[index]);
  }

  function reader(data) {
    let offset = 0;
    function take(length) {
      if (length > data.length - offset) throw new Error('Invalid OpenSSH key data.');
      const field = data.subarray(offset, offset + length);
      offset += length;
      return field;
    }
    function integer() {
      const field = take(4);
      return new DataView(field.buffer, field.byteOffset, 4).getUint32(0);
    }
    const field = () => take(integer());
    return { take, integer, field, text: () => decoder.decode(field()), done: () => offset === data.length };
  }

  function unsigned(data) {
    return data[0] === 0 ? data.subarray(1) : data;
  }

  function integerValue(data) {
    if (!data.length || data.length > 1024) throw new Error('Unsupported RSA key size.');
    return BigInt('0x' + Array.from(data, byte => byte.toString(16).padStart(2, '0')).join(''));
  }

  function integerBytes(integer) {
    const hex = integer.toString(16);
    return Uint8Array.from((hex.length % 2 ? '0' + hex : hex).match(/../g), part => parseInt(part, 16));
  }

  async function importSigner(file, passphrase, publicKey) {
    if (!window.isSecureContext || !window.crypto?.subtle) {
      throw new Error('Trust the portal HTTPS certificate before selecting a private key.');
    }
    if (file.size > 65536) throw new Error('The private-key file is too large.');
    const requested = unbase64(publicKey.split(' ')[1]);
    const pem = await file.text();
    const keyLabel = 'OPENSSH PRIVATE KEY';
    const envelope = new RegExp(String.raw`^-----BEGIN ${keyLabel}-----\s+([A-Za-z0-9+/=\s]+)\s+-----END ${keyLabel}-----$`);
    const match = pem.trim().match(envelope);
    if (!match) throw new Error('Select a private key in OpenSSH format.');
    const encoded = unbase64(match[1].replace(/\s/g, ''));
    let plaintext;
    try {
      const outer = reader(encoded);
      if (decoder.decode(outer.take(15)) !== 'openssh-key-v1\0') throw new Error('Invalid OpenSSH key.');
      const cipher = outer.text();
      const kdf = outer.text();
      const options = outer.field();
      if (outer.integer() !== 1 || !equal(outer.field(), requested)) {
        throw new Error('This file does not match the saved public key.');
      }
      const data = outer.field();
      if (!outer.done()) throw new Error('Invalid OpenSSH key.');
      if (cipher === 'none' && kdf === 'none' && !options.length) {
        plaintext = data;
      } else if (cipher === 'aes256-ctr' && kdf === 'bcrypt') {
        if (!passphrase) throw new Error('Enter the passphrase for the selected key.');
        const config = reader(options);
        const salt = config.field();
        const rounds = config.integer();
        if (!config.done() || salt.length < 8 || salt.length > 64 || rounds < 1 || rounds > 256) {
          throw new Error('Unsupported OpenSSH encryption parameters.');
        }
        const password = utf8.encode(passphrase);
        let derived;
        try {
          derived = window.fleetConsoleBcrypt(password, salt, rounds);
          const key = await crypto.subtle.importKey('raw', derived.subarray(0, 32), 'AES-CTR', false, ['decrypt']);
          plaintext = new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-CTR', counter: derived.subarray(32), length: 128 }, key, data));
        } finally {
          password.fill(0);
          derived?.fill(0);
        }
      } else {
        throw new Error('Unsupported OpenSSH encryption. Use a key in OpenSSH AES-256-CTR format.');
      }
      const input = reader(plaintext);
      if (input.integer() !== input.integer()) throw new Error('Incorrect key passphrase.');
      const expected = reader(requested);
      const type = input.text();
      if (type !== expected.text()) throw new Error('The private and public keys do not match.');
      const keys = new Map();
      if (type === 'ssh-ed25519') {
        if (!equal(input.field(), expected.field())) throw new Error('The private and public keys do not match.');
        const secret = input.field();
        if (secret.length !== 64) throw new Error('Invalid Ed25519 private key.');
        // RFC 8410 PKCS#8 wrapper for an Ed25519 seed.
        const pkcs8 = new Uint8Array(48);
        pkcs8.set([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]);
        pkcs8.set(secret.subarray(0, 32), 16);
        try {
          keys.set(type, await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']));
        } finally {
          pkcs8.fill(0);
        }
      } else if (type === 'ssh-rsa') {
        const n = input.field(), e = input.field();
        if (!equal(e, expected.field()) || !equal(n, expected.field())) throw new Error('The private and public keys do not match.');
        const d = input.field(), qi = input.field(), p = input.field(), q = input.field();
        const exponent = integerValue(d), primeP = integerValue(p), primeQ = integerValue(q);
        const rsa = { kty: 'RSA', n: base64url(unsigned(n)), e: base64url(unsigned(e)),
          d: base64url(unsigned(d)), qi: base64url(unsigned(qi)), p: base64url(unsigned(p)), q: base64url(unsigned(q)),
          dp: base64url(integerBytes(exponent % (primeP - 1n))), dq: base64url(integerBytes(exponent % (primeQ - 1n))) };
        for (const [algorithm, hash] of Object.entries(rsaHashes)) {
          keys.set(algorithm, await crypto.subtle.importKey('jwk', rsa, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['sign']));
        }
      } else {
        throw new Error('Use an Ed25519 or RSA key.');
      }
      return async (challenge, username) => {
        const data = unbase64(challenge.data);
        if (data.length > 8192 || !keys.has(challenge.algorithm)) throw new Error('Unexpected SSH signing request.');
        const request = reader(data);
        const session = request.field();
        if (session.length < 20 || session.length > 64 || request.take(1)[0] !== 50 ||
            request.text() !== username || request.text() !== 'ssh-connection' || request.text() !== 'publickey' ||
            request.take(1)[0] !== 1 || request.text() !== challenge.algorithm ||
            !equal(request.field(), requested) || !request.done()) {
          throw new Error('Unexpected SSH signing request.');
        }
        const key = keys.get(challenge.algorithm);
        keys.clear();
        return base64(new Uint8Array(await crypto.subtle.sign(key.algorithm.name, key, data)));
      };
    } finally {
      plaintext?.fill(0);
      encoded.fill(0);
    }
  }

  window.fleetConsoleCrypto = { importSigner };
})();
