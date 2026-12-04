import { pbkdf } from 'bcrypt-pbkdf';

window.fleetConsoleBcrypt = function (password, salt, rounds) {
  const result = new Uint8Array(48);
  if (pbkdf(password, password.length, salt, salt.length, result, result.length, rounds) !== 0) {
    throw new Error('Could not decrypt the OpenSSH key.');
  }
  return result;
};
