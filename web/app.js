'use strict';

// The server's web page: account, API keys and (for admins) users and
// sign-up settings. Talks to the same /v1 API as the app.

const $ = (id) => document.getElementById(id);
const C = ChirpCrypto;
const SCOPE_LABELS = {
  'records:read': 'Read entries',
  'records:read-locked': 'Read locked entries',
  'records:write': 'Add and change entries',
  'media:read': 'Read photos, videos and voice notes',
  'media:write': 'Add photos, videos and voice notes',
  'profile:read': 'Read your profile',
};

let token = sessionStorage.getItem('chirp-token');
let me = null;

class ApiError extends Error {
  constructor(status, body) {
    super((body && body.message) || `HTTP ${status}`);
    this.status = status;
    this.code = body && body.error;
  }
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return null;
  const json = await res.json().catch(() => null);
  if (!res.ok) {
    if (res.status === 401 && token && path !== '/v1/auth/login') signOut(false);
    throw new ApiError(res.status, json);
  }
  return json;
}

const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const c of children) node.append(c);
  return node;
};
const when = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
const bytes = (n) => {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
};
const busy = (form, on) =>
  form.querySelectorAll('button, input').forEach((x) => (x.disabled = on));

async function keysFor(username, password) {
  const p = await api('GET', `/v1/auth/params?username=${encodeURIComponent(username)}`);
  // * Let the "working" state paint before the slow part.
  await new Promise((r) => setTimeout(r, 20));
  return C.passwordKeys(password, C.unb64(p.salt), p.iterations);
}

// ── Sign in ─────────────────────────────────────────────────────────────

$('signin-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  $('signin-error').textContent = 'Unlocking…';
  busy(form, true);
  try {
    const username = $('signin-user').value.trim();
    const keys = await keysFor(username, $('signin-pass').value);
    const res = await api('POST', '/v1/auth/login', {
      username,
      authKey: C.b64(keys.authKey),
      deviceName: `Web: ${navigator.userAgent.match(/(Firefox|Edg|Chrome|Safari)/)?.[1] ?? 'browser'}`,
    });
    token = res.token;
    sessionStorage.setItem('chirp-token', token);
    $('signin-pass').value = '';
    $('signin-error').textContent = '';
    await start();
  } catch (err) {
    $('signin-error').textContent = err.message;
  } finally {
    busy(form, false);
  }
});

async function signOut(callServer = true) {
  if (callServer && token) await api('POST', '/v1/auth/logout').catch(() => {});
  token = null;
  me = null;
  sessionStorage.removeItem('chirp-token');
  $('app').hidden = true;
  $('who').hidden = true;
  $('signin').hidden = false;
}
$('sign-out').addEventListener('click', () => signOut());

// ── Tabs ────────────────────────────────────────────────────────────────

document.querySelectorAll('[data-tab]').forEach((tab) =>
  tab.addEventListener('click', () => showTab(tab.dataset.tab)),
);

function showTab(name) {
  document.querySelectorAll('[data-tab]').forEach((t) =>
    t.classList.toggle('active', t.dataset.tab === name),
  );
  document.querySelectorAll('[data-panel]').forEach((p) =>
    (p.hidden = p.dataset.panel !== name),
  );
  ({ account: loadAccount, keys: loadKeys, users: loadUsers, server: loadServer })[name]();
}

// ── Account ─────────────────────────────────────────────────────────────

async function loadAccount() {
  const [{ sessions }, { devices }] = await Promise.all([
    api('GET', '/v1/sessions'),
    api('GET', '/v1/devices'),
  ]);
  $('sessions').replaceChildren(
    ...sessions.map((s) => {
      const current = s.id === me.session;
      const button = el('button', { textContent: current ? 'This browser' : 'Sign out', disabled: current });
      button.addEventListener('click', async () => {
        await api('DELETE', `/v1/sessions/${s.id}`);
        loadAccount();
      });
      return el('tr', {}, el('td', { textContent: s.deviceName }),
        el('td', { textContent: when(s.lastUsedAt) }),
        el('td', { textContent: when(s.createdAt) }), el('td', {}, button));
    }),
  );
  $('devices').replaceChildren(
    ...(devices.length
      ? devices.map((d) => {
          const button = el('button', { textContent: 'Forget' });
          button.addEventListener('click', async () => {
            await api('DELETE', `/v1/devices/${encodeURIComponent(d.id)}`);
            loadAccount();
          });
          return el('tr', {}, el('td', { textContent: d.name || d.id }),
            el('td', { textContent: when(d.lastSyncAt) }), el('td', {}, button));
        })
      : [el('tr', {}, el('td', { colSpan: 3, className: 'muted', textContent: 'No phone has synced yet.' }))]),
  );
}

$('password-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = $('password-msg');
  if ($('pw-new').value !== $('pw-again').value) {
    msg.textContent = "The new passwords don't match.";
    return;
  }
  busy(form, true);
  msg.textContent = 'Unlocking…';
  try {
    const current = await keysFor(me.username, $('pw-current').value);
    const login = await api('POST', '/v1/auth/login', {
      username: me.username,
      authKey: C.b64(current.authKey),
      deviceName: 'Web: password change',
    });
        const journalKey = await C.open(current.unlockKey, login.wrappedKey, 'journal-key');
    // * Changing the password signs out every other session, so carry on
    // * with this fresh one and drop the old.
    token = login.token;
    sessionStorage.setItem('chirp-token', token);
    const salt = C.random(16);
    const iterations = 310000;
    const next = C.passwordKeys($('pw-new').value, salt, iterations);
    await api('PUT', '/v1/auth/password', {
      currentAuthKey: C.b64(current.authKey),
      authKey: C.b64(next.authKey),
      salt: C.b64(salt),
      iterations,
      wrappedKey: await C.seal(next.unlockKey, journalKey, 'journal-key'),
    });
        form.reset();
    msg.textContent = 'Password changed. Other devices need to sign in again.';
    loadAccount();
  } catch (err) {
    msg.textContent = err.message;
  } finally {
    busy(form, false);
  }
});

$('delete-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!confirm('Delete your account and everything it stores on this server?')) return;
  const form = e.target;
  busy(form, true);
  try {
    const keys = await keysFor(me.username, $('delete-pass').value);
    await api('POST', '/v1/account/delete', { authKey: C.b64(keys.authKey) });
    signOut(false);
  } catch (err) {
    $('delete-msg').textContent = err.message;
  } finally {
    busy(form, false);
  }
});

// ── API keys ────────────────────────────────────────────────────────────

async function loadKeys() {
  const { keys, scopes } = await api('GET', '/v1/keys');
  if (!$('key-scopes').childElementCount) {
    $('key-scopes').append(
      ...scopes.map((s) =>
        el('label', {}, el('input', { type: 'checkbox', value: s, checked: s.endsWith(':read') }),
          ` ${SCOPE_LABELS[s] ?? s}`)),
    );
  }
  $('keys').replaceChildren(
    ...(keys.length
      ? keys.map((k) => {
          const button = el('button', { textContent: 'Delete', className: 'danger' });
          button.addEventListener('click', async () => {
            if (!confirm(`Delete the key "${k.name}"? Anything using it stops working.`)) return;
            await api('DELETE', `/v1/keys/${k.id}`);
            loadKeys();
          });
          return el('tr', {}, el('td', { textContent: k.name }),
            el('td', { textContent: k.scopes.map((s) => SCOPE_LABELS[s] ?? s).join(', ') }),
            el('td', { textContent: when(k.createdAt) }),
            el('td', { textContent: when(k.lastUsedAt) }), el('td', {}, button));
        })
      : [el('tr', {}, el('td', { colSpan: 5, className: 'muted', textContent: 'No API keys yet.' }))]),
  );
}

$('key-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = $('key-msg');
  const scopes = [...$('key-scopes').querySelectorAll('input:checked')].map((x) => x.value);
  if (!scopes.length) {
    msg.textContent = 'Pick at least one thing the key may do.';
    return;
  }
  if (scopes.includes('records:read-locked') && !scopes.includes('records:read')) {
    msg.textContent = 'Reading locked entries also needs "Read entries".';
    return;
  }
  busy(form, true);
  msg.textContent = 'Unlocking…';
  try {
    const keys = await keysFor(me.username, $('key-pass').value);
    const login = await api('POST', '/v1/auth/login', {
      username: me.username,
      authKey: C.b64(keys.authKey),
      deviceName: 'Web: API key',
    });
    const journalKey = await C.open(keys.unlockKey, login.wrappedKey, 'journal-key');
    // * The extra session was only to fetch the wrapped key.
    const extra = token;
    token = login.token;
    await api('POST', '/v1/auth/logout').catch(() => {});
    token = extra;

    const authSecret = C.random(32), unlockSecret = C.random(32);
    const wrapKey = C.hkdf(unlockSecret, C.utf8('chirp-journal/api-key'));
    const { id } = await api('POST', '/v1/keys', {
      name: $('key-name').value.trim(),
      scopes,
      authSecret: C.b64url(authSecret),
      wrappedKey: await C.seal(wrapKey, journalKey, 'api-key'),
    });
    $('key-value').textContent = `cjk_${id}.${C.b64url(authSecret)}.${C.b64url(unlockSecret)}`;
    $('key-created').hidden = false;
    form.reset();
    msg.textContent = '';
    loadKeys();
  } catch (err) {
    msg.textContent = err.message;
  } finally {
    busy(form, false);
  }
});

$('key-copy').addEventListener('click', async () => {
  await navigator.clipboard.writeText($('key-value').textContent);
  $('key-copy').textContent = 'Copied';
});

// ── Users (admin) ───────────────────────────────────────────────────────

async function loadUsers() {
  const { users } = await api('GET', '/v1/admin/users');
  const act = (label, run, cls = '') => {
    const b = el('button', { textContent: label, className: cls });
    b.addEventListener('click', async () => {
      try { await run(); loadUsers(); } catch (err) { alert(err.message); }
    });
    return b;
  };
  $('users').replaceChildren(
    ...users.map((u) => {
      const self = u.id === me.id;
      const actions = el('td', { className: 'actions' });
      if (!self) {
        actions.append(
          act(u.isAdmin ? 'Remove admin' : 'Make admin', () =>
            api('PATCH', `/v1/admin/users/${u.id}`, { isAdmin: !u.isAdmin })),
          act(u.disabled ? 'Enable' : 'Disable', () =>
            api('PATCH', `/v1/admin/users/${u.id}`, { disabled: !u.disabled })),
          act('Sign out everywhere', () => api('POST', `/v1/admin/users/${u.id}/signout`)),
          act('Delete', async () => {
            if (prompt(`Type ${u.username} to delete this account and everything it stores.`) !== u.username) return;
            await api('DELETE', `/v1/admin/users/${u.id}`);
          }, 'danger'),
        );
      } else {
        actions.append(el('span', { className: 'muted', textContent: 'You' }));
      }
      const status = [u.isAdmin ? 'admin' : null, u.disabled ? 'disabled' : null]
        .filter(Boolean).join(', ') || 'active';
      return el('tr', { className: u.disabled ? 'disabled' : '' },
        el('td', { textContent: u.username }),
        el('td', { textContent: u.records }),
        el('td', { className: 'nowrap', textContent: `${u.media} (${bytes(u.mediaBytes)})` }),
        el('td', { textContent: u.devices }),
        el('td', { textContent: when(u.lastActiveAt) }),
        el('td', { textContent: status }), actions);
    }),
  );
}

// ── Server (admin) ──────────────────────────────────────────────────────

async function loadServer() {
  const s = await api('GET', '/v1/admin/settings');
  const facts = [
    ['Version', s.version],
    ['Mode', s.mode === 'single' ? 'One account' : 'Several accounts'],
    ['Accounts', s.users],
    ['Database', bytes(s.databaseBytes)],
    ['Media', bytes(s.mediaBytes)],
    ['Largest file', `${s.maxMediaMb} MB`],
  ];
  $('server-info').replaceChildren(
    ...facts.flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', { textContent: v })]),
  );
  const form = $('signup-form');
  form.querySelectorAll('input[name=signup]').forEach((r) => (r.checked = r.value === s.signup));
  $('signup-code').value = s.signupCode ?? '';
  const single = s.mode === 'single';
  busy(form, single);
  $('signup-msg').textContent = single
    ? 'This server is in single-account mode. Set CHIRP_MODE=multi to let more people sign up.'
    : '';
}

$('signup-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const signup = new FormData(e.target).get('signup');
  try {
    await api('PUT', '/v1/admin/settings', { signup, signupCode: $('signup-code').value });
    $('signup-msg').textContent = 'Saved.';
  } catch (err) {
    $('signup-msg').textContent = err.message;
  }
});

// ── Start ───────────────────────────────────────────────────────────────

async function start() {
  me = await api('GET', '/v1/account');
  $('who-name').textContent = me.username;
  $('who-admin').hidden = !me.isAdmin;
  document.body.classList.toggle('is-admin', me.isAdmin);
  $('who').hidden = false;
  $('signin').hidden = true;
  $('app').hidden = false;
  showTab('account');
}

(async () => {
  const info = await api('GET', '/v1/info');
  $('version').textContent = `v${info.version}`;
  if (info.signupOpen) {
    $('no-account').textContent =
      'No account yet? Create one in the app: Settings → Sync → Your server.';
  }
  if (!C.canSeal()) {
    $('insecure').hidden = false;
    document.body.classList.add('no-seal');
  }
  if (token) {
    try { await start(); return; } catch { /* signed out */ }
  }
  $('signin').hidden = false;
})();
