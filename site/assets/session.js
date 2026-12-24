/* Browser proof shared by signed-in tabs on this origin. The private key stays in IndexedDB. */
(() => {
  'use strict';
  const encoder = new TextEncoder();
  const storeName = 'signing-keys';
  const privatePaths = new Set(['/dashboard', '/review', '/api/review/requests', '/api/review/security-summary',
    '/api/review/monitor','/api/review/device-check','/api/review/devices/revoke','/api/review/decision/options', '/api/review/decision', '/api/accounts/logout', '/api/session/activity']);
  const entryPaths = new Set(['/verify','/login','/signup','/api/accounts/register/options',
    '/api/accounts/register/verify','/api/accounts/login/options','/api/accounts/login/verify']);
  let database;
  let documentKey;

  function openDatabase() {
    if (database) return database;
    database = new Promise((resolve, reject) => {
      const request = indexedDB.open('lab-browser-sessions', 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(storeName, {keyPath:'id'}).createIndex('expiry', 'expires');
      };
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => { db.close(); database = undefined; };
        resolve(db);
      };
    }).catch(error => { database = undefined; throw error; });
    return database;
  }

  async function transaction(mode, operation) {
    const db = await openDatabase();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const request = operation(tx.objectStore(storeName));
      tx.oncomplete = () => resolve(request.result);
      tx.onabort = () => reject(tx.error || Error('Browser storage is unavailable.'));
      tx.onerror = () => reject(tx.error || Error('Browser storage is unavailable.'));
    });
  }

  const base64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  async function sha256(bytes) {
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
      value => value.toString(16).padStart(2, '0')).join('');
  }

  async function createLoginKey() {
    try {
      const keys = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, false, ['sign','verify']);
      const raw = await crypto.subtle.exportKey('raw', keys.publicKey);
      const id = await sha256(raw);
      // The server enforces the session lifetime. Allow time for the passkey ceremony
      // before that lifetime starts. Retain concurrently prepared keys in separate rows.
      const now = Date.now();
      await saveKey(id, keys.privateKey, now + 2 * 60 * 60 * 1000);
      return base64(raw);
    } catch {
      throw Error('This browser could not save a protected sign-in key. Allow site storage and try again.');
    }
  }

  async function saveKey(id, privateKey, expires) {
    const now = Date.now();
    await transaction('readwrite', store => {
      const expired = store.index('expiry').openCursor(IDBKeyRange.upperBound(now));
      expired.onsuccess = () => {
        const cursor = expired.result;
        if (cursor) { cursor.delete(); cursor.continue(); }
      };
      return store.put({id, privateKey, expires});
    });
  }

  async function signedFetch(target, options = {}, entry = '') {
    const visitor = entry === 'visit';
    const url = new URL(target, location.origin);
    url.hash = '';
    if (url.origin !== location.origin || !(entry ? entryPaths : privatePaths).has(url.pathname)) throw Error('Invalid private request.');
    const method = (options.method || 'GET').toUpperCase();
    if (options.body != null && typeof options.body !== 'string') throw Error('Invalid private request body.');
    const signal = options.signal || AbortSignal.timeout(15000);
    const common = {mode:'same-origin', credentials:'same-origin', cache:'no-store', redirect:'error', signal};
    const challenge = await fetch(visitor ? '/access/challenge' : '/api/session/challenge', {...common, method:'POST',
      headers:{'Content-Type':'application/json'}, body:'{}'});
    if (!challenge.ok) return challenge;
    const {keyId, nonce} = await challenge.json();
    if (!/^[0-9a-f]{64}$/.test(keyId) || typeof nonce !== 'string' || !nonce || nonce.length > 256)
      throw Error('The session check could not be completed.');
    // Another tab can sign in with a different account. Discard the old private document.
    if (!visitor && documentKey && documentKey !== keyId) {
      window.dispatchEvent(new Event('lab-session-changed'));
      throw Error('The signed-in account changed.');
    }
    const record = await transaction('readonly', store => store.get(keyId));
    if (!record || record.privateKey.extractable || record.expires <= Date.now())
      return Response.json({error:'Sign in with your passkey in this browser.'}, {status:401});
    const hash = await sha256(encoder.encode(options.body || ''));
    const message = encoder.encode(JSON.stringify([visitor ? 'lab-visit-v1' : 'lab-session-v1', nonce, method, url.href, hash]));
    const signature = await crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'}, record.privateKey, message);
    const headers = new Headers(options.headers);
    if (entry) headers.set('X-Lab-Entry',entry);
    headers.set('X-Lab-Nonce', nonce);
    headers.set('X-Lab-Signature', base64(signature));
    const response = await fetch(url, {...common, method, headers, body:options.body});
    if (response.ok && (response.headers.get('X-Lab-View') === 'verified' ||
        (entry === 'session' && response.headers.get('X-Lab-Entry') === 'session'))) documentKey = keyId;
    if (url.pathname === '/api/accounts/login/verify' && response.ok && !response.headers.has('X-Lab-Preflight')) {
      notifyTabs('signed-in');
    }
    if (url.pathname === '/api/accounts/logout' && response.status === 204 && !response.headers.has('cf-mitigated')) {
      // The server has already revoked the session even if storage becomes unavailable.
      notifyTabs('signed-out');
      await transaction('readwrite', store => store.delete(keyId)).catch(() => {});
    }
    return response;
  }

  function notifyTabs(message) {
    try {
      const channel = new BroadcastChannel('lab-account-session');
      channel.postMessage(message);
      channel.close();
    } catch { /* Visible views still check with the server on focus and on a timer. */ }
  }

  // Remove private views and cancel their pending requests before the logout POST.
  // A rejected proof (401) can leave the session alive. Only 204 confirms removal.
  function signOut(clearView, uncertain = false) {
    clearView();
    const main = document.createElement('main');
    main.className = 'page-container';
    const panel = document.createElement('section');
    panel.className = 'glass-surface glass-surface--strong workspace-panel';
    const heading = document.createElement('h1');
    heading.className = 'page-title';
    heading.tabIndex = -1;
    const message = document.createElement('p');
    message.setAttribute('role', 'status');
    const actions = document.createElement('div');
    actions.className = 'portal-actions';
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'glass-button glass-button--primary hover-base-1 hover-base-1--solid';
    retry.textContent = 'Retry sign-out';
    const check = document.createElement('a');
    check.href = '/dashboard';
    check.className = 'glass-button glass-button--secondary hover-base-1';
    check.textContent = 'Check session';
    actions.append(retry,check);
    panel.append(heading,message,actions);
    main.append(panel);
    document.title = 'Sign out · Cyber Lab';
    document.body.replaceChildren(main);
    document.body.hidden = false;

    function warn() {
      heading.textContent = 'Sign-out unconfirmed';
      message.textContent = 'Your session may still be active. Check your connection and retry before leaving this device.';
      actions.hidden = false;
      retry.focus();
    }
    async function send() {
      if (actions.hidden) return;
      actions.hidden = true;
      heading.textContent = 'Signing out…';
      heading.focus();
      message.textContent = '';
      try {
        const result = await signedFetch('/api/accounts/logout', {method:'POST', signal:AbortSignal.timeout(20000),
          headers:{'Content-Type':'application/json'}, body:'{}'});
        if (result.status !== 204 || result.headers.has('cf-mitigated')) throw Error();
        location.replace('/login');
      } catch {
        notifyTabs('sign-out-unconfirmed');
        warn();
      }
    }
    retry.addEventListener('click',send);
    if (uncertain) warn();
    else send();
  }

  function bindSignOut(clearView) {
    for (const button of document.querySelectorAll('#account-logout, button[data-sign-out]')) {
      button.addEventListener('click', () => signOut(clearView), {once:true});
    }
  }

  window.labBrowserSession = Object.freeze({createLoginKey, fetch:signedFetch, bindSignOut,
    warnSignOut:clearView => signOut(clearView,true),
    rememberVisit:(id,key) => saveKey(id,key,Date.now()+310000),
    entry:(path,options,kind) => signedFetch(path,options,kind || 'visit')});
})();
