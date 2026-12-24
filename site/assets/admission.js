(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const dialog = byId('visitor-dialog');
  if (!dialog) return;
  const check = byId('verification-stage');
  const notice = byId('notice-stage');
  const status = byId('verification-status');
  const retry = byId('verification-retry');
  const accept = byId('accept-entry');
  const encoder = new TextEncoder();
  const policyPaths = ['/access-notice', '/privacy', '/cookies', '/terms', '/security', '/ai-disclosure'];
  const revision = document.body.dataset.policyRevision;
  const owner = document.body.dataset.owner === 'true';
  const destination = owner ? '/login' :
    ['/login','/signup'].includes(location.pathname) ? location.pathname : '/verify';
  const account = destination !== '/verify';
  const review = destination === '/login' && location.hash === '#review';
  // A new owner sign-in always starts at the notice. Active sessions
  // resume through the signed dashboard and review views instead.
  // A signup retry may need a full new visit for the device prompt. This hint
  // only forces verification, and is stripped before the form is mounted.
  const refreshSignup = destination === '/signup' && location.search === '?refresh=1';
  const resume = owner || refreshSignup ? '' : document.body.dataset.resume;
  let startedAt;
  // Use native disclosures for keyboard behavior. Closing siblings also covers
  // browsers that have not implemented mutually exclusive named details.
  for (const section of notice.querySelectorAll('details')) {
    section.addEventListener('toggle', () => {
      if (!section.open) return;
      for (const other of notice.querySelectorAll('details[open]')) if (other !== section) other.open = false;
    });
  }
  let phase = 'checking';
  let pageKey;
  let publicKey;
  let keyId;
  let challenge;
  let widget;
  let timer;
  let sessionDeadline = 0;
  let disposeNavigation;
  let disposeSession;

  // Redirects can inherit the original URL fragment. The verification page has no deep links.
  if (location.search || location.hash) history.replaceState(history.state, '', destination + (review ? '#review' : ''));

  function discard() {
    phase = 'leaving';
    if (account) window.dispatchEvent(new Event('lab-account-suspended'));
    clearTimeout(timer);
    pageKey = null;
    challenge = null;
    disposeNavigation?.();
    disposeNavigation = null;
    disposeSession?.();
    disposeSession = null;
    document.body.replaceChildren();
  }

  function restart() {
    const path = location.pathname;
    discard();
    // An expired reader on a policy may finish reading its public, standalone document.
    const next = policyPaths.includes(path) ? path + location.hash : destination + (review ? '#review' : '');
    if (next === location.pathname + location.search + location.hash) location.reload();
    else location.replace(next);
  }

  function sessionActive() {
    if (phase !== 'admitted' || account) return false;
    if (Date.now() < sessionDeadline) return true;
    restart();
    return false;
  }

  const base64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const post = (path, options = {}) => fetch(path, {
    method: 'POST', credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'same-origin', signal: AbortSignal.timeout(15000), ...options
  });

  function fail(message, retryAfterSeconds = 0) {
    if (phase === 'leaving' || phase === 'admitted' || phase === 'failed') return;
    phase = 'failed';
    clearTimeout(timer);
    if (widget !== undefined) window.turnstile?.remove(widget);
    pageKey = null;
    challenge = null;
    check.hidden = false;
    notice.hidden = true;
    dialog.setAttribute('aria-labelledby', 'gate-title');
    dialog.setAttribute('aria-describedby', 'verification-status');
    status.textContent = message;
    retry.hidden = false;
    retry.disabled = retryAfterSeconds > 0;
    if (retry.disabled) {
      byId('gate-title').focus({preventScroll: true});
      timer = setTimeout(() => {
        retry.disabled = false;
        status.textContent = 'You can restart verification now.';
      }, retryAfterSeconds * 1000);
    } else {
      retry.focus({preventScroll: true});
    }
  }

  function handleRateLimit(result) {
    if (result.status !== 429) return false;
    const header = (result.headers.get('Retry-After') || '').trim();
    const seconds = /^\d+$/.test(header) ? Number(header) : Math.ceil((Date.parse(header) - Date.now()) / 1000);
    const wait = Number.isFinite(seconds) ? Math.max(0, seconds) : 10;
    const when = wait > 0 ? `in ${wait} second${wait === 1 ? '' : 's'}` : 'now';
    fail(`Too many admission requests from this connection. You can restart verification ${when}.`, wait);
    return true;
  }
  async function verified(token) {
    if (phase !== 'checking') return;
    phase = 'verifying';
    clearTimeout(timer);
    try {
      const result = await post('/access/verify', {
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({token, publicKey})
      });
      if (handleRateLimit(result)) return;
      if (result.headers.get('cf-mitigated') === 'challenge') {
        fail('Cloudflare requested another browser check. Restart verification to continue.');
        return;
      }
      if (result.status === 503) {
        fail('The lab verification service is temporarily unavailable. Try again shortly.');
        return;
      }
      if (!result.ok) {
        fail('The lab could not confirm this browser check. Restart verification for a fresh check.');
        return;
      }
      challenge = await result.json();
      if (challenge.keyId !== keyId || !/^[a-f0-9]{64}$/.test(challenge.nonce)) throw Error();
      if (phase !== 'verifying') return;
      if (challenge.policyRevision !== revision) { restart(); return; }
      phase = 'notice';
      if (widget !== undefined) window.turnstile.remove(widget);
      widget = undefined;
      check.hidden = true;
      notice.hidden = false;
      dialog.setAttribute('aria-labelledby', 'notice-title');
      dialog.setAttribute('aria-describedby', 'notice-intro');
      byId('notice-title').focus({preventScroll: true});
    } catch {
      fail('The browser check could not be verified. Try again to continue.');
    }
  }
  function loadWidget() {
    return new Promise((resolve, reject) => {
      if (window.turnstile) { resolve(window.turnstile); return; }
      window.labTurnstileReady = () => { delete window.labTurnstileReady; resolve(window.turnstile); };
      const script = document.createElement('script');
      script.async = true;
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=labTurnstileReady';
      script.addEventListener('error', reject, {once:true});
      document.head.append(script);
    });
  }
  async function start() {
    timer = setTimeout(() => fail('The browser check timed out. Try again to continue.'), 60000);
    try {
      const [turnstile, keys] = await Promise.all([loadWidget(),
        crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, false, ['sign','verify'])]);
      if (phase !== 'checking') return;
      // Persist the non-exportable key only when the user elects to accept.
      pageKey = keys.privateKey;
      const raw = await crypto.subtle.exportKey('raw', keys.publicKey);
      publicKey = base64(raw);
      keyId = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)),
        byte => byte.toString(16).padStart(2,'0')).join('');
      const theme = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
      widget = turnstile.render(byId('turnstile-widget'), {
        sitekey: document.body.dataset.sitekey, action: 'lab_admission', cData: keyId,
        appearance: 'always', execution: 'render', theme,
        size: byId('turnstile-widget').clientWidth < 300 ? 'compact' : 'flexible', retry: 'never',
        'response-field': false, callback: verified,
        'error-callback': () => { fail('Cloudflare could not complete the browser check. Try again to continue.'); return true; },
        'expired-callback': () => fail('The browser check expired. Restart verification.'),
        'unsupported-callback': () => fail('This browser could not complete verification. Try a supported browser.')
      });
    } catch {
      fail('The browser check could not start. Check your connection and try again.');
    }
  }

  function attachNavigation(main, home, homeTitle, homeDescription) {
    const listeners = new AbortController();
    const signal = listeners.signal;
    let request;
    let serial = 0;
    let nextEntry = 0;
    let entry = 0;
    let currentPath;
    const scrollPositions = new Map();
    history.scrollRestoration = 'manual';

    async function navigate(url, mode) {
      if (!sessionActive()) return;
      const turn = ++serial;
      request?.abort();
      request = null;
      const path = url.pathname;
      const isHome = path === '/';
      let nodes, title, description;
      if (isHome) {
        nodes = [home];
        title = homeTitle;
        description = homeDescription;
      } else if (policyPaths.includes(path)) {
        if (path !== currentPath) {
          request = new AbortController();
          try {
            const result = await fetch(path, {
              credentials: 'same-origin', mode: 'same-origin', cache: 'no-store', redirect: 'error',
              headers: {Accept: 'text/html'}, signal: request.signal
            });
            if (!result.ok || !result.headers.get('Content-Type')?.startsWith('text/html')) throw Error();
            const policy = new DOMParser().parseFromString(await result.text(), 'text/html');
            const policyMain = policy.querySelector('main');
            if (!policyMain?.querySelector('article.legal-document') || !policyMain.querySelector('h1')) throw Error();
            nodes = Array.from(policyMain.children);
            title = policy.title;
            description = policy.querySelector('meta[name="description"]')?.content;
          } catch {
            if (turn === serial && !signal.aborted) {
              if (mode === 'push') location.assign(url.href);
              else location.replace(url.href);
            }
            return;
          }
        }
      } else {
        location.replace(url.href);
        return;
      }
      if (turn !== serial || !sessionActive()) return;
      const previousPath = currentPath;
      scrollPositions.set(entry, window.scrollY);
      if (mode === 'push') {
        entry = ++nextEntry;
        history.pushState({labEntry: entry}, '', url);
      } else if (mode === 'replace') {
        history.replaceState({labEntry: entry}, '', url);
      } else {
        entry = history.state?.labEntry ?? 0;
      }
      currentPath = path;
      if (nodes && previousPath !== path) main.replaceChildren(...nodes);
      document.body.classList.toggle('policy-page', !isHome);
      document.body.classList.toggle('portal-page', isHome);
      if (title) document.title = title;
      const meta = document.querySelector('meta[name="description"]');
      if (meta && description) meta.content = description;
      document.dispatchEvent(new Event('lab:navigate'));
      const target = (url.hash && document.getElementById(url.hash.slice(1))) || main.querySelector('h1');
      if (target && main.contains(target)) {
        target.tabIndex = -1;
        target.focus({preventScroll: true});
      }
      if (mode === 'pop' && scrollPositions.has(entry)) {
        window.scrollTo({top: scrollPositions.get(entry), behavior: 'instant'});
      } else if (url.hash && target && main.contains(target)) {
        target.scrollIntoView({behavior: 'instant', block: 'start'});
      } else window.scrollTo({top: 0, behavior: 'instant'});
    }

    document.addEventListener('click', event => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = event.target.closest?.('a[href]');
      if (!link || link.hasAttribute('download') || (link.target && link.target !== '_self')) return;
      const url = new URL(link.href);
      if (url.origin !== location.origin || url.search ||
          (url.pathname !== '/' && !policyPaths.includes(url.pathname))) return;
      event.preventDefault();
      navigate(url, url.href === location.href ? 'replace' : 'push');
    }, {signal});
    window.addEventListener('popstate', () => navigate(new URL(location.href), 'pop'), {signal});
    navigate(new URL('/', location.origin), 'replace');
    return () => {
      serial++;
      listeners.abort();
      request?.abort();
      scrollPositions.clear();
    };
  }

  async function enter() {
    if (phase !== 'notice') return;
    phase = 'accepting';
    accept.disabled = true;
    try {
      const params = '("@method" "@target-uri" "x-lab-policy-revision");keyid="' + keyId + '";nonce="' + challenge.nonce +
        '";alg="ecdsa-p256-sha256"';
      const signed = '"@method": POST\n"@target-uri": ' + challenge.target +
        '\n"x-lab-policy-revision": ' + revision + '\n"@signature-params": ' + params;
      const signature = await crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'},pageKey,encoder.encode(signed));
      await window.labBrowserSession.rememberVisit(keyId,pageKey);
      startedAt = Date.now();
      const result = await post('/access/accept', {headers:{
        'Signature-Input': 'lab=' + params, Signature: 'lab=:' + base64(signature) + ':', 'X-Lab-Policy-Revision': revision
      }});
      if (phase !== 'accepting') return;
      if (handleRateLimit(result)) return;
      if (result.status === 409) { restart(); return; }
      if (!result.ok || !result.headers.get('Content-Type')?.startsWith('text/html')) throw Error();
      if (account) {
        if (!await resumePage('visit')) throw Error();
      } else await showPage(result,'visit');
    } catch {
      fail('Your admission expired or could not be confirmed. Restart verification to enter.');
    }
  }

  async function resumePage(kind) {
    startedAt = Date.now();
    const result = await window.labBrowserSession.entry(destination,{},kind);
    if (!result.ok || result.headers.get('X-Lab-Entry') !== kind) return false;
    await showPage(result,kind);
    return true;
  }

  // Install controls only after a signed entry response. The resume hint and
  // cross-tab messages alone carry no authority. Public links stay usable.
  function signedInControls() {
    for (const group of document.querySelectorAll('.main-navigation, .mobile-navigation__routes, [data-portal-home] .portal-actions')) {
      const login = group.querySelector('a[href="/login"]');
      const request = group.querySelector('a[href="/signup"]');
      if (!login || !request) continue;
      login.href = '/dashboard';
      (login.querySelector('span') || login).textContent = 'Dashboard';
      const button = document.createElement('button');
      button.type = 'button';
      button.className = request.className;
      button.dataset.signOut = '';
      button.textContent = 'Sign out';
      request.replaceWith(button);
    }
    window.labBrowserSession.bindSignOut(discard);
  }

  function watchSession(kind) {
    const signed = kind === 'session';
    const listeners = new AbortController();
    const {signal} = listeners;
    let channel, checking, poll;
    const feedback = byId('home-session-status');

    async function checkSession() {
      if (phase !== 'admitted' || document.hidden || checking) return;
      clearTimeout(poll);
      checking = true;
      const started = Date.now();
      try {
        // HEAD verifies the browser without rendering private content or reporting activity.
        const result = await window.labBrowserSession.fetch('/dashboard', {
          method:'HEAD', signal:AbortSignal.any([signal,AbortSignal.timeout(10000)])
        });
        if (signal.aborted) return;
        if (result.headers.has('cf-mitigated')) throw Error();
        if (result.status === 401 || result.status === 403) {
          if (signed) restart();
          return;
        }
        const seconds = Number(result.headers.get('X-Lab-Idle-Remaining'));
        if (result.status !== 200 || result.headers.get('X-Lab-View') !== 'verified' ||
            !Number.isInteger(seconds) || seconds < 1 || seconds > 300) throw Error();
        if (!signed) { restart(); return; }
        if (feedback) feedback.textContent = '';
        if (!account) {
          sessionDeadline = started + seconds * 1000;
          clearTimeout(timer);
          timer = setTimeout(restart,Math.max(0, sessionDeadline - Date.now()));
        }
      } catch {
        if (signed && feedback && !signal.aborted) {
          feedback.textContent = 'Session check unavailable. Check your connection before leaving this device.';
        }
      } finally {
        checking = false;
        if (!signal.aborted && signed && !account) poll = setTimeout(checkSession,20000);
      }
    }
    if (signed) {
      window.addEventListener('lab-session-changed', restart, {signal});
      if (!account) {
        poll = setTimeout(checkSession,20000);
        document.addEventListener('lab:navigate', checkSession, {signal});
      }
    }
    // A visitor may have signed in in another tab while Home was hidden.
    if (!account || signed) {
      window.addEventListener('focus',checkSession,{signal});
      document.addEventListener('visibilitychange',checkSession,{signal});
    }
    try {
      channel = new BroadcastChannel('lab-account-session');
      channel.addEventListener('message', event => {
        if (signal.aborted) return;
        if (signed && event.data === 'sign-out-unconfirmed') window.labBrowserSession.warnSignOut(discard);
        if ((event.data === 'signed-in' && !account) || (event.data === 'signed-out' && signed)) checkSession();
      });
    } catch { /* Focus and visibility checks also work without messaging. */ }
    return () => {
      listeners.abort();
      clearTimeout(poll);
      channel?.close();
    };
  }

  async function showPage(result,kind) {
      const html = await result.text();
      if (phase === 'leaving') return;
      const page = new DOMParser().parseFromString(html, 'text/html');
      const main = page.querySelector('main');
      const home = main?.firstElementChild;
      if (owner && (kind !== 'visit' || page.body.dataset.owner !== 'true' ||
          !main?.querySelector('#account-form[data-action="login"]'))) throw Error();
      if (account ? !main?.querySelector('#account-form') :
          !home?.matches('[data-portal-home]') || main.childElementCount !== 1) throw Error();
      const seconds = Number(result.headers.get('X-Lab-Session-Seconds'));
      if (!Number.isFinite(seconds) || seconds <= 0) throw Error();
      sessionDeadline = startedAt + Math.min(seconds, 300) * 1000;
      pageKey = null;
      challenge = null;
      phase = 'admitted';
      dialog.close();
      document.title = page.title;
      const description = page.querySelector('meta[name="description"]');
      if (description) document.querySelector('meta[name="description"]').content = description.content;
      document.body.replaceWith(document.adoptNode(page.body));
      if (kind === 'session') signedInControls();
      if (account) {
        document.body.dataset.entry = kind;
        document.body.dataset.deadline = String(sessionDeadline);
        document.dispatchEvent(new Event('lab:account-ready'));
      } else disposeNavigation = attachNavigation(main, home, page.title, description?.content);
      if (!owner) disposeSession = watchSession(kind);
      document.dispatchEvent(new Event('lab:admitted'));
      if (!account) timer = setTimeout(restart, Math.max(0, sessionDeadline - Date.now()));
  }

  retry.addEventListener('click', restart);
  accept.addEventListener('click', enter);
  byId('decline-entry').addEventListener('click', async () => {
    phase = 'leaving';
    clearTimeout(timer);
    pageKey = null;
    try { await post('/access/decline', {headers: keyId ? {'X-Lab-Visit':keyId} : {}}); }
    catch { /* The temporary grant also expires if the connection is lost. */ }
    location.replace('/exit');
  });
  dialog.addEventListener('cancel', event => event.preventDefault());
  // Some browsers retain no-store pages in their back/forward cache. Discard rendered content on departure.
  window.addEventListener('pagehide', discard);
  window.addEventListener('pageshow', event => { if (event.persisted) restart(); });
  window.addEventListener('focus', sessionActive);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) sessionActive(); });
  async function openGate() {
    // A second tab may finish its visitor check after another has signed in.
    // Prefer the signed session, then independently prove any remaining visit.
    for (const kind of resume === 'both' ? ['session','visit'] : [resume]) {
      if (phase !== 'checking' || (kind !== 'visit' && kind !== 'session')) break;
      try { if (await resumePage(kind)) return; }
      catch { /* A missing browser key never grants access. Start a new check. */ }
    }
    if (phase === 'checking') start();
  }
  openGate();
})();
