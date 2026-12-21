(() => {
  'use strict';

  const path = location.pathname;
  if (path !== '/dashboard' && path !== '/review') return;
  let closed = false;
  let mounted = false;
  let checking;
  let timer;
  let idleTimer;
  let idleDeadline;
  let activity;
  let lastInputReport = -Infinity;
  let channel;

  function remaining() {
    if (!idleDeadline) return 0;
    // The wall clock includes suspended time. The monotonic clock also catches
    // an expired deadline if the device clock moves backward while the tab is open.
    return Math.min(idleDeadline.wall - Date.now(), idleDeadline.tick - performance.now());
  }

  function applyDeadline(response, started) {
    const seconds = Number(response.headers.get('X-Lab-Idle-Remaining'));
    if (!Number.isInteger(seconds) || seconds <= 0 || seconds > 300) throw Error('Invalid session deadline.');
    const duration = seconds * 1000;
    const next = {wall: started.wall + duration, tick: started.tick + duration};
    // Concurrent reads may finish out of order. Only verified server responses
    // set a deadline. No browser message or local input grants more time.
    if (!idleDeadline || next.tick > idleDeadline.tick) idleDeadline = next;
    clearTimeout(idleTimer);
    const left = remaining();
    if (left <= 0) { checkAtDeadline(); return false; }
    idleTimer = setTimeout(checkAtDeadline, left);
    return true;
  }

  function startTime() { return {wall: Date.now(), tick: performance.now()}; }

  function conceal() {
    document.body.hidden = true;
    clearTimeout(timer);
    checking?.abort();
    checking = null;
  }

  function closeDocument() {
    closed = true;
    clearTimeout(idleTimer);
    activity?.abort();
    conceal();
    window.dispatchEvent(new Event('lab-private-suspended'));
    document.body.replaceChildren();
    channel?.close();
  }

  function signIn() {
    if (closed) return;
    closeDocument();
    location.replace(path === '/review' ? '/login#review' : '/login');
  }

  function sessionChanged() {
    if (closed) return;
    closeDocument();
    location.reload();
  }

  function checkAtDeadline() {
    if (closed) return;
    conceal();
    clearTimeout(idleTimer);
    idleDeadline = null;
    activity?.abort();
    activity = null;
    // A different tab may still be in use. Remove this view before making a
    // non-extending check, then mount only the newly authorized document.
    window.dispatchEvent(new Event('lab-private-suspended'));
    for (const selector of ['#lab-main', '.main-navigation', '.mobile-navigation__routes']) {
      document.querySelector(selector).replaceChildren();
    }
    document.title = 'Session check · Cyber Lab';
    mounted = false;
    verify();
  }

  function retryView() {
    if (closed) return;
    closeDocument();
    document.title = 'Session check · Cyber Lab';
    const main = document.createElement('main');
    main.className = 'page-container';
    const panel = document.createElement('section');
    panel.className = 'glass-surface glass-surface--strong workspace-panel';
    const heading = document.createElement('h1');
    heading.className = 'page-title';
    heading.textContent = 'Session check unavailable';
    const text = document.createElement('p');
    text.textContent = 'The lab could not verify this browser. Check your connection and try again.';
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'glass-button glass-button--secondary hover-base-1';
    retry.textContent = 'Try again';
    retry.addEventListener('click', () => location.reload());
    panel.append(heading,text,retry);
    main.append(panel);
    document.body.replaceChildren(main);
    document.body.hidden = false;
    retry.focus();
  }

  function mount(page) {
    const main = page.getElementById('lab-main');
    const heading = page.getElementById(path === '/review' ? 'review-title' : 'workspace-title');
    if (!main || !heading || !main.contains(heading)) throw Error('Invalid private view.');
    // The Worker supplies reviewed HTML. Only import page content and navigation.
    for (const selector of ['.main-navigation', '.mobile-navigation__routes', '#lab-main']) {
      const source = page.querySelector(selector);
      document.querySelector(selector).replaceChildren(...source.childNodes);
    }
    document.body.className = page.body.className;
    document.title = page.title;
    mounted = true;
    document.getElementById('account-logout')?.addEventListener('click', signOut);
    document.dispatchEvent(new Event('lab:admitted'));
    window.dispatchEvent(new Event('lab-private-ready'));
  }

  async function verify() {
    if (closed || checking || document.hidden) return;
    clearTimeout(timer);
    const controller = new AbortController();
    const started = startTime();
    checking = controller;
    const deadline = setTimeout(() => controller.abort(), 10000);
    try {
      const result = await window.labBrowserSession.fetch(path, {method: mounted ? 'HEAD' : 'GET', signal: controller.signal});
      if (checking !== controller) return;
      if (result.status === 429 || result.status >= 500 || result.headers.get('cf-mitigated') === 'challenge') {
        retryView();
        return;
      }
      if (result.status !== 200 || result.headers.get('X-Lab-View') !== 'verified' || !result.headers.get('Content-Type')?.startsWith('text/html')) {
        signIn();
        return;
      }
      if (!mounted) {
        const html = await result.text();
        if (checking !== controller) return;
        if (!applyDeadline(result, started)) return;
        mount(new DOMParser().parseFromString(html, 'text/html'));
      } else if (!applyDeadline(result, started)) return;
      document.body.hidden = false;
      window.dispatchEvent(new Event('lab-private-verified'));
    } catch {
      if (checking === controller) retryView();
    } finally {
      clearTimeout(deadline);
      if (checking === controller) {
        checking = null;
        timer = setTimeout(verify, 20000);
      }
    }
  }

  function resumed() {
    if (closed) return;
    if (idleDeadline && remaining() <= 0) { checkAtDeadline(); return; }
    conceal();
    verify();
  }

  async function reportInput(event) {
    if (!event.isTrusted || !mounted || closed || document.hidden || document.body.hidden) return;
    if (remaining() <= 0) {
      event.stopImmediatePropagation();
      checkAtDeadline();
      return;
    }
    // The report contains no key values, pointer locations or event types.
    // Send only on an actual input. A timer or a refreshed tab cannot extend access.
    const started = startTime();
    if (activity || event.repeat || started.tick - lastInputReport < 5000) return;
    lastInputReport = started.tick;
    const controller = new AbortController();
    activity = controller;
    const deadline = setTimeout(() => controller.abort(), 10000);
    try {
      const result = await window.labBrowserSession.fetch('/api/session/activity', {method:'POST',
        headers:{'Content-Type':'application/json'}, body:'{}', signal:controller.signal});
      if (closed || activity !== controller) return;
      if (result.headers.get('cf-mitigated') === 'challenge') { retryView(); return; }
      if (result.status === 401 || result.status === 403) { signIn(); return; }
      if (result.status !== 204) { retryView(); return; }
      if (applyDeadline(result, started)) channel?.postMessage('activity-confirmed');
    } catch {
      if (!closed && activity === controller) retryView();
    } finally {
      clearTimeout(deadline);
      if (activity === controller) activity = null;
    }
  }

  for (const type of ['pointerdown','keydown','wheel','click']) {
    window.addEventListener(type, reportInput, {capture:true, passive:true});
  }
  window.addEventListener('offline', retryView);
  window.addEventListener('focus', resumed);
  window.addEventListener('lab-session-ended', signIn);
  window.addEventListener('lab-session-changed', sessionChanged);
  window.addEventListener('pagehide', () => { if (!closed) closeDocument(); });
  // A history snapshot never restores private markup or stale event handlers.
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  document.addEventListener('visibilitychange', resumed);
  if ('BroadcastChannel' in window) {
    try {
      channel = new BroadcastChannel('lab-account-session');
      channel.addEventListener('message', event => {
        // Other tabs can request a check; only the server may authorize the current document.
        if (event.data === 'signed-out') resumed();
        if (event.data === 'activity-confirmed' && mounted && remaining() < 60000) verify();
      });
    } catch {
      // The periodic and visibility checks also cover browsers with messaging disabled.
    }
  }
  if (document.hidden) conceal();
  else verify();

  async function signOut(event) {
    const signout = event.currentTarget;
    signout.disabled = true;
    try {
      const result = await window.labBrowserSession.fetch('/api/accounts/logout', {method: 'POST', signal: AbortSignal.timeout(20000),
        headers: {'Content-Type': 'application/json'}, body: '{}'});
      if (result.status !== 204 && result.status !== 401) throw Error();
      if (closed) return;
      channel?.postMessage('signed-out');
      signIn();
    } catch {
      if (closed) return;
      document.getElementById('logout-status').textContent = 'Sign-out could not be confirmed. Check your connection and try again.';
      signout.disabled = false;
      signout.focus();
      verify();
    }
  }
})();
