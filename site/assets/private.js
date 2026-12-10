(() => {
  'use strict';

  const path = location.pathname;
  if (path !== '/dashboard' && path !== '/review') return;
  let closed = false;
  let mounted = false;
  let checking;
  let timer;
  let channel;

  function conceal() {
    document.body.hidden = true;
    clearTimeout(timer);
    checking?.abort();
    checking = null;
  }

  function closeDocument() {
    closed = true;
    conceal();
    window.dispatchEvent(new Event('lab-private-suspended'));
    document.body.replaceChildren();
    channel?.close();
  }

  function signIn() {
    if (closed) return;
    closeDocument();
    location.replace('/login');
  }

  function sessionChanged() {
    if (closed) return;
    closeDocument();
    location.reload();
  }

  function retryView() {
    if (closed) return;
    closeDocument();
    document.title = 'Session check · Research Lab';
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
        mount(new DOMParser().parseFromString(html, 'text/html'));
      }
      document.body.hidden = false;
    } catch {
      if (checking === controller) retryView();
    } finally {
      clearTimeout(deadline);
      if (checking === controller) {
        checking = null;
        timer = setTimeout(verify, 60000);
      }
    }
  }

  function resumed() {
    if (closed) return;
    conceal();
    verify();
  }

  window.addEventListener('lab-session-ended', signIn);
  window.addEventListener('lab-session-changed', sessionChanged);
  window.addEventListener('pagehide', () => { if (!closed) conceal(); });
  window.addEventListener('pageshow', event => { if (event.persisted) resumed(); });
  document.addEventListener('visibilitychange', resumed);
  if ('BroadcastChannel' in window) {
    try {
      channel = new BroadcastChannel('lab-account-session');
      channel.addEventListener('message', event => {
        // Other tabs can request a check; only the server may authorize the current document.
        if (event.data === 'signed-out') resumed();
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
