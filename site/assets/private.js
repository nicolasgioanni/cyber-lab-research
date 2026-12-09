(() => {
  'use strict';

  const path = location.pathname;
  if (path !== '/dashboard' && path !== '/review') return;
  let closed = false;
  let checking;
  let timer;
  let channel;

  function conceal() {
    document.body.hidden = true;
    clearTimeout(timer);
    checking?.abort();
    checking = null;
  }

  function signIn() {
    if (closed) return;
    closed = true;
    conceal();
    document.body.replaceChildren();
    channel?.close();
    location.replace('/login');
  }

  async function verify() {
    if (closed || checking || document.hidden) return;
    clearTimeout(timer);
    const controller = new AbortController();
    checking = controller;
    const deadline = setTimeout(() => controller.abort(), 10000);
    try {
      const result = await fetch(path, {method: 'HEAD', mode: 'same-origin', credentials: 'same-origin',
        cache: 'no-store', redirect: 'manual', signal: controller.signal});
      if (checking !== controller) return;
      if (result.status !== 200 || !result.headers.get('Content-Type')?.startsWith('text/html') ||
          result.headers.get('cf-mitigated') === 'challenge') {
        signIn();
        return;
      }
      document.body.hidden = false;
    } catch {
      if (checking === controller) signIn();
    } finally {
      clearTimeout(deadline);
      if (checking === controller) {
        checking = null;
        timer = setTimeout(verify, 60000);
      }
    }
  }

  function resumed() {
    conceal();
    verify();
  }

  window.addEventListener('lab-session-ended', signIn);
  window.addEventListener('pagehide', conceal);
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

  const signout = document.getElementById('account-logout');
  signout?.addEventListener('click', async () => {
    signout.disabled = true;
    try {
      const result = await fetch('/api/accounts/logout', {method: 'POST', credentials: 'same-origin',
        mode: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(20000),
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
  });
})();
