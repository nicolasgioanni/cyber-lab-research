(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const lifetime = new AbortController();
  const post = (path, data) => fetch(path, {
    method: 'POST', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'same-origin', headers: {'Content-Type': 'application/json'},
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(20000)]), body: JSON.stringify(data)
  });

  const form = byId('account-form');
  if (!form) return;
  const action = form.dataset.action;
  const register = action === 'register';
  const fields = byId('request-fields');
  const primary = byId('account-submit');
  const retry = byId('account-retry');
  const status = byId('account-status');
  const widgetHost = byId('account-widget');
  const passkeyLabel = register ? 'Create passkey' : 'Use passkey';
  let token;
  let options;
  let widget;
  let phase = 'checking';
  let timer;

  const agreement = byId('request-terms');
  if (agreement) agreement.checked = false;
  window.addEventListener('pageshow', event => {
    if (event.persisted) location.reload();
    else if (agreement) agreement.checked = false;
  });
  window.addEventListener('pagehide', () => {
    phase = 'leaving';
    document.body.hidden = true;
    lifetime.abort();
    clearWidget();
    options = undefined;
    if (register) {
      form.reset();
      byId('request-id').value = '';
    }
  });

  function clearWidget() {
    clearTimeout(timer);
    if (widget !== undefined) window.turnstile?.remove(widget);
    widget = undefined;
    token = undefined;
  }

  function fail(message) {
    if (phase === 'failed' || phase === 'complete' || phase === 'leaving') return;
    phase = 'failed';
    clearWidget();
    options = undefined;
    if (fields) fields.disabled = false;
    primary.hidden = true;
    primary.disabled = true;
    status.textContent = message;
    retry.hidden = false;
    retry.focus({preventScroll: true});
  }

  function showWidget() {
    if (phase !== 'checking') return;
    try {
      widget = window.turnstile.render(widgetHost, {
        sitekey: document.body.dataset.sitekey, action: register ? 'lab_register' : 'lab_login',
        size: widgetHost.clientWidth < 300 ? 'compact' : 'flexible', appearance: 'always',
        theme: document.documentElement.dataset.theme === 'light' ? 'light' : 'dark',
        retry: 'never', 'response-field': false, 'refresh-expired': 'never',
        callback(value) {
          if (phase !== 'checking') return;
          clearTimeout(timer);
          token = value;
          phase = 'ready';
          status.textContent = 'Browser check complete.';
          primary.disabled = false;
        },
        'expired-callback'() { if (phase === 'ready') fail('The browser check expired. Run a fresh check to continue.'); },
        'error-callback'() {
          if (phase === 'checking' || phase === 'ready') fail('The browser check could not finish. Try again.');
          return true;
        },
        'unsupported-callback'() { fail('This browser could not complete the check. Try a current browser.'); }
      });
    } catch { fail('The browser check could not start. Try again.'); }
  }

  function start() {
    clearWidget();
    phase = 'checking';
    primary.hidden = false;
    primary.disabled = true;
    primary.textContent = 'Continue';
    retry.hidden = true;
    status.textContent = 'Cloudflare is checking your browser…';
    widgetHost.hidden = false;
    timer = setTimeout(() => fail('The browser check timed out. Try again.'), 60000);
    if (window.turnstile) { showWidget(); return; }
    window.labAccountCheckReady = showWidget;
    const previous = byId('account-widget-script');
    previous?.remove();
    const script = document.createElement('script');
    script.id = 'account-widget-script';
    script.async = true;
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=labAccountCheckReady';
    script.addEventListener('error', () => fail('Cloudflare could not be reached. Check your connection and try again.'), {once:true});
    document.head.append(script);
  }

  function showRequest(id) {
    byId('request-id').value = id;
    form.hidden = true;
    byId('account-intro').hidden = true;
    byId('request-receipt').hidden = false;
    byId('receipt-title').focus();
  }

  if (register) {
    byId('request-label').addEventListener('input', event => event.target.setCustomValidity(''));
    byId('copy-request').addEventListener('click', async () => {
      const input = byId('request-id');
      try {
        await navigator.clipboard.writeText(input.value);
        byId('copy-feedback').textContent = 'Request ID copied.';
      } catch {
        input.focus();
        input.select();
        byId('copy-feedback').textContent = 'The full request ID is selected. Use your device’s Copy command.';
      }
    });
  }

  async function checkResponse(result) {
    if (result.ok) return;
    let message = 'The account service could not complete this request. Try again.';
    if (result.status === 429) message = 'Too many requests. Wait a moment before restarting.';
    if (result.status === 401 || result.status === 403) {
      message = register ? 'The server could not verify this request. Start a fresh check.' :
        'Sign-in was not approved. Check that you used the passkey for an approved account.';
    }
    if (result.status === 409) {
      const details = await result.json().catch(() => ({}));
      if (details.error === 'Review the current terms and try again.') {
        if (agreement) agreement.checked = false;
        location.reload();
        throw new Error('The terms changed. Review the updated terms before requesting access.');
      }
      message = 'The request changed or expired. Start a fresh check to continue.';
    }
    if (result.status === 503) message = 'The account service is temporarily unavailable. Try again shortly.';
    throw new Error(message);
  }

  async function prepare() {
    if (register) {
      if (!agreement.reportValidity()) return;
      const label = byId('request-label');
      if (!/^[\p{L}\p{N}][\p{L}\p{N} ._'’\-]{1,63}$/u.test(label.value.trim())) {
        label.setCustomValidity('Start with a letter or number. Use 2–64 letters, numbers, spaces, periods, underscores, apostrophes or hyphens.');
        label.reportValidity();
        return;
      }
    }
    phase = 'requesting';
    primary.disabled = true;
    const payload = {token};
    if (register) {
      payload.label = byId('request-label').value.trim();
      payload.policyRevision = document.body.dataset.policyRevision;
      fields.disabled = true;
    }
    clearWidget();
    widgetHost.hidden = true;
    status.textContent = 'Preparing your passkey request…';
    if (!register) payload.publicKey = await window.labBrowserSession.createLoginKey();
    const result = await post('/api/accounts/' + action + '/options', payload);
    await checkResponse(result);
    const raw = await result.json();
    if (phase !== 'requesting') return;
    options = register ? PublicKeyCredential.parseCreationOptionsFromJSON(raw) :
      PublicKeyCredential.parseRequestOptionsFromJSON(raw);
    phase = 'prepared';
    primary.textContent = passkeyLabel;
    primary.disabled = false;
    status.textContent = 'Continue with your device or password manager.';
    primary.focus({preventScroll: true});
  }

  async function finish() {
    phase = 'verifying';
    primary.disabled = true;
    status.textContent = 'Waiting for your passkey…';
    // Open the browser ceremony directly from this second click, including in Safari.
    const ceremony = {publicKey: options, signal: lifetime.signal};
    const credential = await (register ? navigator.credentials.create(ceremony) : navigator.credentials.get(ceremony));
    if (phase !== 'verifying') return;
    options = undefined;
    if (!credential) throw new DOMException('Passkey unavailable', 'NotAllowedError');
    const result = await post('/api/accounts/' + action + '/verify', {credential: credential.toJSON()});
    await checkResponse(result);
    const outcome = await result.json();
    if (phase !== 'verifying') return;
    if (register && outcome.status === 'pending' && typeof outcome.requestId === 'string' && outcome.requestId.length) {
      phase = 'complete';
      showRequest(outcome.requestId);
    } else if (!register && outcome.status === 'active') {
      phase = 'complete';
      location.replace(location.hash === '#review' ? '/review' : '/dashboard');
    } else {
      throw new Error('The account service returned an unexpected result. Start a fresh check.');
    }
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    try {
      if (phase === 'ready') await prepare();
      else if (phase === 'prepared') await finish();
    } catch (error) {
      if (error.name === 'NotAllowedError' || error.name === 'AbortError') {
        fail('The passkey step was cancelled or timed out. Start a fresh check to try again.');
      } else if (error.name === 'InvalidStateError') {
        fail('Your device already has this passkey. Open Sign in to use it or try a different passkey.');
      } else {
        fail(error.name === 'Error' ? error.message : 'The account request was interrupted. Check your connection and try again.');
      }
    }
  });
  retry.addEventListener('click', start);
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential?.prototype.toJSON ||
      !(register ? PublicKeyCredential.parseCreationOptionsFromJSON : PublicKeyCredential.parseRequestOptionsFromJSON)) {
    primary.hidden = true;
    status.textContent = 'Open this page over HTTPS in a current browser with passkey support.';
    return;
  }
  start();
})();
