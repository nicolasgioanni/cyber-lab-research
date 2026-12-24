(function initializeAccount() {
  'use strict';
  const byId = id => document.getElementById(id);
  const lifetime = new AbortController();
  const post = (path, data) => window.labBrowserSession.entry(path, {
    method: 'POST', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'same-origin', headers: {'Content-Type': 'application/json'},
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(20000)]), body: JSON.stringify(data)
  },document.body.dataset.entry);

  const form = byId('account-form');
  if (!form) {
    document.addEventListener('lab:account-ready',initializeAccount,{once:true});
    return;
  }
  const action = form.dataset.action;
  const register = action === 'register';
  const fields = byId('request-fields');
  const primary = byId('account-submit');
  const retry = byId('account-retry');
  const status = byId('account-status');
  const widgetHost = byId('account-widget');
  const passkeyLabel = register ? 'Create passkey' : 'Use passkey';
  const signupWindow = 120000 + 20000; // Device prompt and submission timeout.
  const unconfirmed = 'Submission unconfirmed. Use the saved passkey on Sign in to check for a pending request before trying again.';
  const receipt = byId('request-receipt');
  const validReceipt = id => typeof id === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);
  let token;
  let options;
  let passkeyDeadline;
  let passkeyTimer;
  let passkeyPrompt;
  let widget;
  let generation = 0;
  let phase = 'checking';
  let timer;
  let retryAt = 0;
  let ownerAttemptSent = false;
  let admissionRejected = false;
  let retryTimer;
  const retryLabel = retry.textContent;

  const agreement = byId('request-terms');
  if (agreement) agreement.checked = false;
  const draftKey = 'lab-signup-draft';
  function renewAdmission() {
    if (register) {
      try { sessionStorage.setItem(draftKey, JSON.stringify({value:byId('request-label').value,until:Date.now()+600000})); }
      catch { /* Verification is required even with browser storage blocked. */ }
      location.replace('/signup?refresh=1');
      return;
    }
    location.reload();
  }
  function refreshSignup() {
    admissionRejected = true;
    retry.textContent = 'Refresh access check';
    fail('No request submitted. Refresh the access check to allow time for device confirmation.');
  }
  window.addEventListener('pageshow', event => {
    if (event.persisted) location.reload();
    else if (agreement) agreement.checked = false;
  });
  function suspendAccount() {
    if (phase === 'leaving') return;
    phase = 'leaving';
    clearTimeout(retryTimer);
    document.body.hidden = true;
    lifetime.abort();
    clearWidget();
    clearPasskey();
    if (register) form.reset();
    if (receipt) byId('request-id').value = '';
  }
  window.addEventListener('pagehide', suspendAccount);
  window.addEventListener('lab-account-suspended', suspendAccount);

  function clearWidget() {
    generation++;
    clearTimeout(timer);
    if (widget !== undefined) window.turnstile?.remove(widget);
    widget = undefined;
    token = undefined;
  }

  function clearPasskey() {
    clearTimeout(passkeyTimer);
    passkeyPrompt?.abort();
    passkeyPrompt = undefined;
    passkeyDeadline = undefined;
    options = undefined;
  }

  function retryDelay(result) {
    const value = (result.headers.get('Retry-After') || '').trim();
    if (/^\d+$/.test(value)) {
      const milliseconds = Number(value) * 1000;
      if (Number.isSafeInteger(milliseconds)) return milliseconds;
    } else if (/^[A-Za-z]+[, ]/.test(value)) {
      const deadline = Date.parse(value);
      const serverTime = Date.parse(result.headers.get('Date'));
      if (Number.isFinite(deadline)) {
        return Math.max(0, deadline - (Number.isFinite(serverTime) ? serverTime : Date.now()));
      }
    }
    return 10000;
  }

  function refreshRetry() {
    if (!retryAt || phase !== 'failed') return;
    clearTimeout(retryTimer);
    const remaining = retryAt - Date.now();
    if (remaining > 0) {
      const seconds = Math.ceil(remaining / 1000);
      retry.disabled = true;
      retry.textContent = `${retryLabel} (${seconds}s)`;
      // Keep the live status quiet between the initial notice and the end of the wait.
      retryTimer = setTimeout(refreshRetry, remaining - (seconds - 1) * 1000);
      return;
    }
    retryAt = 0;
    retry.disabled = false;
    retry.textContent = retryLabel;
    status.textContent = 'You can restart the browser check now.';
  }

  function fail(message) {
    if (phase === 'failed' || phase === 'complete' || phase === 'leaving') return;
    phase = 'failed';
    clearWidget();
    clearPasskey();
    if (fields) fields.disabled = false;
    primary.hidden = true;
    primary.disabled = true;
    status.textContent = message;
    retry.hidden = false;
    refreshRetry();
    if (retry.disabled) {
      status.tabIndex = -1;
      status.focus({preventScroll: true});
    } else retry.focus({preventScroll: true});
  }

  function showWidget() {
    if (phase !== 'checking' || widget !== undefined) return;
    const attempt = generation;
    const current = () => attempt === generation;
    try {
      widget = window.turnstile.render(widgetHost, {
        sitekey: document.body.dataset.sitekey, action: register ? 'lab_register' : 'lab_login',
        size: widgetHost.clientWidth < 300 ? 'compact' : 'flexible', appearance: 'always',
        theme: document.documentElement.dataset.theme === 'light' ? 'light' : 'dark',
        retry: 'never', 'response-field': false, 'refresh-expired': 'never',
        callback(value) {
          if (!current() || phase !== 'checking') return;
          if (typeof value !== 'string' || !value || value.length > 2048) {
            fail('The browser check could not finish. Try again.');
            return;
          }
          clearTimeout(timer);
          token = value;
          phase = 'ready';
          if (!register) {
            // Let render finish before removing its widget. Only a form
            // submission may invoke the authenticator, even after a retry.
            Promise.resolve().then(() => { if (current()) prepareLogin(); });
            return;
          }
          status.textContent = 'Browser check complete. No request submitted yet.';
          primary.disabled = false;
          const available = Number(document.body.dataset.deadline) - Date.now() - signupWindow;
          if (Number.isFinite(available)) {
            timer = setTimeout(() => {
              if (current() && phase === 'ready') refreshSignup();
            }, Math.max(0, available));
          }
        },
        'expired-callback'() { if (current() && phase === 'ready') fail('The browser check expired. Run a fresh check to continue.'); },
        'error-callback'() {
          if (current()) fail('The browser check could not finish. Try again.');
          return true;
        },
        'unsupported-callback'() { if (current()) fail('This browser could not complete the check. Try a current browser.'); }
      });
    } catch { fail('The browser check could not start. Try again.'); }
  }

  function start() {
    if (retryAt > Date.now()) return;
    clearTimeout(retryTimer);
    retryAt = 0;
    retry.disabled = false;
    retry.textContent = retryLabel;
    clearWidget();
    phase = 'checking';
    primary.hidden = false;
    primary.disabled = true;
    primary.textContent = passkeyLabel;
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
    const attempt = generation;
    script.addEventListener('error', () => {
      if (attempt === generation) fail('Cloudflare could not be reached. Check your connection and try again.');
    }, {once:true});
    document.head.append(script);
  }

  function showRequest(id) {
    phase = 'complete';
    byId('request-id').value = id;
    form.hidden = true;
    byId('account-intro').hidden = true;
    receipt.hidden = false;
    receipt.closest('section.account-panel')?.setAttribute('aria-labelledby','receipt-title');
    document.title = 'Pending owner review · Cyber Lab';
    byId('receipt-title').focus();
  }

  function validateRequestLabel() {
    const label = byId('request-label');
    const value = label.value.trim();
    let message = '';
    if (label.value && !/^[\p{L}\p{N}][\p{L}\p{N} ._'’-]{1,63}$/u.test(value)) {
      const length = Array.from(value).length;
      message = length < 2 || length > 64
        ? 'Use 2–64 characters for your request label.'
        : 'Start with a letter or number and use only the characters listed above.';
    }
    label.setCustomValidity(message);
    label.setAttribute('aria-invalid', String(Boolean(message)));
    const feedback = byId('request-label-feedback');
    if (feedback.textContent !== message) feedback.textContent = message;
  }

  if (register) {
    const label = byId('request-label');
    try {
      const draft = JSON.parse(sessionStorage.getItem(draftKey));
      sessionStorage.removeItem(draftKey);
      if (draft?.until > Date.now() && typeof draft.value === 'string') label.value = draft.value.slice(0,64);
    } catch { /* No saved draft. */ }
    label.addEventListener('input', event => {
      if (!event.isComposing) validateRequestLabel();
    });
    label.addEventListener('compositionend', validateRequestLabel);
  }
  if (receipt) {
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
    if (result.status === 401) {
      if (register) {
        admissionRejected = true;
        retry.textContent = 'Refresh access check';
        throw Error(phase === 'verifying'
          ? 'Access changed before confirmation. No receipt was returned. Try the saved passkey on Sign in before creating another.'
          : 'Access expired or another tab changed the session. No request submitted. Refresh the access check.');
      }
      // An automatic request must not cause a reload loop on a rejected visit.
      if (phase === 'requesting') {
        admissionRejected = true;
        retry.textContent = 'Restart sign-in';
        throw Error('Your access check expired. Restart sign-in to review the notice again.');
      }
      renewAdmission();
      throw Error('Review the access notice again to continue.');
    }
    if (result.status === 403 && !register) {
      const details = await result.json().catch(() => ({}));
      if (details.code === 'renewal_requested') throw Error('Your previous approval has ended. A new request is waiting for owner approval.');
    }
    let message = 'The account service could not complete this request. Try again.';
    if (result.status === 429 || result.status === 503) {
      const wait = retryDelay(result);
      retryAt = wait > 0 ? Date.now() + wait : 0;
      const seconds = Math.ceil(wait / 1000);
      message = result.status === 429 ? 'Too many requests.' : 'The account service is temporarily unavailable.';
      message += seconds > 0
        ? ` You can restart in ${seconds} second${seconds === 1 ? '' : 's'}.`
        : ' You can restart the browser check now.';
    }
    if (result.status === 401 || result.status === 403) {
      message = register ? 'The server could not verify this request. Start a fresh check.' :
        'Sign-in was not approved. Check your passkey and access window. If you already have a guest session, use that browser or sign out there first.';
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
    throw new Error(message);
  }

  function checkPasskeyDeadline() {
    if (phase !== 'prepared' && phase !== 'prompting') return false;
    // The wall clock includes sleep. The monotonic clock covers backward clock changes.
    const left = Math.min(passkeyDeadline.wall - Date.now(), passkeyDeadline.tick - performance.now());
    if (left <= 0) {
      if (register) { refreshSignup(); return false; }
      if (Number(document.body.dataset.deadline) <= Date.now()) { clearPasskey(); renewAdmission(); return false; }
      retry.textContent = 'Restart sign-in';
      fail('Your passkey request expired. Restart to get a fresh browser check.');
      return false;
    }
    clearTimeout(passkeyTimer);
    passkeyTimer = setTimeout(checkPasskeyDeadline, Math.ceil(left));
    return true;
  }

  window.addEventListener('focus', checkPasskeyDeadline);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      prepareLogin();
      checkPasskeyDeadline();
    }
  });

  function prepareLogin() {
    if (action !== 'login' || phase !== 'ready' || document.hidden) return;
    prepare().catch(handleError);
  }

  async function prepare() {
    // A resumed visitor or owner session may have only seconds left.
    if (register && Number(document.body.dataset.deadline) - Date.now() < signupWindow) {
      refreshSignup();
      return;
    }
    if (Number(document.body.dataset.deadline) <= Date.now()) { renewAdmission(); return; }
    if (register) {
      validateRequestLabel();
      if (!byId('request-label').reportValidity() || !agreement.reportValidity()) return;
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
    if (phase !== 'requesting') return;
    const started = {wall: Date.now(), tick: performance.now()};
    const result = await post('/api/accounts/' + action + '/options', payload);
    if (phase !== 'requesting') return;
    await checkResponse(result);
    const raw = await result.json();
    if (phase !== 'requesting') return;
    // Relative server time avoids relying on the visitor's clock being set correctly.
    // Start before the POST so travel and parsing time never extend the server deadline.
    const expiresAt = Number(result.headers.get('X-Lab-Challenge-Expires-At'));
    const serverTime = Number(result.headers.get('X-Lab-Server-Time'));
    if (!Number.isSafeInteger(expiresAt) || !Number.isSafeInteger(serverTime) || serverTime <= 0 || expiresAt <= 0) {
      throw Error('The passkey request deadline was unavailable. Start a fresh check.');
    }
    const duration = Math.min(expiresAt - serverTime,Number(document.body.dataset.deadline || Infinity) - started.wall);
    passkeyDeadline = {wall: started.wall + duration, tick: started.tick + duration};
    options = register ? PublicKeyCredential.parseCreationOptionsFromJSON(raw) :
      PublicKeyCredential.parseRequestOptionsFromJSON(raw);
    phase = 'prepared';
    if (!checkPasskeyDeadline()) return;
    // Registration only starts from an explicit form submission. A slow
    // options request can outlast the gesture or leave this tab unfocused.
    if (register && !document.hidden && document.hasFocus() && navigator.userActivation?.isActive) {
      await finish();
      return;
    }
    primary.textContent = passkeyLabel;
    primary.disabled = false;
    status.textContent = register ? 'No request sent yet. Select Create passkey again to open your device prompt.'
      : 'Continue with your device or password manager.';
    if (register || document.activeElement === document.body) primary.focus({preventScroll: true});
  }

  async function finish() {
    if (!checkPasskeyDeadline()) return;
    if (register && (passkeyDeadline.wall - Date.now() < signupWindow ||
        passkeyDeadline.tick - performance.now() < signupWindow)) {
      refreshSignup();
      return;
    }
    phase = 'prompting';
    primary.disabled = true;
    status.textContent = register ? 'Confirm on your device. Keep this tab open until you see your request ID.'
      : 'Waiting for your passkey…';
    const prompt = new AbortController();
    passkeyPrompt = prompt;
    const ceremony = {publicKey: options, signal: prompt.signal};
    let credential;
    try {
      credential = await (register ? navigator.credentials.create(ceremony) : navigator.credentials.get(ceremony));
    } catch (error) {
      if (prompt.signal.aborted || !checkPasskeyDeadline()) return;
      throw error;
    }
    if (prompt.signal.aborted || !checkPasskeyDeadline()) return;
    passkeyPrompt = undefined;
    clearPasskey();
    phase = 'verifying';
    if (!credential) throw new DOMException('Passkey unavailable', 'NotAllowedError');
    if (register) status.textContent = 'Submitting your request and waiting for a receipt…';
    // An owner verification consumes the admission even when authentication
    // fails. A retry must fetch a fresh notice before starting another passkey.
    ownerAttemptSent = !register && document.body.dataset.owner === 'true';
    const result = await post('/api/accounts/' + action + '/verify', {credential: credential.toJSON()});
    if (phase !== 'verifying') return;
    if (!register && !ownerAttemptSent && receipt && result.status === 403) {
      const details = await result.clone().json().catch(() => null);
      if (phase !== 'verifying') return;
      if (details?.code === 'pending_review' && validReceipt(details.requestId)) {
        showRequest(details.requestId);
        return;
      }
    }
    await checkResponse(result);
    const outcome = await result.json();
    if (phase !== 'verifying') return;
    if (register && result.status === 201 && outcome.status === 'pending' && validReceipt(outcome.requestId)) {
      showRequest(outcome.requestId);
    } else if (ownerAttemptSent && outcome.preflight === true) {
      phase = 'complete';
      primary.hidden = true;
      retry.hidden = true;
      status.textContent = 'Device check complete. Owner access is still in testing. Use your existing lab sign-in.';
      status.tabIndex = -1;
      status.focus();
    } else if (!register && outcome.status === 'active') {
      phase = 'complete';
      location.replace(location.hash === '#review' ? '/review' : '/dashboard');
    } else {
      throw new Error(register ? unconfirmed : 'The account service returned an unexpected result. Start a fresh check.');
    }
  }

  function handleError(error) {
    if (register && phase === 'verifying' && error.name !== 'Error') {
      fail(unconfirmed);
      return;
    }
    if (error.name === 'NotAllowedError' || error.name === 'AbortError') {
      fail(register ? 'The device prompt closed or timed out. No request submitted. Restart the browser check to try again.'
        : 'The passkey step was cancelled or timed out. Start a fresh check to try again.');
    } else if (error.name === 'InvalidStateError') {
      fail('Your device already has this passkey. Open Sign in to use it or try a different passkey.');
    } else {
      fail(error.name === 'Error' ? error.message : 'The account request was interrupted. Check your connection and try again.');
    }
  }
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (register && phase === 'ready') prepare().catch(handleError);
    else if (phase === 'prepared') finish().catch(handleError);
  });
  retry.addEventListener('click', () => {
    if (phase !== 'failed' || retryAt > Date.now()) return;
    if (ownerAttemptSent || admissionRejected) renewAdmission();
    else start();
  });
  window.addEventListener('focus', refreshRetry);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshRetry(); });
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential?.prototype.toJSON ||
      !(register ? PublicKeyCredential.parseCreationOptionsFromJSON : PublicKeyCredential.parseRequestOptionsFromJSON)) {
    primary.hidden = true;
    status.textContent = 'Open this page over HTTPS in a current browser with passkey support.';
    return;
  }
  start();
})();
