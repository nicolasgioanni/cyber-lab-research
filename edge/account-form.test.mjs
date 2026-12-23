import {test} from 'node:test';
import assert from 'node:assert/strict';
import {accountPage} from './account-page-fixture.mjs';

const lifetime = 300_000;
const serverStart = Date.UTC(2026, 11, 11, 12);

function options(action, remaining = lifetime) {
  const registration = action === 'register' ? {
    rp: {name: 'Cyber Lab'}, user: {id: 'bGFi', name: 'fixture', displayName: 'fixture'},
    pubKeyCredParams: [{type: 'public-key', alg: -7}]
  } : {};
  return Response.json({challenge: 'Zml4dHVyZQ', ...registration}, {headers: {
    'X-Lab-Server-Time': String(serverStart),
    'X-Lab-Challenge-Expires-At': String(serverStart + remaining)
  }});
}

async function prepare(action, respond = () => options(action)) {
  // The browser's wall clock intentionally disagrees with the server's.
  const ui = accountPage({action, respond, now: serverStart + 3_600_000});
  ui.checkBrowser();
  if (action === 'register') {
    ui.inputLabel('Fixture alias');
    ui.get('request-terms').checked = true;
    await ui.submit();
  } else await ui.flush();
  return ui;
}

test('login prepares once on browser success and waits for a user action before requesting a passkey', async () => {
  let release;
  const ui = accountPage({respond: path => path.endsWith('/options')
    ? new Promise(resolve => { release = resolve; }) : Response.json({status:'active'})});
  const button = ui.get('account-submit');
  const check = ui.widget();
  assert.equal(button.textContent, 'Use passkey');
  assert.ok(button.disabled);
  await ui.submit();
  assert.equal(ui.calls.length, 0);
  check.callback('first token');
  check.callback('duplicate');
  await ui.flush();
  ui.foreground();
  await ui.submit();
  assert.ok(button.disabled);
  assert.deepEqual(ui.calls, [{path:'/api/accounts/login/options',
    payload:{token:'first token',publicKey:'synthetic public key'}}]);
  assert.deepEqual(ui.ceremonies, []);
  release(options('login'));
  await ui.flush();
  check['expired-callback']();
  check['error-callback']();
  check.callback('late duplicate');
  await ui.flush();
  assert.equal(button.disabled, false);
  assert.equal(ui.calls.length, 1);
  assert.deepEqual(ui.ceremonies, []);
  assert.deepEqual(ui.redirects, []);
  await ui.submit();
  assert.deepEqual(ui.ceremonies, ['login']);
  assert.deepEqual(ui.calls.map(c => c.path), ['/api/accounts/login/options','/api/accounts/login/verify']);
  assert.deepEqual(ui.redirects, ['/dashboard']);
});

test('a hidden tab waits, discards expired checks and ignores callbacks from an earlier attempt', async () => {
  const ui = accountPage({respond: () => options('login')});
  ui.document.hidden = true;
  const stale = ui.widget();
  stale.callback('old token');
  await ui.flush();
  assert.equal(ui.calls.length, 0);
  stale['expired-callback']();
  ui.clickRetry();
  stale.callback('late success');
  stale['unsupported-callback']();
  ui.checkBrowser('fresh token');
  await ui.flush();
  assert.equal(ui.calls.length, 0);
  ui.foreground();
  ui.foreground();
  await ui.flush();
  assert.deepEqual(ui.calls.map(c => c.payload.token), ['fresh token']);
  assert.equal(ui.ceremonies.length, 0);
});

test('failed or missing browser proof cannot prepare a passkey or start a reload loop', async () => {
  for (const token of ['', null, 'x'.repeat(2049)]) {
    const ui = accountPage({respond: () => options('login')});
    ui.checkBrowser(token);
    await ui.submit();
    assert.equal(ui.calls.length, 0);
    assert.equal(ui.get('account-retry').hidden, false);
  }
  for (const status of [401,403]) {
    const ui = await prepare('login', () => new Response(null,{status}));
    assert.ok(ui.get('account-submit').disabled);
    assert.equal(ui.get('account-retry').hidden, false);
    assert.equal(ui.location.reloads, 0);
    assert.equal(ui.calls.length, 1);
    assert.equal(ui.ceremonies.length, 0);
    assert.deepEqual(ui.redirects, []);
    ui.clickRetry();
    assert.equal(ui.location.reloads, status === 401 ? 1 : 0);
  }
});

test('leaving during preparation does not post a late request', async () => {
  const ui = accountPage({respond: () => options('login')});
  let release;
  ui.window.labBrowserSession.createLoginKey = () => new Promise(resolve => { release = resolve; });
  ui.checkBrowser();
  await ui.flush();
  ui.window.dispatchEvent(new Event('pagehide'));
  release('late key');
  await ui.flush();
  assert.equal(ui.calls.length, 0);
  assert.equal(ui.ceremonies.length, 0);
});

test('signup still waits for Continue with a valid label and checked terms', async () => {
  const ui = accountPage({action:'register',respond: () => options('register')});
  ui.inputLabel('Test applicant');
  ui.get('request-terms').checked = true;
  ui.checkBrowser();
  await ui.flush();
  ui.foreground();
  assert.equal(ui.get('account-submit').textContent, 'Continue');
  assert.equal(ui.calls.length, 0);
  await ui.submit();
  assert.deepEqual(ui.calls.map(c => c.path), ['/api/accounts/register/options']);
  assert.equal(ui.ceremonies.length, 0);
});

for (const [action, prompt] of [['login', 'Use passkey'], ['register', 'Create passkey']]) {
  test(action + ' clears stale options, preserves the form and can start again', async () => {
    const ui = await prepare(action);
    const primary = ui.get('account-submit'), retry = ui.get('account-retry');
    assert.equal(primary.textContent, prompt);
    ui.advance(290_000);
    assert.equal(primary.disabled, false);
    ui.advance(10_001);
    assert.match(ui.get('account-status').textContent, /expired/i);
    assert.ok(primary.hidden || primary.disabled);
    assert.equal(retry.hidden, false);
    if (action === 'register') {
      assert.equal(ui.get('request-label').value, 'Fixture alias');
      assert.equal(ui.get('request-fields').disabled, false);
    }
    ui.clickRetry();
    ui.checkBrowser();
    if (action === 'register') {
      ui.get('request-terms').checked = true;
      await ui.submit();
    } else await ui.flush();
    assert.equal(primary.disabled, false);
    assert.equal(primary.textContent, prompt);
    assert.equal(ui.calls.length, 2);
    assert.equal(ui.ceremonies.length, 0);
  });
}

test('returning to an idle tab and clicking before its timer runs both respect expiry', async () => {
  for (const resume of [false, true]) {
    const ui = await prepare('login', () => options('login', 8000));
    ui.advance(8001, {timers: false});
    if (resume) ui.foreground();
    else await ui.submit();
    assert.match(ui.get('account-status').textContent, /expired/i);
    assert.equal(ui.get('account-retry').hidden, false);
    assert.equal(ui.ceremonies.length, 0);
    assert.equal(ui.calls.length, 1);
  }
});

test('signup validates Unicode labels while typing and clears stale feedback when corrected', async () => {
  const ui = accountPage({action: 'register', respond: () => options('register')});
  ui.checkBrowser();
  ui.get('request-terms').checked = true;
  for (const invalid of ['a'.repeat(65), 'X', 'Example@Lab']) {
    ui.inputLabel(invalid);
    assert.equal(ui.get('request-label').checkValidity(), false, invalid);
    assert.ok(ui.get('request-label-feedback').textContent.trim());
    await ui.submit();
    assert.equal(ui.calls.length, 0);
  }
  // A supplementary-plane letter takes two UTF-16 units but is one letter in the label.
  const valid = String.fromCodePoint(0x10400).repeat(64);
  ui.inputLabel(valid);
  assert.equal(ui.get('request-label').checkValidity(), true);
  assert.equal(ui.get('request-label-feedback').textContent, '');
  await ui.submit();
  assert.equal(ui.calls[0].payload.label, valid);
  assert.equal(ui.get('account-submit').textContent, 'Create passkey');
});

test('an expired device prompt cannot submit or replace a newer attempt', async () => {
  let oldSignal, completeOldPrompt;
  const ui = accountPage({
    respond: () => options('login', 5000),
    prompt: ({signal}) => {
      oldSignal = signal;
      return new Promise(resolve => { completeOldPrompt = resolve; });
    }
  });
  ui.checkBrowser();
  await ui.flush();
  await ui.submit();
  assert.equal(oldSignal.aborted, false);
  ui.advance(5000);
  assert.equal(oldSignal.aborted, true);
  ui.clickRetry();
  ui.checkBrowser();
  await ui.flush();
  completeOldPrompt({toJSON: () => ({})});
  await ui.flush();
  assert.deepEqual(ui.calls.map(call => call.path), Array(2).fill('/api/accounts/login/options'));
  assert.equal(ui.get('account-submit').textContent, 'Use passkey');
  assert.equal(ui.get('account-submit').disabled, false);
});

test('owner preflight finishes in place without opening a private view', async () => {
  const ui = await prepare('login', path => path.endsWith('/options') ? options('login') : Response.json({preflight:true}));
  ui.location.hash = '#review';
  ui.document.body.dataset.owner = 'true';
  await ui.submit();
  assert.deepEqual(ui.redirects, []);
  assert.equal(ui.get('account-submit').hidden, true);
  assert.equal(ui.get('account-retry').hidden, true);
  assert.match(ui.get('account-status').textContent, /Device check complete.*still in testing.*existing lab sign-in/);
  assert.equal(ui.document.activeElement, ui.get('account-status'));
  await ui.submit();
  assert.deepEqual(ui.ceremonies, ['login']);
});

test('active owner sign-in preserves only the review destination', async () => {
  for (const [hash, target] of [['', '/dashboard'], ['#review', '/review'], ['#unrecognized', '/dashboard']]) {
    const ui = await prepare('login', path => path.endsWith('/options') ? options('login') : Response.json({status:'active'}));
    ui.location.hash = hash;
    ui.document.body.dataset.owner = 'true';
    await ui.submit();
    assert.deepEqual(ui.redirects, [target]);
  }
});

test('a rejected owner assertion restarts at the notice after the server retry window', async () => {
  const ui = await prepare('login', path => path.endsWith('/options') ? options('login') :
    new Response(null,{status:429, headers:{'Retry-After':'5'}}));
  ui.location.hash = '#review';
  ui.document.body.dataset.owner = 'true';
  await ui.submit();
  ui.clickRetry();
  assert.equal(ui.location.reloads, 0);
  ui.advance(5000);
  ui.clickRetry();
  assert.equal(ui.location.reloads, 1);
  assert.equal(ui.location.hash, '#review');
  assert.equal(ui.widgetChecks(), 1);
});
