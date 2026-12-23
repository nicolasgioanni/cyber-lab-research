import {test} from 'node:test';
import assert from 'node:assert/strict';
import {accountPage} from './account-page-fixture.mjs';

async function limitedPage({action = 'login', status = 429, headers} = {}) {
  const ui = accountPage({action, respond:() => new Response(null,{status,headers})});
  if (action === 'register') {
    ui.inputLabel('Fixture applicant');
    ui.get('request-terms').checked = true;
  }
  ui.checkBrowser();
  if (action === 'register') await ui.submit();
  else await ui.flush();
  assert.equal(ui.calls.length,1);
  return ui;
}

test('429 locks both forms for the supplied interval and announces when retry is available', async () => {
  for (const action of ['login','register']) {
    const ui = await limitedPage({action,headers:{'Retry-After':'12'}});
    const retry = ui.get('account-retry'), status = ui.get('account-status');
    assert.equal(ui.document.activeElement,status);
    assert.ok(retry.disabled && !retry.hidden);
    assert.match(status.textContent,/Too many requests.*12 seconds/);
    const announced = status.textContent;
    ui.advance(1000);
    assert.match(retry.textContent,/11s/);
    assert.equal(status.textContent,announced);
    ui.clickRetry();
    assert.equal(ui.widgetChecks(),1);
    ui.advance(10999);
    assert.equal(retry.disabled,true);
    ui.advance(1);
    assert.equal(retry.disabled,false);
    assert.match(status.textContent,/restart.*now/);
    ui.clickRetry();
    assert.equal(ui.widgetChecks(),2);
    assert.equal(retry.hidden,true);
    assert.equal(ui.get('account-submit').disabled,true);
  }
});

test('503 honors an HTTP-date with server clock skew, including a tab that slept', async () => {
  const ui = await limitedPage({status:503,headers:{
    Date:'Wed, 25 Nov 2026 12:00:00 GMT','Retry-After':'Wed, 25 Nov 2026 12:01:30 GMT'
  }});
  assert.match(ui.get('account-status').textContent,/temporarily unavailable.*90 seconds/);
  ui.advance(89000,{timers:false});
  ui.foreground();
  assert.ok(ui.get('account-retry').disabled);
  assert.match(ui.get('account-retry').textContent,/1s/);
  ui.advance(2000,{timers:false});
  ui.foreground();
  assert.equal(ui.get('account-retry').disabled,false);
  assert.equal(ui.widgetChecks(),1);
});

test('missing or malformed hints back off, while explicit zero and past dates permit immediate retry', async () => {
  for (const headers of [{},{'Retry-After':'unknown'},{'Retry-After':'-1'},{'Retry-After':'0.25'}]) {
    const ui = await limitedPage({headers});
    assert.match(ui.get('account-status').textContent,/10 seconds/);
    ui.advance(9999);
    assert.ok(ui.get('account-retry').disabled);
    ui.advance(1);
    assert.equal(ui.get('account-retry').disabled,false);
  }
  for (const headers of [{'Retry-After':'0'}, {'Retry-After':'Thu, 10 Dec 2026 00:00:00 GMT'}]) {
    const ui = await limitedPage({headers});
    assert.equal(ui.get('account-retry').disabled,false);
    assert.match(ui.get('account-status').textContent,/Too many requests.*now/);
  }
});
