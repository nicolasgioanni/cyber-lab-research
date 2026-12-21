import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';

const site = new URL('../site/', import.meta.url);
const owner = new URL('owner/', site);
const read = (path, folder = owner) => readFileSync(new URL(path + '.html', folder), 'utf8');

test('owner pages omit guest destinations in the header, help, footer and exit flow', () => {
  const pages = ['access-notice', 'ai-disclosure', 'cookies', 'dashboard', 'entry', 'exit', 'login',
    'privacy', 'private-shell', 'review', 'security', 'terms'];
  assert.deepEqual(readdirSync(owner).filter(file => file.endsWith('.html')).sort(), pages.map(name => name + '.html'));
  for (const name of pages) {
    const html = read(name);
    assert.match(html, /<body [^>]*data-owner="true"/);
    assert.doesNotMatch(html, /href="\/(?:signup|verify)?"|data-action="register"/);
  }
  assert.match(read('exit'), /href="\/login">Return to verification/);
  assert.match(read('login'), /id="account-form"[^>]*data-action="login"/);
  assert.match(read('login'), /Owner sign-in/);
  for (const name of ['private-shell', 'dashboard', 'review']) {
    for (const path of ['/dashboard', '/review']) {
      const links = read(name).match(/<nav[^>]+aria-label="(?:Main|Mobile) navigation"[\s\S]*?<\/nav>/g);
      assert.equal(links.length, 2);
      for (const nav of links) assert.ok(nav.includes('href="' + path + '"'));
    }
  }
  assert.match(read('login', site), /href="\/signup"/);
  assert.doesNotMatch(read('entry', site), /data-owner/);
});

test('owner admission uses the same policy revision and warning as the public site', () => {
  const entry = read('entry');
  const shared = read('entry', site);
  const revision = entry.match(/data-policy-revision="([^"]+)"/)[1];
  assert.ok(shared.includes('data-policy-revision="' + revision + '"'));
  assert.ok(read('login').includes('data-policy-revision="' + revision + '"'));
  assert.equal(entry.match(/<dialog[\s\S]*<\/dialog>/)[0], shared.match(/<dialog[\s\S]*<\/dialog>/)[0]);
  assert.doesNotMatch(entry, /id="account-form"/);
});
