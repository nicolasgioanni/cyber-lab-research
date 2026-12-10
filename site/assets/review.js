(() => {
  'use strict';
  const list = document.getElementById('review-list');
  const message = document.getElementById('review-status');
  if (!list || !message) return;
  const controls = document.createElement('div');
  controls.className = 'lab-source-links';
  list.before(controls);
  const confirmation = document.getElementById('review-confirm');
  const details = document.getElementById('review-confirm-details');
  const apply = document.getElementById('review-apply');
  let pendingDecision;
  let saving = false;
  let epoch = 0;
  let listRead;
  let status = 'pending', cursor = null;
  function button(label,handler) {
    const el = document.createElement('button');
    el.type = 'button';
    el.textContent = label;
    el.addEventListener('click',handler);
    return el;
  }
  async function api(url,options) {
    const response = await fetch(url,{credentials:'same-origin',mode:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000),...options});
    if (response.status === 401 || response.status === 403) {
      window.dispatchEvent(new Event('lab-session-ended'));
      throw Error('Sign in again to continue.');
    }
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'The request was unsuccessful.');
    return data;
  }
  function dismiss() {
    pendingDecision?.controller.abort();
    pendingDecision = null;
    details.textContent = '';
    apply.textContent = 'Confirm with passkey';
    apply.disabled = true;
    if (confirmation.open) confirmation.close();
  }

  function decisionPost(path, body, signal) {
    return api(path,{method:'POST',headers:{'Content-Type':'application/json'},signal,body:JSON.stringify(body)});
  }

  async function confirmDecision(item, action) {
    if (saving || document.hidden || pendingDecision) return;
    const verb = action[0].toUpperCase() + action.slice(1);
    const current = {id:item.id, action, controller:new AbortController()};
    pendingDecision = current;
    details.textContent = verb + ' access for ' + item.label + '? Request ID: ' + item.id;
    apply.textContent = verb + ' with passkey';
    apply.disabled = true;
    confirmation.showModal();
    try {
      const signal = AbortSignal.any([current.controller.signal, AbortSignal.timeout(15000)]);
      const raw = await decisionPost('/api/review/decision/options',{id:item.id,action},signal);
      if (current !== pendingDecision) return;
      current.challenge = raw.challenge;
      current.options = PublicKeyCredential.parseRequestOptionsFromJSON(raw);
      apply.disabled = false;
    } catch (err) {
      if (current !== pendingDecision) return;
      dismiss();
      message.textContent = err.message;
    }
  }

  document.getElementById('review-cancel').addEventListener('click', dismiss);
  confirmation.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
  apply.addEventListener('click', async () => {
    const current = pendingDecision;
    if (!current?.options || saving || document.hidden) return;
    const moment = epoch;
    saving = true;
    apply.disabled = true;
    let result;
    try {
      // Enter the native passkey prompt directly from the owner's confirmation click.
      const credential = await navigator.credentials.get({publicKey:current.options, signal:current.controller.signal});
      if (pendingDecision !== current || document.hidden) return;
      if (!credential) throw new DOMException('Passkey unavailable','NotAllowedError');
      const proof = {id:current.id,action:current.action,challenge:current.challenge,credential:credential.toJSON()};
      dismiss();
      result = await decisionPost('/api/review/decision',proof,AbortSignal.timeout(15000));
    } catch (err) {
      if (pendingDecision === current) dismiss();
      if (moment === epoch) message.textContent = (err.name === 'NotAllowedError' || err.name === 'AbortError') ?
        'The passkey confirmation was cancelled or timed out. Select the request again to continue.' : err.message;
      return;
    } finally {
      saving = false;
    }
    await load(false);
    if (moment === epoch) message.textContent = 'The request is now ' + result.status + '.';
  });

  function card(item) {
    const row = document.createElement('article');
    const title = document.createElement('h2');
    title.textContent = item.label;
    const id = document.createElement('code');
    id.textContent = item.id;
    const date = document.createElement('p');
    date.textContent = 'Requested ' + new Date(item.created_at * 1000).toLocaleString();
    const buttons = document.createElement('div');
    buttons.className = 'lab-source-links';
    for (const action of item.status === 'pending' ? ['approve','deny'] : ['revoke']) {
      buttons.append(button(action[0].toUpperCase()+action.slice(1),() => confirmDecision(item,action)));
    }
    row.append(title,id,date,buttons);
    return row;
  }
  let requestNumber = 0;
  async function load(more) {
    if (document.hidden) return;
    const sequence = ++requestNumber;
    listRead?.abort();
    listRead = new AbortController();
    if (!more) { list.replaceChildren(); cursor = null; }
    next.hidden = true;
    const url = new URL('/api/review/requests',location.origin);
    url.searchParams.set('status',status);
    if (more && cursor) url.searchParams.set('after',cursor);
    try {
      message.textContent = 'Loading requests…';
      const page = await api(url,{signal:AbortSignal.any([listRead.signal, AbortSignal.timeout(15000)])});
      if (sequence !== requestNumber) return;
      list.append(...page.items.map(card));
      cursor = page.after;
      next.hidden = !cursor;
      message.textContent = list.childElementCount ? '' : `No ${status} requests.`;
    } catch (err) { if (sequence === requestNumber) message.textContent = err.message; }
  }
  for (const [value,label] of [['pending','Pending'],['active','Approved']]) {
    const choose = button(label,() => {
      status = value;
      for (const item of controls.children) item.setAttribute('aria-pressed',String(item === choose));
      load(false);
    });
    choose.setAttribute('aria-pressed',String(value === status));
    controls.append(choose);
  }
  const next = button('Load more',() => load(true));
  list.after(next);
  function forgetQueue() {
    epoch++;
    requestNumber++;
    listRead?.abort();
    listRead = null;
    cursor = null;
    list.replaceChildren();
    next.hidden = true;
    message.textContent = '';
    dismiss();
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) forgetQueue();
    else load(false);
  });
  window.addEventListener('pagehide', forgetQueue);
  window.addEventListener('pageshow', event => { if (event.persisted) load(false); });
  window.addEventListener('lab-session-ended', forgetQueue);
  load(false);
})();
