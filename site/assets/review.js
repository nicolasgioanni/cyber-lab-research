(() => {
  'use strict';
  const list = document.getElementById('review-list');
  const message = document.getElementById('review-status');
  if (!list || !message) return;
  const controls = document.createElement('div');
  controls.className = 'lab-source-links';
  list.before(controls);
  let status = 'pending', cursor = null;
  function button(label,handler) {
    const el = document.createElement('button');
    el.type = 'button';
    el.textContent = label;
    el.addEventListener('click',handler);
    return el;
  }
  async function api(url,options) {
    const response = await fetch(url,{credentials:'same-origin',mode:'same-origin',cache:'no-store',redirect:'error',...options});
    if (response.status === 401) { location.assign('/login'); throw Error('Sign in again to continue.'); }
    if (response.status === 403) throw Error('Owner access is required.');
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'The request was unsuccessful.');
    return data;
  }
  async function decide(item,action) {
    if (!window.confirm(`${action[0].toUpperCase() + action.slice(1)} access for ${item.label}?\n\nRequest ID: ${item.id}`)) return;
    let result;
    try {
      result = await api('/api/review/decision',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({id:item.id,action})});
    } catch (err) { message.textContent = err.message; return; }
    await load(false);
    message.textContent = `Access for ${item.label} is now ${result.status}.`;
  }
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
      buttons.append(button(action[0].toUpperCase()+action.slice(1),() => decide(item,action)));
    }
    row.append(title,id,date,buttons);
    return row;
  }
  let requestNumber = 0;
  async function load(more) {
    const sequence = ++requestNumber;
    if (!more) { list.replaceChildren(); cursor = null; }
    next.hidden = true;
    const url = new URL('/api/review/requests',location.origin);
    url.searchParams.set('status',status);
    if (more && cursor) url.searchParams.set('after',cursor);
    try {
      message.textContent = 'Loading requests…';
      const page = await api(url);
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
  // A restored dashboard must obtain a fresh server-side authorization decision.
  addEventListener('pagehide',() => { list.replaceChildren(); message.textContent = ''; });
  addEventListener('pageshow',event => { if (event.persisted) location.reload(); });
  load(false);
})();
