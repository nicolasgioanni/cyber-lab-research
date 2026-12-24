window.addEventListener('lab-private-ready', () => {
  'use strict';
  const byId = id => document.getElementById(id);
  const list = byId('review-list');
  const message = byId('review-status');
  if (!list || !message) return;
  const lifetime = new AbortController();
  const listeners = {signal:lifetime.signal};
  const controls = byId('review-filters');
  const refreshList = byId('review-refresh');
  const next = byId('review-next');
  const confirmation = byId('review-confirm');
  const title = byId('review-confirm-title');
  const details = byId('review-confirm-details');
  const prompt = byId('review-prompt');
  const apply = byId('review-apply');
  const prepare = byId('review-prepare');
  const settings = byId('guest-settings');
  const preview = byId('guest-preview');
  const mode = byId('guest-mode');
  const limit = byId('guest-limit');
  const endMode = byId('guest-end-mode');
  const length = byId('guest-length');
  const unit = byId('guest-unit');
  const week = 7 * 86400;
  const actions = {
    approve:['Approve','Grant access under these limits.'],
    replace:['Replace access','End any current session and discard all unused sign-ins. The guest must sign in again.'],
    end:['End session','Disconnect this session. The guest can return only if time and sign-ins remain.'],
    deny:['Deny','Decline this request. The guest will need to register again.'],
    revoke:['Revoke access','End any current session and block this registration from signing in again.']
  };
  const formatter = new Intl.DateTimeFormat(undefined,{
    year:'numeric',month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'
  });
  const time = seconds => formatter.format(seconds * 1000);
  function latestEnd(grant) {
    // Before activation the database stores the hard cutoff. An earlier
    // activation deadline can narrow the latest possible end even further.
    return grant.mode === 'first' && !grant.activatedAt && grant.duration ?
      Math.min(grant.expiresAt,grant.activateBy + grant.duration) : grant.expiresAt;
  }
  function span(seconds) {
    if (seconds < 60) return 'Under a minute';
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    return [hours >= 24 && Math.floor(hours / 24) + 'd', hours % 24 && hours % 24 + 'h',
      minutes % 60 && minutes % 60 + 'm'].filter(Boolean).join(' ');
  }
  let pendingDecision;
  let saving = false;
  let suspended = false;
  let listRead;
  let requestNumber = 0;
  let status = 'pending', cursor = null;
  let offset = 0;
  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text) el.textContent = text;
    return el;
  }
  function button(label, handler, className) {
    const el = node('button',label,className);
    el.type = 'button';
    el.addEventListener('click',handler);
    return el;
  }
  async function api(url,options) {
    const response = await window.labBrowserSession.fetch(url,{signal:AbortSignal.timeout(15000),...options});
    if (suspended) throw new DOMException('Review closed.', 'AbortError');
    if (response.status === 401 || response.status === 403) {
      window.dispatchEvent(new Event('lab-session-ended'));
      throw Error('Sign in again to continue.');
    }
    if (response.status === 429 || response.status >= 500) throw Error('The service is busy or unavailable. Try again shortly.');
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'The request was unsuccessful.');
    return data;
  }

  function resetSettings() {
    mode.value = 'immediate';
    limit.value = '1';
    endMode.value = 'duration';
    length.value = '24';
    unit.value = '3600';
    for (const id of ['guest-start','guest-activate','guest-expiry']) byId(id).value = '';
  }
  function localTime(id, label) {
    const input = byId(id).value;
    const date = new Date(input);
    // Reject a nonexistent local time rather than silently moving the deadline.
    const local = new Date(date.getTime() - date.getTimezoneOffset()*60000);
    if (!input || !Number.isFinite(date.getTime()) || local.toISOString().slice(0,16) !== input)
      throw Error('Choose a valid ' + label + '.');
    return date.getTime()/1000;
  }
  function readLimits() {
    const now = Math.floor((Date.now() + offset)/1000);
    const ceiling = now + week;
    const startAt = mode.value === 'scheduled' ? localTime('guest-start','start time') : null;
    const activateBy = mode.value === 'first' ? localTime('guest-activate','first sign-in deadline') : null;
    const duration = endMode.value === 'duration' ? Number(length.value)*Number(unit.value) : null;
    const expiresAt = duration === null ? localTime('guest-expiry','fixed end time') : null;
    const count = Number(limit.value);
    if (!Number.isInteger(count) || count < 1 || count > 20) throw Error('Choose 1 to 20 sign-ins.');
    const startLimit = startAt ?? activateBy ?? now;
    if (mode.value !== 'immediate' && (startLimit <= now || startLimit >= ceiling))
      throw Error('Choose a future start or activation deadline less than seven days away.');
    if (duration !== null && (!Number.isInteger(Number(length.value)) || duration < 60 || duration > week))
      throw Error('Choose a whole number of minutes, hours or days between one minute and seven days.');
    if (expiresAt !== null && (expiresAt <= startLimit || expiresAt > ceiling))
      throw Error('Choose an end time after access starts and after any activation deadline, within seven days.');
    const latest = expiresAt ?? Math.min(ceiling, startLimit + duration);
    const begins = startAt ? 'Start ' + time(startAt) :
      activateBy ? 'First sign-in by ' + time(activateBy) : 'Start on approval';
    const ends = expiresAt ? 'Ends ' + time(latest) : span(duration) + ' from start. Latest end around ' + time(latest);
    preview.textContent = count + (count === 1 ? ' sign-in. ' : ' sign-ins. ') + begins + '. ' + ends + '.' +
      (duration && startLimit + duration > ceiling ? ' The seven-day limit can shorten this duration.' : '');
    return {mode:mode.value,startAt,activateBy,duration,expiresAt,limit:count};
  }
  function updateLimits() {
    if (settings.hidden) return;
    byId('guest-start-label').hidden = mode.value !== 'scheduled';
    byId('guest-activate-label').hidden = mode.value !== 'first';
    byId('guest-duration').hidden = endMode.value !== 'duration';
    byId('guest-expiry-label').hidden = endMode.value !== 'fixed';
    length.max = String(week/Number(unit.value));
    try {
      const grant = readLimits();
      preview.className = '';
      prepare.disabled = false;
      return grant;
    } catch (err) {
      preview.textContent = err.message;
      preview.className = 'guest-warning';
      prepare.disabled = true;
    }
  }
  settings.addEventListener('input',updateLimits);
  settings.addEventListener('change',updateLimits);

  function dismiss() {
    pendingDecision?.controller.abort();
    if (pendingDecision?.timer) clearTimeout(pendingDecision.timer);
    pendingDecision = null;
    details.textContent = '';
    prompt.textContent = '';
    preview.textContent = '';
    title.textContent = 'Confirm access decision';
    apply.disabled = true;
    apply.textContent = 'Confirm with passkey';
    resetSettings();
    if (confirmation.open) confirmation.close();
  }

  function decisionPost(path, body, signal) {
    return api(path,{method:'POST',headers:{'Content-Type':'application/json'},signal,body:JSON.stringify(body)});
  }

  function confirmDecision(item, action) {
    if (saving || suspended || document.hidden || pendingDecision || !item.version) return;
    const [verb,consequence] = actions[action];
    const configure = action === 'approve' || action === 'replace';
    const current = {input:{id:item.id,action,version:item.version},controller:new AbortController()};
    pendingDecision = current;
    title.textContent = verb + ' · ' + item.label;
    details.textContent = 'Request ID ' + item.id + '\n' + consequence;
    if (action === 'end') details.textContent += ' Session started ' + time(item.session.startedAt) + '.';
    if (action === 'replace' && item.grant)
      details.textContent += ' Previous allowance has ' + item.grant.remaining + ' of ' + item.grant.limit +
        ' left and ends by ' + time(latestEnd(item.grant)) + '.';
    settings.hidden = preview.hidden = prepare.hidden = !configure;
    apply.hidden = configure;
    apply.disabled = true;
    apply.textContent = verb + ' with passkey';
    if (configure) {
      resetSettings();
      byId('guest-zone').textContent = 'Times use ' + formatter.resolvedOptions().timeZone + '.';
      updateLimits();
    }
    confirmation.showModal();
    if (!configure) requestProof(current);
  }

  async function requestProof(current) {
    if (!current || current.inProgress || suspended || document.hidden) return;
    if (!settings.hidden) {
      const grant = updateLimits();
      if (!grant) return;
      current.input.grant = grant;
    }
    current.inProgress = true;
    settings.hidden = prepare.hidden = true;
    apply.hidden = false;
    prompt.textContent = 'Checking the request…';
    try {
      const signal = AbortSignal.any([current.controller.signal, AbortSignal.timeout(15000)]);
      const started = Date.now();
      const raw = await decisionPost('/api/review/decision/options',current.input,signal);
      if (current !== pendingDecision) return;
      current.challenge = raw.challenge;
      current.options = PublicKeyCredential.parseRequestOptionsFromJSON(raw);
      // Keep the visible prompt inside the server's two-minute challenge window.
      current.until = started + 115000;
      current.timer = setTimeout(() => expire(current), Math.max(0,current.until-Date.now()));
      prompt.textContent = 'Review the change, then confirm with your owner passkey.';
      apply.disabled = false;
      apply.focus();
    } catch (err) {
      if (current !== pendingDecision) return;
      dismiss();
      await load(false,err.name === 'Error' ? err.message : 'Could not prepare confirmation. Review the request and try again.');
    }
  }
  function expire(current) {
    if (pendingDecision !== current) return;
    dismiss();
    message.textContent = 'Confirmation expired. Select the guest again to continue.';
  }
  byId('review-cancel').addEventListener('click', dismiss);
  confirmation.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
  prepare.addEventListener('click', () => requestProof(pendingDecision));
  apply.addEventListener('click', async () => {
    const current = pendingDecision;
    if (!current?.options || saving || document.hidden || suspended) return;
    if (Date.now() >= current.until) { expire(current); return; }
    saving = true;
    apply.disabled = true;
    let submitted = false;
    let outcome;
    try {
      // Native user verification must start directly from the confirmation click.
      const credential = await navigator.credentials.get({publicKey:current.options, signal:current.controller.signal});
      if (pendingDecision !== current || document.hidden || suspended) return;
      if (!credential) throw Error('Passkey unavailable.');
      if (Date.now() >= current.until) { expire(current); return; }
      const proof = {...current.input,challenge:current.challenge,credential:credential.toJSON()};
      dismiss();
      submitted = true;
      message.textContent = 'Saving decision…';
      const result = await decisionPost('/api/review/decision',proof,AbortSignal.timeout(15000));
      const expected = {approve:'active',replace:'active',end:'active',deny:'denied',revoke:'revoked'};
      if (result.status !== expected[proof.action]) throw Error('Check the saved decision.');
      outcome = {approve:'Guest access approved.',replace:'Guest access replaced.',end:'Session ended.',
        deny:'Request denied.',revoke:'Guest access revoked.'}[proof.action];
    } catch {
      if (pendingDecision === current) {
        dismiss();
        message.textContent = 'Passkey confirmation was cancelled or timed out. Select the guest again to continue.';
      }
      if (submitted) outcome = 'Change unconfirmed. Check the refreshed list and guest history before trying again.';
    } finally {
      saving = false;
    }
    if (submitted && !suspended && !document.hidden) await load(false,outcome);
  });

  function historyFor(item, signal) {
    const box = node('details',null,'guest-history');
    const body = node('div');
    body.setAttribute('role','status');
    box.append(node('summary','View history'),body);
    let read;
    box.addEventListener('toggle',async () => {
      read?.abort();
      body.replaceChildren();
      if (!box.open || signal.aborted || suspended || document.hidden) return;
      const request = new AbortController();
      read = request;
      body.textContent = 'Loading history…';
      const url = new URL('/api/review/requests', location.origin);
      url.searchParams.set('history',item.id);
      try {
        const data = await api(url,{signal:AbortSignal.any([signal,request.signal,AbortSignal.timeout(15000)])});
        if (read !== request || signal.aborted || request.signal.aborted) return;
        const timeline = node('ol');
        for (const entry of data.events) {
          const line = node('li');
          const event = entry.event.replaceAll('_',' ');
          line.append(node('time',time(entry.at)+(entry.calculated ? ' · calculated' : '')),
            node('strong',event[0].toUpperCase()+event.slice(1)));
          if (entry.detail) line.append(node('span',entry.detail));
          timeline.append(line);
        }
        const note = 'Session events cover up to 7 days. Owner decisions cover up to 90 days.' +
          (data.trackedSince ? ' Session tracking began ' + time(data.trackedSince) + '.' : '');
        body.replaceChildren(node('p',note + (data.more ? ' Showing the latest 100 events.' : ''),'guest-note'),
          data.events.length ? timeline : node('p','No retained history for this guest.'));
      } catch {
        if (read === request && !signal.aborted && !request.signal.aborted)
          body.textContent = 'History unavailable. Close and reopen this section to retry.';
      }
    });
    return box;
  }

  function guestState(item, now) {
    if (item.status !== 'active') return {pending:'Pending',denied:'Denied',revoked:'Revoked'}[item.status];
    if (item.session) return 'Signed in';
    const grant = item.grant;
    if (!grant) return 'Needs approval';
    if (grant.expiresAt <= now || (grant.mode === 'first' && !grant.activatedAt && grant.activateBy <= now)) return 'Expired';
    if (!grant.remaining) return 'No sign-ins left';
    if (grant.startAt > now) return 'Scheduled';
    if (grant.mode === 'first' && !grant.activatedAt) return 'Awaiting first sign-in';
    return 'Available';
  }
  function card(item, now, signal) {
    const row = node('article');
    const header = node('div',null,'guest-heading');
    header.append(node('h2',item.label),node('span',guestState(item,now),item.session ? 'guest-live' : ''));
    const facts = node('dl',null,'guest-facts');
    function fact(label,value) {
      const pair = node('div');
      pair.append(node('dt',label),node('dd',value));
      facts.append(pair);
    }
    fact('Requested',time(item.created_at));
    const {session,grant} = item;
    if (grant) {
      fact('Sign-ins left',grant.remaining + ' of ' + grant.limit);
      if (grant.mode === 'first' && !grant.activatedAt) {
        fact('Activate by',time(grant.activateBy));
        fact('After sign-in',grant.duration ? span(grant.duration) + ' maximum' : 'Until end time');
      } else if (grant.startAt > now) {
        fact('Starts',time(grant.startAt));
      } else if (grant.expiresAt > now) {
        fact('Time left',span(grant.expiresAt-now));
      }
      fact('Access ends by',time(latestEnd(grant)));
    }
    if (session) {
      fact('Session started',time(session.startedAt));
      fact('Session valid until',time(session.validUntil));
    }
    fact('Checked',time(now));
    const buttons = node('div',null,'guest-actions');
    const choices = item.status === 'pending' ? ['approve','deny'] :
      item.status === 'active' ? (session ? ['end','replace','revoke'] : ['replace','revoke']) : [];
    for (const action of choices) {
      const buttonStyle = {approve:'guest-primary',deny:'guest-danger',revoke:'guest-danger'}[action];
      buttons.append(button(actions[action][0],() => {
        if (!signal.aborted) confirmDecision(item,action);
      },buttonStyle));
    }
    row.append(header,node('code',item.id),facts,buttons,historyFor(item,signal));
    return row;
  }
  let rows = new AbortController();
  function clearRows() {
    rows.abort();
    rows = new AbortController();
    list.replaceChildren();
    cursor = null;
    next.hidden = true;
  }
  async function load(more,notice='') {
    if (suspended || document.hidden || pendingDecision) return;
    const sequence = ++requestNumber;
    listRead?.abort();
    listRead = new AbortController();
    if (!more) clearRows();
    next.hidden = true;
    list.inert = true;
    const url = new URL('/api/review/requests',location.origin);
    url.searchParams.set('status',status);
    if (more && cursor) url.searchParams.set('after',cursor);
    try {
      message.textContent = 'Loading requests…';
      const page = await api(url,{signal:AbortSignal.any([listRead.signal, AbortSignal.timeout(15000)])});
      if (sequence !== requestNumber) return;
      if (!Number.isSafeInteger(page.asOf) || !Array.isArray(page.items) ||
          page.items.some(item => item.status !== status || !item.version)) throw Error('Status unavailable.');
      offset = page.asOf*1000 - Date.now();
      list.append(...page.items.map(item => card(item,page.asOf,rows.signal)));
      cursor = page.after;
      next.hidden = !cursor;
      message.textContent = notice || (list.childElementCount ? '' : 'No ' + (status==='active' ? 'approved' : status) + ' requests.');
    } catch {
      if (sequence !== requestNumber) return;
      clearRows();
      message.textContent = (notice ? notice+' ' : '') + 'Status unavailable. Refresh the list before making changes.';
    } finally {
      if (sequence === requestNumber) list.inert = false;
    }
  }
  for (const [value,label] of [['pending','Pending'],['active','Approved'],['revoked','Revoked'],['denied','Denied']]) {
    const choose = button(label,() => {
      if (saving || pendingDecision) return;
      status = value;
      for (const item of controls.children) item.setAttribute('aria-pressed',String(item === choose));
      load(false);
    });
    choose.setAttribute('aria-pressed',String(value === status));
    controls.append(choose);
  }
  next.addEventListener('click',() => { if (!saving) load(true); });
  refreshList.addEventListener('click',() => { if (!saving) load(false); });
  const security = document.getElementById('security-summary');
  const securityMessage = document.getElementById('security-status');
  const securityResults = document.getElementById('security-results');
  const refresh = document.getElementById('security-refresh');
  let summaryRead;
  const metrics = [
    ['Sources with 5 or more recorded sign-in denials in 15 minutes', 'repeatedSignInSources'],
    ['Recorded owner confirmation failures', 'failedOwnerConfirmations'],
    ['Permission changes', 'permissionChanges'],
    ['Queue reads', 'queueReads'],
    ['Service failure samples', 'serviceFailureSamples'],
    ['Rate limit samples', 'rateLimitSamples']
  ];
  function clearSummary() {
    summaryRead?.abort();
    summaryRead = null;
    securityResults.replaceChildren();
    securityMessage.textContent = '';
    refresh.disabled = false;
  }
  async function loadSummary() {
    clearSummary();
    if (suspended || !security.open || document.hidden) return;
    const current = new AbortController();
    summaryRead = current;
    refresh.disabled = true;
    securityMessage.textContent = 'Loading security summary…';
    try {
      const data = await api('/api/review/security-summary', {
        signal:AbortSignal.any([current.signal,AbortSignal.timeout(15000)])
      });
      if (summaryRead !== current) return;
      const values = metrics.map(([label, key]) => {
        if (!Number.isSafeInteger(data[key]) || data[key] < 0) throw Error('Security summary unavailable.');
        return [label, String(data[key])];
      });
      const cleanupTime = data.lastCleanup && new Date(data.lastCleanup * 1000).toLocaleString();
      const cleanup = data.cleanupStatus === 'current' && cleanupTime ? cleanupTime :
        data.cleanupStatus === 'stale' && cleanupTime ? 'Overdue · last success ' + cleanupTime : 'Awaiting first report';
      values.push(['Last successful cleanup',cleanup]);
      for (const [label,value] of values) {
        const term = document.createElement('dt'), description = document.createElement('dd');
        term.textContent = label;
        description.textContent = value;
        securityResults.append(term, description);
      }
      securityMessage.textContent = 'Past 24 hours unless indicated. Each route records at most one sample per outcome per minute. Updated ' +
        new Date(data.asOf * 1000).toLocaleString() + '.';
    } catch (err) {
      if (summaryRead === current) securityMessage.textContent = err.message;
    } finally {
      if (summaryRead === current) { summaryRead = null; refresh.disabled = false; }
    }
  }
  security.addEventListener('toggle',loadSummary);
  refresh.addEventListener('click',loadSummary);
  function forgetQueue() {
    requestNumber++;
    listRead?.abort();
    listRead = null;
    clearRows();
    message.textContent = '';
    clearSummary();
    dismiss();
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) forgetQueue();
    else { load(false); loadSummary(); }
  }, listeners);
  window.addEventListener('pagehide', forgetQueue, listeners);
  window.addEventListener('pageshow', event => { if (event.persisted) { load(false); loadSummary(); } }, listeners);
  window.addEventListener('lab-private-suspended', () => {
    suspended = true;
    forgetQueue();
    lifetime.abort();
  }, listeners);
  window.addEventListener('lab-session-ended', forgetQueue, listeners);
  load(false);
});
