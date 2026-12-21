(() => {
  'use strict';
  if (location.pathname !== '/dashboard') return;
  const session = window.labBrowserSession;
  const element = (tag,text,cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const time = value => value ? new Date(value*1000).toLocaleString() : 'No report';
  const name = value => value.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
  const deviceName = slot => slot === 'mac' ? 'Mac' : 'iPhone';
  const button = text => {
    const b = element('button',text,'glass-button glass-button--secondary hover-base-1');
    b.type = 'button';
    return b;
  };
  function clear() {
    generation++;
    clearTimeout(timer);
    pending?.abort();
    pending = null;
    root?.remove();
    root = null;
    summary = null;
  }
  function panel(title) {
    const block = element('section',null,'workspace-panel glass-surface glass-surface--strong');
    block.append(element('h2',title));
    return block;
  }
  function row(container,title,detail,level) {
    const line = element('div',null,'monitor-row');
    line.append(element('span',title),element('span',detail,'monitor-value'));
    if (level) line.dataset.level = level;
    container.append(line);
  }
  let timer, root, pending, summary, generation = 0;
  async function api(path,signal,data) {
    const res = await session.fetch('/api/review/'+path, {signal,...(data ?
      {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)} : {})});
    if (res.status===401 || res.status===403) window.dispatchEvent(new Event('lab-session-ended'));
    if (!res.ok) throw Error();
    return res.json();
  }
  function devices(state) {
    const card=panel('Owner devices');
    row(card,'Device restriction',state.mode === 'enforced' ? 'Enforced' : 'Staged · not enforced');
    row(card,'Current device',state.current ? deviceName(state.current) : 'Unconfirmed');
    row(card,'Network check',state.network ? 'Signal available' : 'Unavailable');
    row(card,'Enrolled',state.devices.map(deviceName).join(', ') || 'None');
    if (state.mode==='enforced' && state.current) {
      for (const slot of state.devices.filter(slot=>slot!==state.current)) {
        const revoke=button('Revoke '+deviceName(slot));
        const feedback=element('p',null,'account-feedback');
        feedback.setAttribute('role','status');
        card.append(revoke,feedback);
        let challenge;
        revoke.onclick=async()=>{
          clearTimeout(timer);
          revoke.disabled=true;
          const signal=AbortSignal.timeout(120000);
          try {
            if (!challenge) {
              challenge=await api('devices/revoke',signal,{slot});
              revoke.textContent='Confirm with passkey';
              feedback.textContent='This ends all sessions on the other device. A replacement requires administrator approval.';
              return;
            }
            const credential=await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(challenge),signal});
            if (!card.isConnected) return;
            await api('devices/revoke',signal,{slot,challenge:challenge.challenge,credential:credential.toJSON()});
            refresh();
          } catch {
            feedback.textContent='Revocation not confirmed. Sign in again and check the device list.';
            revoke.hidden=true;
          } finally {
            revoke.disabled=false;
            if (card.isConnected) timer=setTimeout(refresh,120000);
          }
        };
      }
    }
    return card;
  }
  function activity(data) {
    const card=panel('Access activity');
    if (!data) {
      card.append(element('p','Activity summary unavailable.'));
      return card;
    }
    row(card,'Sources with 5+ sign-in denials · 15 min',data.repeatedSignInSources);
    card.append(element('h3','Last 24 hours'));
    row(card,'Failed owner confirmations',data.failedOwnerConfirmations);
    row(card,'Permission changes',data.permissionChanges);
    row(card,'Rate limit samples',data.rateLimitSamples);
    row(card,'Service failure samples',data.serviceFailureSamples);
    row(card,'Last cleanup',(data.cleanupStatus==='stale' ? 'Overdue · ' : '')+time(data.lastCleanup));
    card.append(element('p','Recorded activity as of '+time(data.asOf)+'. Samples group events by minute and route.'));
    return card;
  }
  function render({asOf,lab,home},state) {
    const card=panel('Lab alerts');
    const update=button('Refresh');
    update.onclick=()=>{ summary=null; refresh(); };
    const labels={healthy:'Accepted by provider',stale:'Check overdue',unknown:'Awaiting first alert',
      failed:'Delivery failed',unconfigured:'Not configured',recovered:'Delivery restored'};
    row(card,'Critical email',labels[lab.delivery] || 'Unknown');
    row(card,'Delivery check',time(lab.lastCheck));
    const active=element('h3','Open alerts');
    card.append(active);
    if (!lab.alerts.length) card.append(element('p','No active alerts in the recorded events.'));
    for (const alert of lab.alerts) row(card,name(alert.event),name(alert.severity)+' · '+alert.count+' · '+time(alert.at),alert.severity);
    for (const alert of lab.recovered) row(card,name(alert.event),'Resolved · '+time(alert.at));
    const footer=element('div',null,'monitor-row');
    footer.append(element('span','Updated '+time(asOf)),update);
    card.append(footer);
    const soc=panel('Home SOC');
    const example=home.source==='synthetic';
    soc.append(element('p',example ? 'Synthetic example · No home system connected' : 'Read-only · '+name(home.health.status),'monitor-source'));
    row(soc,example ? 'Sample time' : 'Last sync',time(home.health.lastSync));
    if (home.health.gap || home.health.more) soc.append(element('p','Coverage is incomplete. Some records are missing or pending.'));
    if (home.hosts.length) {
      soc.append(element('h3','Sensors'));
      for (const host of home.hosts) row(soc,host.name,name(host.status)+' · '+time(host.lastSeen));
    }
    if (home.alerts.length) {
      soc.append(element('h3',example ? 'Sample alerts' : 'Recent alerts'));
      for (const alert of home.alerts) row(soc,name(alert.event),name(alert.severity)+' · '+time(alert.at),alert.severity);
    }
    const records=element('details');
    records.append(element('summary','Event details ('+home.events.length+')'));
    for (const event of home.events) {
      const item=element('article');
      item.append(element('h4',name(event.event)+' · '+time(event.at)));
      row(item,name(event.route),name(event.outcome)+' · '+name(event.severity));
      if (event.ip) row(item,'Source',[event.ip,event.country].filter(Boolean).join(' · '));
      if (event.revision) row(item,'Policy',event.revision);
      records.append(item);
    }
    records.open = Boolean(root.querySelector('details[open]'));
    soc.append(records);
    const focused=root.contains(document.activeElement) ? document.activeElement.tagName : '';
    root.replaceChildren(card,soc,devices(state),activity(summary));
    if (focused==='SUMMARY') records.firstElementChild.focus({preventScroll:true});
    else if (focused==='BUTTON') update.focus({preventScroll:true});
  }
  async function refresh() {
    if (!root || pending || document.hidden) return;
    const turn=++generation;
    clearTimeout(timer);
    const controller=new AbortController();
    pending=controller;
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(10000)]);
    try {
      // Count a full day of events less often than we check the current session.
      const cached=summary && Date.now()-summary.loaded<300000;
      const [snapshot,state,values]=await Promise.all([
        api('monitor',signal),api('device-check',signal),
        cached ? summary : api('security-summary',signal).catch(()=>null)
      ]);
      if (turn===generation && !document.hidden) {
        if (!cached) summary=values && {...values,loaded:Date.now()};
        render(snapshot,state);
      }
    } catch {
      if (turn===generation) root.replaceChildren(element('p','Monitoring unavailable. Retrying automatically.','account-feedback'));
    } finally {
      if (turn===generation) {
        pending=null;
        timer=setTimeout(refresh,30000);
      }
    }
  }
  function start() {
    const link=document.querySelector('#lab-main a[href="/review"]');
    if (root || !link || document.hidden) return;
    root=element('div',null,'monitor-grid');
    link.closest('.workspace-panel').after(root);
    refresh();
  }
  window.addEventListener('lab-private-ready', start);
  window.addEventListener('lab-private-verified', start);
  window.addEventListener('lab-private-suspended', clear);
  window.addEventListener('offline',clear);
  document.addEventListener('visibilitychange',()=>{ if (document.hidden) clear(); });
})();
