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
  const time = value => value ? new Date(value*1000).toISOString().slice(0,19).replace('T',' ')+' UTC' : 'No report';
  const clock = value => time(value).slice(11,16);
  const name = value => value.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
  const deviceName = slot => slot === 'mac' ? 'Mac' : 'iPhone';
  const sections = ['Overview','Alerts','Access','Devices','Home SOC'];
  const delivery = {healthy:'Accepted by provider',stale:'Check overdue',unknown:'Awaiting first alert',
    failed:'Delivery failed',unconfigured:'Not configured',recovered:'Delivery restored'};
  let view, timer, pending, revocation;
  function clear() {
    clearTimeout(timer);
    pending?.abort();
    pending = null;
    revocation?.abort();
    revocation = null;
    view?.root.remove();
    view = null;
  }

  function button(text,cls,action) {
    const b = element('button',text,cls);
    b.type = 'button';
    b.onclick = action;
    return b;
  }
  function panel(title,tab) {
    const card = element('section',null,'monitor-card glass-surface');
    const heading = element('h2');
    if (tab) {
      const open = button(title,'monitor-jump hover-base-1 hover-base-1--compact',()=>select(tab));
      const arrow = element('span','→','glass-link__arrow');
      arrow.setAttribute('aria-hidden','true');
      open.append(arrow);
      open.dataset.focus = tab;
      heading.append(open);
    } else heading.textContent = title;
    card.append(heading);
    return card;
  }
  function row(container,title,detail,level) {
    const line = element('div',null,'monitor-row');
    line.append(element('span',title),element('span',detail,'monitor-value'));
    if (level) line.dataset.level = level;
    container.append(line);
  }
  function disclosure(key,label) {
    const details = element('details');
    details.id = key;
    const toggle = element('summary',label);
    toggle.dataset.focus = key;
    details.append(toggle);
    return details;
  }
  async function api(path,signal,data) {
    const res = await session.fetch('/api/review/'+path, {signal,...(data ?
      {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)} : {})});
    if (res.status===401 || res.status===403) window.dispatchEvent(new Event('lab-session-ended'));
    if (!res.ok) throw Error();
    return res.json();
  }

  function devices(state,compact=false) {
    const card=panel('Owner devices',compact && 'Devices');
    row(card,'Device restriction',state.mode === 'enforced' ? 'Enforced' : 'Staged · not enforced');
    row(card,'Current device',state.current ? deviceName(state.current) : 'Unconfirmed');
    if (!compact) row(card,'Network check',state.network ? 'Signal available' : 'Unavailable');
    row(card,'Enrolled',state.devices.map(deviceName).join(', ') || 'None');
    if (!compact && state.mode==='enforced' && state.current) {
      for (const slot of state.devices.filter(slot=>slot!==state.current)) {
        const revoke=button('Revoke '+deviceName(slot),'monitor-button glass-button glass-button--secondary hover-base-1');
        revoke.dataset.focus=slot;
        const feedback=element('p',null,'account-feedback');
        feedback.setAttribute('role','status');
        card.append(revoke,feedback);
        let challenge;
        revoke.onclick=async()=>{
          revoke.disabled=true;
          const signal=AbortSignal.any([revocation.signal,AbortSignal.timeout(120000)]);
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
            if (card.isConnected) {
              revoke.hidden=true;
              feedback.textContent='Access revoked. Updating the device list.';
              refresh(true);
            }
          } catch {
            feedback.textContent='Revocation not confirmed. Sign in again and check the device list.';
            revoke.hidden=true;
          } finally {
            revoke.disabled=false;
          }
        };
      }
    }
    return card;
  }

  function activity(data,compact=false) {
    const card=panel('Access activity',compact && 'Access');
    if (!data) {
      card.append(element('p','Activity summary unavailable.'));
      return card;
    }
    row(card,'Sources with 5+ sign-in denials · 15 min',data.repeatedSignInSources,data.repeatedSignInSources ? 'critical' : '');
    card.append(element('h3','Last 24 hours'));
    row(card,'Failed owner confirmations',data.failedOwnerConfirmations);
    row(card,'Permission changes',data.permissionChanges);
    row(card,'Rate limit samples',data.rateLimitSamples);
    row(card,'Service failure samples',data.serviceFailureSamples);
    row(card,'Review queue reads',data.queueReads);
    if (!compact) row(card,'Last cleanup',(data.cleanupStatus==='stale' ? 'Overdue · ' : '')+time(data.lastCleanup));
    card.append(element('p','Recorded activity as of '+time(data.asOf)+'. Samples group events by minute and route.','monitor-note'));
    return card;
  }

  // A relative SVG scale keeps all 24 hourly intervals visible on a phone.
  // The matching table exposes every exact interval and count without hover.
  function graph(data) {
    const figure=element('figure',null,'monitor-card monitor-chart glass-surface');
    const title='Recorded sign-in denials';
    figure.setAttribute('aria-label',title);
    const caption=element('figcaption');
    caption.append(element('h2',title),element('span','24 hours · UTC','glass-chip'));
    figure.append(caption);
    const hours=data?.hourlyDenials;
    if (!Array.isArray(hours) || hours.length!==24 || !hours.every((h,i)=>
      h?.start===data.asOf-(24-i)*3600 && Number.isSafeInteger(h.count) && h.count>=0 && typeof h.partial==='boolean')) {
      figure.append(element('p','Hourly activity unavailable.'));
      return figure;
    }
    const total=hours.reduce((n,h)=>n+h.count,0);
    const peak=Math.max(1,...hours.map(h=>h.count));
    const partial=hours.some(h=>h.partial);
    const metric=element('div',null,'monitor-metric');
    metric.append(element('strong',total.toLocaleString()),element('span','recorded'));
    if (partial) metric.append(element('span','Partial coverage','monitor-warning'));
    const plot=element('div',null,'monitor-plot');
    const svg=(tag,attrs)=>{
      const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for (const key in attrs) node.setAttribute(key,attrs[key]);
      return node;
    };
    const bars=svg('svg',{viewBox:'0 0 240 100',preserveAspectRatio:'none','aria-hidden':'true'});
    const stripe=svg('pattern',{id:'partial-hour',width:3,height:6,patternUnits:'userSpaceOnUse'});
    stripe.append(svg('path',{d:'M-1 2L1 -2M0 6L3 0M2 8L4 4',class:'monitor-stripe'}));
    bars.append(stripe);
    const values=disclosure('hourly-values','Hourly values');
    const table=element('table');
    const header=table.createTHead().insertRow();
    for (const label of ['Hour ending (UTC)','Recorded','Coverage']) header.append(element('th',label));
    const body=table.createTBody();
    const ticks=element('div',null,'monitor-ticks');
    hours.forEach(({start,count,partial},i)=>{
      if (i%6===0) ticks.append(element('span',clock(start)));
      const size=count/peak*100;
      const bar=svg('rect',{x:i*10+1,y:100-size,width:8,height:size,rx:.65});
      if (partial) {
        bar.setAttribute('fill','url(#partial-hour)');
        // A separate marker leaves a zero-height bar at zero.
        bars.append(svg('rect',{x:i*10+1,y:101,width:8,height:2,class:'monitor-gap'}));
      }
      bars.append(bar);
      const entry=body.insertRow();
      entry.insertCell().textContent=time(start+3600).slice(5,19);
      entry.insertCell().textContent=count.toLocaleString();
      entry.insertCell().textContent=partial ? 'Partial' : 'Recorded';
      if (partial) entry.className='monitor-warning';
    });
    ticks.append(element('span',clock(data.asOf)));
    plot.append(element('span',peak.toLocaleString()),element('span','0'),bars);
    values.append(element('p','Each row covers the hour ending at the time shown. A partial hour may be missing records.'),table);
    figure.append(metric,plot,ticks);
    if (partial) figure.append(element('p','Striped bars and underlines mark incomplete hours.','monitor-warning monitor-note'));
    figure.append(values);
    return figure;
  }

  function reportGap(data) {
    const now=Math.floor(Date.now()/1000);
    const fresh=(at,age)=>Number.isSafeInteger(at) && at>0 && at<=now && now-at<=age;
    return fresh(data?.asOf,2700) && fresh(data?.collected,86400) ? data.gap : 'unavailable';
  }
  const mailDomains=[['root','Root'],['lab','lab'],['notify','notify.lab']];
  const dailyProblems={none:null,failure:'Delivery failed',unconfirmed:'Delivery unconfirmed',
    missed:'Scheduled test missed',unavailable:'Monitor unavailable'};
  function dailyChecks(data) {
    const now=Math.floor(Date.now()/1000);
    if (data?.version!==1 || typeof data.enabled!=='boolean' || !Number.isSafeInteger(data.asOf) ||
        data.asOf<=0 || data.asOf>now) return {error:'Daily test status unavailable.'};
    if (now-data.asOf>2700) return {error:'Daily test status is stale.'};
    const stamp=(at,latest=now)=>Number.isSafeInteger(at) && at>0 && at<=latest ? time(at) : 'Unavailable';
    const label=(labels,value,fallback='Unavailable')=>typeof value==='string' && Object.hasOwn(labels,value) ? labels[value] : fallback;
    const entries=mailDomains.map(([key,title])=>{
      const entry=data[key] || {};
      return {title,
        delivery:label({none:'No test yet',submitted:'Submitted',delivered:'Delivered',
          unconfirmed:'Unconfirmed',failed:'Failed'},entry.delivery),
        level:entry.delivery==='failed' ? 'critical' : entry.delivery==='unconfirmed' ? 'warning' : '',
        at:entry.at===null && entry.delivery==='none' ? 'No test yet' : stamp(entry.at),
        next:data.enabled ? stamp(entry.next,now+2*86400) : 'Paused',
        gap:label({none:'No window yet',waiting:'Awaiting report',covered:'Covered',
          overdue:'Overdue',unavailable:'Unavailable'},entry.gap),
        overdue:entry.gap==='overdue',
        deadline:['waiting','overdue'].includes(entry.gap) ? stamp(entry.due,now+2*86400) : null,
        alert:entry.alertAt===null ? 'None recorded' : stamp(entry.alertAt),
        issue:label(dailyProblems,entry.problem,null)};
    });
    return {entries,enabled:data.enabled,asOf:stamp(data.asOf)};
  }
  function alerts(lab,compact=false,coverage,daily) {
    const card=panel('Lab alerts',compact && 'Alerts');
    const warnings=[];
    if (reportGap(coverage)==='overdue')
      warnings.push(['DMARC coverage overdue','No report covering a confirmed delivery after 48 hours.']);
    for (const entry of dailyChecks(daily).entries || []) {
      if (entry.issue) warnings.push([entry.title+' · '+entry.issue,'Daily Gmail test']);
      if (entry.overdue)
        warnings.push([entry.title+' · DMARC coverage overdue','Oldest deadline · '+entry.deadline]);
    }
    const open=lab.alerts.length+warnings.length;
    if (compact) {
      const top=lab.alerts[0];
      card.classList.add('monitor-banner');
      card.dataset.level=top?.severity || (warnings.length ? 'warning' : 'quiet');
      if (open) {
        card.append(element('span',name(card.dataset.level),'monitor-severity'),
          element('strong',top ? name(top.event) : warnings[0][0]),element('span',open+' open','monitor-meta'));
      } else card.append(element('span','No active alerts in the recorded events.'));
      return card;
    }
    card.append(element('h3','Open alerts'));
    if (!open) card.append(element('p','No active alerts in the recorded events.'));
    for (const alert of lab.alerts) row(card,name(alert.event),name(alert.severity)+' · '+alert.count+' · '+time(alert.at),alert.severity);
    for (const [title,detail] of warnings) row(card,title,detail,'warning');
    card.append(element('h3','Resolved in the last 24 hours'));
    if (!lab.recovered.length) card.append(element('p','No recent resolutions.'));
    for (const alert of lab.recovered) row(card,name(alert.event),'Resolved · '+time(alert.at));
    return card;
  }
  function deliveryStatus(lab,summary) {
    const card=panel('Alert delivery');
    row(card,'Critical email',delivery[lab.delivery] || 'Unknown',
      lab.delivery==='failed' ? 'critical' : lab.delivery==='stale' ? 'warning' : '');
    row(card,'Delivery check',time(lab.lastCheck));
    if (summary) row(card,'Last cleanup',time(summary.lastCleanup),summary.cleanupStatus==='stale' ? 'warning' : '');
    return card;
  }
  function portfolioStatus(portfolio,quickRetryPending=false) {
    const card=panel('Portfolio health');
    card.classList.add('monitor-portfolio');
    const columns=element('div',null,'monitor-portfolio-columns');
    const knownCount=value=>Number.isSafeInteger(value) && value>=0;
    const count=value=>knownCount(value) ? value.toLocaleString() : 'Unavailable';
    const checkCount=value=>knownCount(value) ? count(value) : '—';
    const validTime=value=>Number.isSafeInteger(value) && value>0 && value<=Date.now()/1000 && value<=8640000000000;
    const freshness=(value,limit)=>!validTime(value) ? 'Unknown' : Date.now()/1000-value>limit ? 'Stale' : 'Current';
    const status=(value,labels)=>typeof value==='string' && Object.hasOwn(labels,value) ? labels[value] : 'Unknown';
    const runLink=(container,id,label,key)=>{
      if (!Number.isSafeInteger(id) || id<=0) return;
      const link=element('a',label,'monitor-portfolio-link');
      link.href='https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/'+id;
      link.dataset.focus=key;
      container.append(link);
    };
    const site=portfolio?.public;
    const siteFreshness=freshness(site?.at,36*3600);
    const siteColumn=element('section');
    siteColumn.append(element('h3','Site checks'));
    const issue=portfolio?.siteIssue;
    const reasons={limit:'GitHub rate limit',denied:'GitHub denied access',busy:'Refresh delayed',
      invalid:'Report failed validation',empty:'No eligible workflow run'};
    if (site===null && typeof issue==='string' && Object.hasOwn(reasons,issue)) {
      row(siteColumn,'Result',(quickRetryPending ? 'Retrying… ' : 'Hold · ')+reasons[issue],'warning');
      const retry=portfolio.siteRetryAt, now=Math.floor(Date.now()/1000);
      if (Number.isSafeInteger(retry) && retry>now && retry<=now+86400)
        row(siteColumn,'Retry after',time(retry));
      const previous=portfolio.lastSite;
      if (['limit','denied','busy'].includes(issue) && freshness(previous?.at,36*3600)==='Current' &&
          ['pass','fail','unavailable'].includes(previous.status) && Number.isSafeInteger(previous.runId) && previous.runId>0 &&
          [previous.passed,previous.failed,previous.unavailable].every(knownCount)) {
        row(siteColumn,'Last verified checks',count(previous.passed)+' succeeded · '+count(previous.failed)+' failed · '+count(previous.unavailable)+' unavailable');
        row(siteColumn,'Previous run',time(previous.at));
        runLink(siteColumn,previous.runId,'View previous site check run','portfolio-previous-run');
      }
    } else {
      row(siteColumn,'Result',siteFreshness==='Stale' ? 'Hold · stale' : siteFreshness==='Unknown' ? (quickRetryPending && site===null ? 'Retrying…' : 'Hold · no current report') :
        status(site?.status,{pass:'Passed',fail:'Failed',unavailable:'Unavailable',pending:'Pending'}),
        siteFreshness==='Current' && site?.status==='fail' ? 'critical' : '');
      row(siteColumn,'Checks',[site?.passed,site?.failed,site?.unavailable].some(knownCount) ?
        checkCount(site?.passed)+' passed · '+checkCount(site?.failed)+' failed · '+checkCount(site?.unavailable)+' unavailable' : 'Unavailable');
      row(siteColumn,'Freshness',siteFreshness);
      row(siteColumn,'Checked',validTime(site?.at) ? time(site.at) : 'Unknown');
      runLink(siteColumn,site?.runId,'View site check run','portfolio-site-run');
    }
    const mail=portfolio?.postmark;
    const mailFreshness=freshness(mail?.at,8*86400);
    const mailColumn=element('section');
    mailColumn.append(element('h3','DMARC reporting'));
    row(mailColumn,'Source','Cloudflare · Weekly');
    row(mailColumn,'Next step',mailFreshness==='Stale' ? 'Hold · stale' : mailFreshness==='Unknown' ? 'Hold · no current report' :
      status(mail?.status,{insufficient:'Hold · insufficient data',investigate:'Investigate',review:'Review'}),
      mailFreshness==='Current' && mail?.status==='investigate' ? 'critical' :
        mailFreshness==='Current' && mail?.status==='review' ? 'warning' : '');
    row(mailColumn,'Clean weeks',knownCount(mail?.cleanWeeks) ? count(mail.cleanWeeks)+' / 2' : 'Unavailable');
    row(mailColumn,'Policy',status(mail?.policy,{none:'None · monitor only',quarantine:'Quarantine',reject:'Reject'}));
    const date=at=>time(at).slice(0,10);
    row(mailColumn,'Period (UTC)',validTime(mail?.periodEnd) && mail.periodEnd>14*86400 ?
      date(mail.periodEnd-14*86400)+' – '+date(mail.periodEnd-86400) : 'Unavailable');
    row(mailColumn,'Freshness',mailFreshness);
    row(mailColumn,'Data collected',validTime(mail?.sourceAt) ? time(mail.sourceAt) : 'Unknown');
    row(mailColumn,'Reported',validTime(mail?.at) ? time(mail.at) : 'Unknown');
    columns.append(siteColumn,mailColumn);
    card.append(columns);
    mailCoverage(card,columns,portfolio?.coverage,portfolio?.reportingDns,mailFreshness==='Current' ? mail.status : null);
    dailyMailStatus(card,portfolio?.daily);
    return card;
  }
  function dailyMailStatus(card,data) {
    const daily=dailyChecks(data);
    card.append(element('h3','Daily Gmail tests'));
    if (daily.error) {
      card.append(element('p',daily.error,'monitor-warning'));
      return;
    }
    card.append(element('p',(daily.enabled ? 'Running' : 'Paused')+' · Updated '+daily.asOf,'monitor-meta'));
    const columns=element('div',null,'monitor-strip monitor-daily');
    for (const entry of daily.entries) {
      const section=element('section');
      section.append(element('h4',entry.title));
      row(section,'Delivery',entry.delivery,entry.level);
      row(section,'Last test',entry.at);
      row(section,'Next test',entry.next);
      row(section,'DMARC · 48h',entry.gap,entry.overdue ? 'warning' : '');
      if (entry.deadline) row(section,'Oldest deadline',entry.deadline);
      if (entry.issue) row(section,'Open issue',entry.issue,'warning');
      row(section,'Last alert',entry.alert);
      columns.append(section);
    }
    card.append(columns,element('p','Submitted means Cloudflare accepted the test. Delivered means Gmail accepted it. We check each test for a matching aggregate reporting period within 48 hours. An open issue can relate to an earlier test.','monitor-note'));
  }
  function mailCoverage(card,columns,data,dns,weeklyStatus) {
    const now=Math.floor(Date.now()/1000);
    const valid=t=>Number.isSafeInteger(t) && t>0 && t<=now;
    const format=t=>valid(t) ? time(t) : 'Unavailable';
    const count=n=>Number.isSafeInteger(n) && n>=0 ? n.toLocaleString() : 'Unavailable';
    const label=(labels,key)=>typeof key==='string' && Object.hasOwn(labels,key) ? labels[key] : 'Unavailable';
    if (!valid(data?.asOf) || now-data.asOf>2700) {
      card.append(element('p','Live mail coverage unavailable.','monitor-warning'));
      return;
    }
    const source=element('section'),delivery=element('section');
    source.append(element('h3','Postmark coverage'));
    const stale=valid(data.collected) && now-data.collected>86400;
    const current=valid(data.collected) && !stale;
    let state='Unavailable', level='warning';
    if (stale) state='Collection stale';
    else if (current && data.issues>0) { state='Check authentication'; level='critical'; }
    else if (current && data.reports===0) state='No reports yet';
    else if (current && data.unknown>0) state='Unclassified reports';
    else if (current && data.reports>0 && data.issues===0 && data.unknown===0) {
      if (weeklyStatus==='insufficient' && data.eligibleWeeks===2) state='Weekly coverage incomplete';
      else { state='Receiving reports'; level=''; }
    }
    row(source,'Collection',state,level);
    row(source,'History',!current || !Number.isSafeInteger(data.eligibleWeeks) ? 'Unavailable' :
      data.eligibleWeeks===2 ? 'Two full weeks' : 'Building · '+data.eligibleWeeks+' / 2 full weeks');
    row(source,'Tracking since',format(data.since));
    row(source,'Last collection',format(data.collected));
    row(source,'Retained reports',current ? count(data.reports) : 'Unavailable');
    if (current && (data.issues || data.unknown))
      row(source,'Reports to check',count(data.issues)+' flagged · '+count(data.unknown)+' unclassified','warning');

    delivery.append(element('h3','External delivery'));
    row(delivery,'Gmail test',label({none:'No test yet',pending:'Pending',sent:'Sent',delivered:'Delivered',
      failed:'Failed'},data.external),data.external==='failed' ? 'critical' : '');
    row(delivery,'Last attempt',format(data.externalAt));
    const gap=reportGap(data);
    row(delivery,'Report window',label({no_traffic:'No confirmed delivery',waiting:'Awaiting reports',
      overdue:'Overdue · 48h or more',covered:'Covered'},gap),gap==='overdue' ? 'warning' : '');
    row(delivery,'Last gap alert',data.alertAt===null && data.external!=='unavailable' ? 'None recorded' : format(data.alertAt));
    delivery.append(element('p','After 48 hours, we check whether any report covers the time of a Gmail test or contact email delivery. Reports cannot identify individual messages.','monitor-note'));
    columns.append(source,delivery);

    card.append(element('h3','Other domains · Last 14 days'));
    const currentDns=valid(dns?.at) && now-dns.at<300;
    if (currentDns) card.append(element('p','Reporting DNS lookup at '+format(dns.at)+' with Cloudflare and Google.','monitor-note'));
    if (!data.inbox) {
      card.append(element('p','Domain counts unavailable.','monitor-warning'));
      return;
    }
    const table=element('table',null,'monitor-dmarc-counts');
    table.setAttribute('aria-label','Aggregate mail reports in the last 14 days');
    const header=element('tr');
    for (const title of ['Domain','Reports','Messages','Failures']) header.append(element('th',title));
    table.append(header);
    for (const [key,title] of mailDomains) {
      const item=data.inbox[key];
      const line=element('tr'), domain=element('th',title);
      domain.setAttribute('scope','row');
      const result=currentDns ? dns[key] : null;
      const verified=result===(key==='root' ? 'none' : 'reject');
      const policy=verified ? (result==='none' ? 'Monitor' : 'Reject')+' · Reporting on' :
        result==='mismatch' ? 'Check reporting DNS' : 'DNS unconfirmed';
      domain.append(element('small',policy,verified ? 'monitor-policy' : 'monitor-policy monitor-warning'));
      line.append(domain,element('td',count(item?.reports)),element('td',count(item?.messages)),
        element('td',count(item?.failures),item?.failures>0 ? 'monitor-warning' : ''));
      table.append(line);
    }
    card.append(table,element('p','DNS status covers the policy and reporting address. These counts reflect reports received here and do not affect the portfolio sender’s weekly score.','monitor-note'));
  }
  function emailSecurityStatus(data) {
    const card=panel('Email security');
    card.classList.add('monitor-email');
    card.append(element('p','Private guard · Read-only','monitor-source'));
    const now=Math.floor(Date.now()/1000);
    if (!data || !Number.isSafeInteger(data.asOf) || data.asOf<=0 || data.asOf>now || now-data.asOf>2700) {
      card.append(element('p','Status unavailable.','monitor-warning'));
      return card;
    }
    const labels={observing:'Observing',blocked:'Blocked',ready:'Ready for review',promoted:'Promoted',
      rolled_back:'Rolled back',locked:'Locked',error:'Error'};
    const display=(value,allowed)=>Object.hasOwn(allowed,value) ? allowed[value] : 'Unknown';
    const count=(value,max)=>Number.isSafeInteger(value) && value>=0 && value<=max ? String(value) : 'Unavailable';
    const fraction=(value,max)=>{ const result=count(value,max); return result==='Unavailable' ? result : result+' / '+max; };
    const columns=element('div',null,'monitor-email-columns');
    const posture=element('section'),evidence=element('section');
    posture.append(element('h3','Guard posture'));
    const critical=['locked','error','rolled_back'].includes(data.state) || data.failures>0;
    if (critical) card.append(element('p','Check email delivery and review recent incidents.','monitor-warning'));
    row(posture,'State',display(data.state,labels),critical ? 'critical' : data.state==='blocked' ? 'warning' : '');
    row(posture,'Armed',data.armed===true ? 'Yes' : data.armed===false ? 'No' : 'Unknown');
    row(posture,'Policy',display(data.policy,{none:'None · monitor only',quarantine:'Quarantine',reject:'Reject',unknown:'Unknown'}));
    row(posture,'SPF',display(data.spf,{pass:'Pass',fail:'Fail',unknown:'Unknown'}));
    row(posture,'DKIM',display(data.dkim,{pass:'Pass',fail:'Fail',unknown:'Unknown'}));
    evidence.append(element('h3','Review evidence'));
    row(evidence,'Clean weeks',fraction(data.cleanWeeks,2));
    row(evidence,'Verified paths',fraction(data.verifiedPaths,6));
    row(evidence,'Confirmed failures',count(data.failures,9999),data.failures>0 ? 'critical' : '');
    row(evidence,'Rollback ready',data.rollbackReady===true ? 'Yes' : data.rollbackReady===false ? 'No' : 'Unknown');
    row(evidence,'Next review',Number.isSafeInteger(data.nextReview) && data.nextReview>0 && data.nextReview<=8640000000000 ? time(data.nextReview) : 'Not scheduled');
    columns.append(posture,evidence); card.append(columns);
    card.append(element('p','Each week covers verification codes, visitor receipts and owner notifications. A review does not promise promotion.','monitor-note'));
    if (Array.isArray(data.incidents) && data.incidents.length) {
      const incidents=disclosure('email-incidents','Recent incidents ('+Math.min(data.incidents.length,5)+')');
      const kinds={auth_loss:'Authentication loss',delivery_failure:'Delivery failure',operator:'Operator action',rollback:'Rollback'};
      for (const incident of data.incidents.slice(0,5)) {
        if (incident && Number.isSafeInteger(incident.at) && incident.at>0 && incident.at<=now && Object.hasOwn(kinds,incident.kind))
          row(incidents,kinds[incident.kind],time(incident.at));
      }
      card.append(incidents);
    }
    card.append(element('p','Guard report as of '+time(data.asOf)+'.','monitor-note'));
    return card;
  }
  function homeStatus(home,compact=false) {
    const soc=panel('Home SOC',compact && 'Home SOC');
    const example=home.source==='synthetic';
    soc.append(element('p',example ? 'Synthetic example · No home system connected' : 'Read-only · '+name(home.health.status),'monitor-source'));
    row(soc,example ? 'Sample time' : 'Last sync',time(home.health.lastSync));
    if (home.health.gap || home.health.more) soc.append(element('p','Coverage is incomplete. Some records are missing or pending.','monitor-warning'));
    if (compact) return soc;
    if (home.hosts.length) {
      soc.append(element('h3','Sensors'));
      for (const host of home.hosts) row(soc,host.name,name(host.status)+' · '+time(host.lastSeen));
    }
    if (home.alerts.length) {
      soc.append(element('h3',example ? 'Sample alerts' : 'Recent alerts'));
      for (const alert of home.alerts) row(soc,name(alert.event),name(alert.severity)+' · '+time(alert.at),alert.severity);
    }
    const records=disclosure('home-events','Event details ('+home.events.length+')');
    for (const event of home.events) {
      const item=element('article');
      item.append(element('h4',name(event.event)+' · '+time(event.at)));
      row(item,name(event.route),name(event.outcome)+' · '+name(event.severity));
      if (event.ip) row(item,'Source',[event.ip,event.country].filter(Boolean).join(' · '));
      if (event.revision) row(item,'Policy',event.revision);
      records.append(item);
    }
    soc.append(records);
    return soc;
  }
  function render() {
    const {snapshot,state,summary,active,panels}=view;
    const target=panels.get(active);
    if (!snapshot) return;
    const {lab,home}=snapshot;
    const focus=target.contains(document.activeElement) && document.activeElement.dataset.focus;
    const open=new Set(Array.from(target.querySelectorAll('details[open]'),d=>d.id));
    // Polling must not replace a pending passkey confirmation. Cancel it if
    // the server reports a device change or the owner leaves this panel.
    if (active==='Devices' && revocation && view.deviceKey===JSON.stringify(state)) return;
    revocation?.abort();
    revocation=null;
    switch (active) {
      case 'Overview': {
        const bottom=element('div',null,'monitor-strip');
        bottom.append(deliveryStatus(lab,summary),devices(state,true),homeStatus(home,true));
        target.replaceChildren(alerts(lab,true,snapshot.portfolio?.coverage,snapshot.portfolio?.daily),portfolioStatus(snapshot.portfolio,view.quickRetryPending),emailSecurityStatus(snapshot.emailSecurity),graph(summary),activity(summary,true),bottom);
        break;
      }
      case 'Alerts': target.replaceChildren(alerts(lab,false,snapshot.portfolio?.coverage,snapshot.portfolio?.daily),deliveryStatus(lab,summary)); break;
      case 'Access': target.replaceChildren(graph(summary),activity(summary)); break;
      case 'Devices':
        revocation=new AbortController();
        view.deviceKey=JSON.stringify(state);
        target.replaceChildren(devices(state));
        break;
      case 'Home SOC': target.replaceChildren(homeStatus(home)); break;
    }
    for (const d of target.querySelectorAll('details')) d.open=open.has(d.id);
    if (focus) {
      const control=Array.from(target.querySelectorAll('[data-focus]')).find(n=>n.dataset.focus===focus);
      (control || view.tabs.get(active)).focus({preventScroll:true});
    }
  }
  function select(next) {
    const {tabs,panels,active}=view;
    if (active!==next) {
      panels.get(active).hidden=true;
      panels.get(active).replaceChildren();
      view.active=next;
      for (const [label,tab] of tabs) {
        tab.setAttribute('aria-selected',String(label===next));
        tab.dataset.selected=String(label===next);
        tab.tabIndex=label===next ? 0 : -1;
      }
      panels.get(next).hidden=false;
      if (view.snapshot) render();
      else panels.get(next).append(element('p',view.status));
    }
    tabs.get(next).focus();
  }
  async function refresh(manual=false) {
    if (!view || document.hidden || (pending && !manual)) return;
    clearTimeout(timer);
    pending?.abort();
    const controller=new AbortController();
    pending=controller;
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(10000)]);
    view.root.setAttribute('aria-busy','true');
    let quickRetry=false;
    try {
      const cached=!manual && view.summary && Date.now()-view.summary.loaded<300000;
      const [snapshot,state,values]=await Promise.all([
        api('monitor',signal),api('device-check',signal),
        cached ? view.summary : api('security-summary',signal).catch(()=>null)
      ]);
      if (controller===pending && !document.hidden) {
        if (!cached) view.summary=values && {...values,loaded:Date.now()};
        if (!view.portfolioChecked) {
          view.portfolioChecked=true;
          const portfolio=snapshot.portfolio;
          quickRetry=portfolio?.retryable===true && portfolio.public===null;
        }
        view.quickRetryPending=quickRetry;
        view.snapshot=snapshot;
        view.state=state;
        view.checked.textContent='Checked '+time(snapshot.asOf);
        render();
      }
    } catch {
      if (controller===pending) {
        revocation?.abort();
        revocation=null;
        view.snapshot=view.state=view.summary=null;
        view.checked.textContent='Check failed';
        view.status='Monitoring unavailable. Retrying automatically.';
        view.panels.get(view.active).replaceChildren(element('p',view.status,'monitor-warning'));
      }
    } finally {
      if (controller===pending) {
        pending=null;
        view.root.setAttribute('aria-busy','false');
        timer=setTimeout(refresh,quickRetry ? 4000 : 30000);
      }
    }
  }
  function start() {
    const link=document.querySelector('#lab-main a[href="/review"]');
    if (view || !link || document.hidden) return;
    const header=link.closest('.workspace-panel');
    if (!header.parentElement.classList.contains('owner-console')) {
      header.parentElement.classList.add('owner-console');
      const heading=header.querySelector('#workspace-title');
      const identity=element('div');
      heading.textContent='Security hygiene';
      heading.before(identity);
      identity.append(element('p','Owner dashboard  /  Hosted site','eyebrow'),heading);
      link.classList.remove('lab-title-link');
      link.classList.add('glass-link','hover-base-1','hover-base-1--compact');
    }
    const root=element('div',null,'monitor-grid');
    const toolbar=element('div',null,'monitor-toolbar');
    const nav=element('div',null,'monitor-tabs');
    nav.setAttribute('role','tablist');
    nav.setAttribute('aria-label','Security views');
    const checked=element('span','Checking…','monitor-meta');
    checked.setAttribute('role','status');
    const update=button('Refresh','glass-button glass-button--primary hover-base-1 hover-base-1--solid monitor-refresh',()=>refresh(true));
    const panels=new Map(), tabs=new Map();
    view={root,checked,tabs,panels,active:'Overview',status:'Loading security data…'};
    for (const [i,label] of sections.entries()) {
      const tab=button(label,'hover-base-1',()=>select(label));
      const area=element('div',null,'monitor-panel');
      tab.id='view-'+i;
      area.id='panel-'+i;
      tab.setAttribute('role','tab');
      tab.setAttribute('aria-controls',area.id);
      tab.setAttribute('aria-selected',String(i===0));
      tab.dataset.selected=String(i===0);
      tab.tabIndex=i===0 ? 0 : -1;
      tab.onkeydown=event=>{
        const keys={ArrowLeft:(i+sections.length-1)%sections.length,ArrowRight:(i+1)%sections.length,Home:0,End:sections.length-1};
        if (Object.hasOwn(keys,event.key)) {
          event.preventDefault();
          select(sections[keys[event.key]]);
        }
      };
      area.setAttribute('role','tabpanel');
      area.setAttribute('aria-labelledby',tab.id);
      area.tabIndex=0;
      area.hidden=i!==0;
      tabs.set(label,tab);
      panels.set(label,area);
      nav.append(tab);
    }
    panels.get(view.active).append(element('p',view.status));
    toolbar.append(nav,checked,update);
    root.append(toolbar,...panels.values());
    header.after(root);
    refresh();
  }
  window.addEventListener('lab-private-ready', start);
  window.addEventListener('lab-private-verified', start);
  window.addEventListener('lab-private-suspended', clear);
  window.addEventListener('offline',clear);
  document.addEventListener('visibilitychange',()=>{ if (document.hidden) clear(); });
})();
