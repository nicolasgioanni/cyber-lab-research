import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const source=readFileSync(new URL('../site/assets/dashboard.js',import.meta.url),'utf8');
const now=1800000000;
class Node {
  constructor(tag) { this.tag=tag; this.children=[]; this.dataset={}; this.classList={add(){}}; }
  append(...children) { this.children.push(...children); }
  setAttribute() {}
  set textContent(value) { this.text=String(value); this.children=[]; }
  get textContent() { return (this.text || '')+this.children.map(child=>child.textContent).join(' '); }
}
function dashboard() {
  const events={};
  let requests=0;
  const window={labBrowserSession:{fetch(){ requests++; throw Error('unexpected request'); }},
    addEventListener(name,fn){ events[name]=fn; }};
  const document={hidden:false,createElement:tag=>new Node(tag),querySelector:()=>null,addEventListener(){}};
  const FixedDate=class extends Date { static now() { return now*1000; } };
  const script=source.replace("  window.addEventListener('lab-private-ready', start);",
    "  window.testPortfolio=portfolioStatus;\n  window.addEventListener('lab-private-ready', start);");
  runInNewContext(script,{window,document,location:{pathname:'/dashboard'},Date:FixedDate,clearTimeout,AbortController});
  return {render:window.testPortfolio,events,get requests(){ return requests; }};
}
const links=node=>[...(node.tag==='a' ? [node] : []),...node.children.flatMap(links)];

test('portfolio health shows separate current results and fixed run links',()=>{
  const card=dashboard().render({public:{runId:123,at:now-20,status:'pass',passed:9,failed:0,unavailable:0},
    postmark:{runId:456,at:now-30,status:'review',policy:'none',cleanWeeks:2}});
  assert.match(card.textContent,/Site checks.*Passed.*9 passed · 0 failed · 0 unavailable.*Current/s);
  assert.match(card.textContent,/DMARC reporting.*Review.*2 \/ 2.*None.*Current/s);
  assert.deepEqual(links(card).map(link=>link.href),[
    'https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/123',
    'https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/456']);
});

test('missing and stale reports remain distinct from current data',()=>{
  const render=dashboard().render;
  assert.match(render(null).textContent,/Site checks.*Unknown.*DMARC reporting.*Unknown/s);
  const card=render({public:{at:now-36*3600-1,status:'fail'},postmark:{at:now-8*86400-1,status:'insufficient'}});
  assert.match(card.textContent,/Hold · stale.*Stale.*Hold · stale.*Stale/s);
  assert.doesNotMatch(card.textContent,/Failed|insufficient data/);
  const oldGood=render({public:{at:now-36*3600-1,status:'pass'},postmark:{at:now-8*86400-1,status:'review'}});
  assert.doesNotMatch(oldGood.textContent,/Passed|Review/);
  const boundary=render({public:{at:now-36*3600,status:'pending'},postmark:{at:now-8*86400,status:'investigate'}});
  assert.match(boundary.textContent,/Pending.*Current.*Investigate.*Current/s);
});

test('untrusted fields cannot produce markup, links or trusted labels',()=>{
  const card=dashboard().render({public:{runId:'123/../../evil',at:999999999999999,status:'<img>',passed:'<img>'},
    postmark:{runId:-1,at:now+1,status:{toString:'bad'},policy:'__proto__',cleanWeeks:-1}});
  assert.doesNotMatch(card.textContent,/<img>|__proto__/);
  assert.match(card.textContent,/Hold · no current report.*Unavailable.*DMARC reporting.*Hold · no current report/s);
  assert.equal(links(card).length,0);
});

test('private events do not start monitoring without the owner review link',()=>{
  const ui=dashboard();
  ui.events['lab-private-ready']();
  ui.events['lab-private-verified']();
  assert.equal(ui.requests,0);
});
