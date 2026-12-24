// Run the shipped account-page script with a controllable browser clock and synthetic provider responses.
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const script = readFileSync(new URL('../site/assets/accounts.js', import.meta.url), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

class Control extends EventTarget {
  constructor(id, document) {
    super();
    this.id = id;
    this.document = document;
    this.disabled = this.hidden = this.checked = false;
    this.textContent = this.value = this.validationMessage = '';
    this.dataset = {};
    this.attributes = new Map();
    this.clientWidth = 350;
  }
  setCustomValidity(message) { this.validationMessage = message; }
  checkValidity() {
    if (this.id === 'request-terms') return this.checked;
    if (this.id === 'request-label') return !!this.value && !this.validationMessage;
    return true;
  }
  reportValidity() { if (!this.checkValidity()) this.focus(); return this.checkValidity(); }
  focus() { this.document.activeElement = this; }
  closest() { return null; }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  removeAttribute(name) { this.attributes.delete(name); }
}

export function accountPage({action = 'login', respond, prompt, now = Date.UTC(2026,11,11)} = {}) {
  const document = new EventTarget(), window = new EventTarget(), elements = new Map();
  document.hidden = false;
  document.hasFocus = () => !document.hidden;
  document.visibilityState = 'visible';
  document.documentElement = {dataset:{theme:'dark'}};
  document.body = {dataset:{sitekey:'test',policyRevision:'test'},hidden:false};
  const ids = ['account-form','account-submit','account-retry','account-status','account-widget','account-intro',
    'copy-request','request-id','copy-feedback','request-receipt','receipt-title',
    ...(action === 'register' ? ['request-fields','request-terms','request-label','request-label-hint','request-label-feedback'] : [])];
  for (const id of ids) elements.set(id, new Control(id,document));
  const get = id => elements.get(id) ?? null;
  document.getElementById = get;
  get('account-form').dataset.action = action;
  get('account-form').reset = () => {
    if (action !== 'register') return;
    get('request-label').value = '';
    get('request-terms').checked = false;
  };
  get('account-retry').hidden = true;
  get('account-retry').textContent = 'Restart browser check';
  get('request-receipt').hidden = true;
  get('account-submit').textContent = action === 'register' ? 'Create passkey' : 'Use passkey';

  const calls = [], ceremonies = [], timers = new Map();
  let tick = 0, timerId = 0, checks = 0, widget;
  class Clock extends Date { static now() { return now; } }
  function setTimer(fn, ms) { const id = ++timerId; timers.set(id,{at:now+ms,fn}); return id; }
  function advance(ms, {timers:runTimers = true} = {}) {
    const to = now + ms;
    if (runTimers) {
      for (;;) {
        const next = [...timers].sort((a,b) => a[1].at - b[1].at)[0];
        if (!next || next[1].at > to) break;
        timers.delete(next[0]);
        const at = Math.max(now,next[1].at);
        tick += at - now;
        now = at;
        next[1].fn();
      }
    }
    tick += to - now;
    now = to;
  }
  window.isSecureContext = true;
  window.turnstile = {
    render(_host,config) { widget = config; return ++checks; },
    remove() { widget = undefined; }
  };
  window.labBrowserSession = {entry:(path,options)=>{calls.push({path,payload:JSON.parse(options.body)});return respond(path,JSON.parse(options.body));},createLoginKey:async () => 'synthetic public key'};
  class PublicKeyCredential {
    static parseCreationOptionsFromJSON(options) { return options; }
    static parseRequestOptionsFromJSON(options) { return options; }
    toJSON() { return {}; }
  }
  window.PublicKeyCredential = PublicKeyCredential;
  const navigator = {credentials:{},userActivation:{isActive:false}};
  for (const [method,name] of [['get','login'],['create','register']]) {
    navigator.credentials[method] = async options => {
      ceremonies.push(name);
      return prompt ? prompt(options) : new PublicKeyCredential();
    };
  }
  const redirects = [];
  const location = {hash:'',reloads:0,replace(path) { redirects.push(path); },reload() { this.reloads++; }};
  runInNewContext(script, {window,document,location,navigator,PublicKeyCredential,AbortController,AbortSignal,
    Date:Clock, performance:{now:()=>tick}, DOMException, setTimeout:setTimer, clearTimeout:id=>timers.delete(id),
    async fetch(path,request) {
      const payload = JSON.parse(request.body);
      calls.push({path,payload});
      return respond(path,payload);
    }});
  return {get,window,document,calls,ceremonies,location,redirects,widgetChecks:()=>checks,now:()=>now,flush,advance,
    widget: () => widget,
    checkBrowser(value = 'synthetic token') { widget.callback(value); },
    inputLabel(value) {
      get('request-label').value = value;
      get('request-label').dispatchEvent(new Event('input'));
    },
    async submit(activated=false) {
      navigator.userActivation.isActive = activated;
      get('account-form').dispatchEvent(new Event('submit',{cancelable:true}));
      await flush();
      navigator.userActivation.isActive = false;
    },
    foreground() {
      document.hidden = false;
      document.visibilityState = 'visible';
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('focus'));
    },
    clickRetry() { get('account-retry').dispatchEvent(new Event('click')); }
  };
}
