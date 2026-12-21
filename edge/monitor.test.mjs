import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {randomBytes,createHash} from 'node:crypto';
import {Database} from './local-db.mjs';
import retention from './retention.mjs';

const origin = 'https://lab.nicolasmgioanni.dev';
const source = file => readFileSync(new URL(file, import.meta.url),'utf8');
const module = `
  const ORIGIN='${origin}', text=new TextEncoder();
  async function digest(data) { return Buffer.from(await crypto.subtle.digest("SHA-256",data)).toString("hex"); }
  function response(body,status,headers={}) {return new Response(body,{status,headers});}
  ${source('monitor.mjs')}
  export {labAlerts,labFeed};`;
const {labAlerts,labFeed} = await import('data:text/javascript;base64,'+Buffer.from(module).toString('base64'));

function fixture() {
  const db=new Database(), sql=db.engine;
  for (const file of ['account-schema.sql','schema.sql','monitor-schema.sql']) sql.exec(source(file));
  const token = randomBytes(32).toString('hex');
  const hash = createHash('sha256').update(token).digest('hex');
  const env = {LAB_EVENTS:db,LAB_SOC_FEED:'live',LAB_SOC_TOKEN_SHA256:hash};
  const grant = () => sql.prepare('INSERT INTO monitor_collector VALUES (1,?,unixepoch()+3600)').run(hash);
  const feed = (after=0,options={}) => labFeed(new Request((options.origin||origin)+'/api/soc/events?after='+after,{
    method:options.method, headers:{Authorization:'Bearer '+token,...options.headers}}),env);
  return {sql,env,grant,feed};
}
const addLogin = "INSERT INTO access_events(at,event,path,ip,country,user_agent) VALUES (unixepoch(),'signed_in','/api/accounts/login/verify','192.0.2.4','US','Synthetic Browser')";
test('feed requires explicit enablement, independent matching grant and sole server credential', async () => {
  const {sql,env,grant,feed}=fixture();
  sql.exec(addLogin);
  assert.equal((await feed()).status,403);
  grant();
  env.LAB_SOC_FEED='disabled';
  assert.equal((await feed()).status,403);
  env.LAB_SOC_FEED='live';
  assert.equal((await feed(0,{headers:{Authorization:'Bearer '+randomBytes(32).toString('hex')}})).status,403);
  for (const options of [{method:'POST'},{method:'HEAD'},{origin:'https://test.pages.dev'},
    {headers:{Origin:origin}},{headers:{Cookie:'session=value'}},{headers:{Authorization:''}}])
    assert.equal((await feed(0,options)).status,403);
  for (const cursor of ['01','1&after=0','-1','1.0','1.2','9007199254740992','0&token=x'])
    assert.equal((await feed(cursor)).status,403);
  assert.deepEqual(await (await feed()).json(),{events:[],next:0,more:false,gap:false});
  assert.equal((await feed(999)).status,409);
  sql.exec('UPDATE monitor_collector SET expires_at=unixepoch()');
  assert.equal((await feed()).status,403);
  await retention.scheduled({},env);
  assert.equal(sql.prepare('SELECT count(*) n FROM monitor_collector').get().n,0);
  grant();
  sql.exec('DELETE FROM monitor_collector');
  assert.equal((await feed()).status,403);
});
test('feed returns only approved fields, full IPs for details, no IPs for minute samples', async () => {
  const {sql,grant,feed}=fixture();
  grant();
  sql.exec(addLogin+`;
    INSERT INTO access_events(at,event,path,ip,policy_revision) VALUES
      (unixepoch(),'accepted','/access/accept','2001:db8::a','0123456789abcdef'),
      (unixepoch(),'owner_role_changed','/owner-role',NULL,NULL),
      (unixepoch(),'secret event','/do-not-share','bad','bad');
    INSERT INTO security_samples VALUES(unixepoch(),'provider_unavailable','register');`);
  const result = await (await feed()).json();
  assert.deepEqual([result.next,result.gap,result.more],[5,false,false]);
  const [login,accepted,owner,unknown,sample] = result.events;
  assert.deepEqual(login,{id:1,at:login.at,event:'signed_in',route:'login',outcome:'allowed',severity:'info',ip:'192.0.2.4',country:'US',revision:null});
  assert.equal(accepted.ip,'2001:db8::a');
  assert.equal(accepted.revision,'0123456789abcdef');
  assert.deepEqual([owner.route,owner.event,owner.severity],['owner','owner_role_changed','critical']);
  assert.deepEqual([unknown.event,unknown.route,unknown.ip,unknown.revision],['unknown','site',null,null]);
  assert.deepEqual([sample.outcome,sample.ip,sample.country,sample.route],['sampled',null,null,'signup']);
  assert.doesNotMatch(JSON.stringify(result),/Synthetic Browser|secret event|do-not-share/);
});
test('feed paginates and flags gaps even after all source rows age out', async () => {
  const {sql,env,grant,feed}=fixture();
  grant();
  for (let i=0;i<102;i++) sql.exec(addLogin);
  let page = await (await feed()).json();
  assert.deepEqual([page.next,page.more,page.events.length,page.gap],[100,true,100,false]);
  sql.exec("DELETE FROM access_events WHERE id=101");
  page = await (await feed(100)).json();
  assert.deepEqual([page.next,page.more,page.events.length,page.gap],[102,false,1,true]);
  sql.exec("UPDATE access_events SET at=unixepoch()-604800");
  assert.deepEqual(await (await feed(100)).json(),{events:[],next:102,gap:true,more:false});
  await retention.scheduled({},env);
  assert.equal(sql.prepare('SELECT count(*) n FROM monitor_stream').get().n,0);
  assert.deepEqual(await (await feed(100)).json(),{events:[],next:102,gap:true,more:false});
  sql.exec(addLogin);
  page = await (await feed(102)).json();
  assert.deepEqual([page.next,page.more,page.events.length,page.gap],[103,false,1,false]);
});
test('dashboard groups security conditions and distinguishes sampled minutes from request totals', async () => {
  const {sql,env}=fixture();
  assert.equal((await labAlerts(env)).delivery,'unconfigured');
  sql.exec("INSERT INTO retention_health VALUES(1,unixepoch()-7200)");
  for (let i=0;i<5;i++) sql.exec(addLogin.replace('signed_in','login_denied'));
  for (let i=0;i<3;i++) sql.exec(addLogin.replace('signed_in','owner_confirmation_failed'));
  sql.exec(`INSERT INTO security_samples VALUES(unixepoch(),'provider_unavailable','admission'),
    (unixepoch(),'service_unavailable','login'),(unixepoch()-60,'service_unavailable','signup');
    INSERT INTO monitor_delivery VALUES(1,unixepoch(),1,NULL,NULL);`);
  let summary=await labAlerts(env);
  assert.equal(summary.delivery,'unknown');
  assert.deepEqual(summary.alerts.map(a=>a.event).sort(),['cleanup_stale','repeated_login_denials','repeated_owner_denials']);
  assert.equal(summary.alerts.find(a=>a.event==='repeated_login_denials').count,1);
  sql.exec(`INSERT INTO security_samples VALUES(unixepoch()-120,'provider_unavailable','login');
    INSERT INTO monitor_test VALUES(1,unixepoch());
    UPDATE monitor_delivery SET last_failure=unixepoch()-20`);
  summary=await labAlerts(env);
  assert.equal(summary.delivery,'failed');
  assert.equal(summary.alerts.find(a=>a.event==='verification_outage').count,3);
  assert.ok(summary.alerts.some(a=>a.event==='delivery_test'));
  assert.doesNotMatch(JSON.stringify(summary),/192\.0|Synthetic Browser/);
  sql.exec('UPDATE monitor_delivery SET last_sent=unixepoch()');
  assert.equal((await labAlerts(env)).delivery,'recovered');
  sql.exec('UPDATE monitor_delivery SET checked_at=unixepoch()-901');
  assert.equal((await labAlerts(env)).delivery,'stale');
  sql.exec('UPDATE monitor_test SET requested_at=unixepoch()-900');
  await retention.scheduled({},env);
  assert.equal(sql.prepare('SELECT count(*) n FROM monitor_test').get().n,0);
  assert.equal((await labAlerts(env)).alerts.some(a=>a.event==='cleanup_stale'),false);
});
