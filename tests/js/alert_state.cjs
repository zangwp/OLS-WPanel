const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../../web/templates/alert.html'), 'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
const ok = data => ({success:true,data});
const defer = () => { let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject}; };
const data = () => ({smtp_host:'smtp.example.com',smtp_port:'587',smtp_encryption:'starttls',smtp_user:'admin@example.com',smtp_pass_configured:'true',admin_email:'admin@example.com',webhook_channel:'wecom',webhook_url_configured:'true',alert_cpu:'true',alert_memory:'true',alert_oom:'true',alert_disk:'true',alert_service:'true',alert_ssl:'true',alert_backup:'true',alert_remote_backup:'false',alert_cron_fail:'true',alert_website_expiry:'true',alert_system_update:'true',alert_panel_update:'true',alert_wp_fake_search_bot:'false',alert_wp_security_threshold:'10',alert_wp_security_window_hours:'24'});
function setup(api) {const toasts=[],events=[];const c={api,t:k=>k,showToast:(...a)=>toasts.push(a),window:{dispatchEvent:e=>events.push(e)},CustomEvent:function(type,o){this.type=type;this.detail=o.detail;}};vm.createContext(c);vm.runInContext(source,c);return {c,toasts,events};}

test('channel forms keep, replace and clear saved secrets without sharing their values', async () => {
 const writes = [];
 const {c, events} = setup(async (url, options) => {
   if (!options?.method) return ok(data());
   writes.push({url, body: structuredClone(options.body)});
   return ok({});
 });
 const smtp = c.smtpConfig(), hook = c.webhookConfig();
 await Promise.all([smtp.fetch(), hook.fetch()]);
 await smtp.save(); await hook.save(); await hook.test();
 assert.equal('smtp_pass' in writes[0].body, false);
 assert.equal('webhook_url' in writes[1].body, false);
 assert.deepEqual(writes[2], {url:'/alert/test-webhook', body:{channel:'wecom'}});
 smtp.cfg.smtp_pass = 'new-test-password'; hook.cfg.webhook_url = 'https://example.org/new-test';
 await smtp.save(); await hook.save();
 assert.equal(writes[3].body.smtp_pass, 'new-test-password');
 assert.equal(writes[4].body.webhook_url, 'https://example.org/new-test');
 assert.equal(smtp.cfg.smtp_pass, ''); assert.equal(hook.cfg.webhook_url, '');
 assert.equal(smtp.dirty(), false);
 smtp.clearPass = true; hook.clearURL = true;
 await smtp.save(); await hook.save(); await hook.test();
 assert.equal(writes[5].body.smtp_pass, ''); assert.equal(writes[6].body.webhook_url, '');
 assert.equal(writes.length, 7); assert.equal(smtp.passConfigured, false); assert.equal(hook.urlConfigured, false);
 for (const event of events) {
   assert.equal('smtp_pass' in event.detail, false);
   assert.equal('webhook_url' in event.detail, false);
 }
});

for(const factory of ['smtpConfig','webhookConfig','alertManager'])test(factory+' blocks writes after failed or incomplete loading and permits a fresh retry',async()=>{
 let fail=true,malformed=false,writes=0;const {c}=setup(async(url,opt)=>{if(opt?.method){writes++;return ok({});}if(url==='/alert/log')return ok([]);if(fail)throw Error('offline');return ok(malformed?{}:data());});const m=c[factory]();const load=()=>factory==='alertManager'?m.fetchAll():m.fetch();
 await load();assert.equal(m.loaded,false);assert.equal(m.loadError,'offline');await m.save();if(factory==='alertManager')await m.saveWPSecCfg();else await m.test();assert.equal(writes,0);
 fail=false;malformed=true;await load();assert.equal(m.loaded,false);assert.equal(m.loadError,'followup.invalid_config');await m.save();assert.equal(writes,0);
 malformed=false;await load();assert.equal(m.loaded,true);assert.equal(m.loadError,'');await m.save();assert.equal(writes,1);
});

test('initial channel and rule loading share one read without caching later refreshes',async()=>{
 const pending=defer();let reads=0;const {c}=setup(async url=>{if(url==='/alert/log')return ok([]);reads++;return reads===1?pending.promise:ok(data());});const a=c.smtpConfig(),b=c.webhookConfig(),m=c.alertManager();const loaders=[a.fetch(),b.fetch(),m.fetchAll()];assert.equal(reads,1);pending.resolve(ok(data()));await Promise.all(loaders);await a.fetch();assert.equal(reads,2);
});

test('first-time webhook configuration is allowed without optional unseeded webhook keys',async()=>{
 const d=data();delete d.webhook_channel;delete d.webhook_url_configured;const {c}=setup(async()=>ok(d));const m=c.webhookConfig();await m.fetch();assert.equal(m.loaded,true);assert.equal(m.cfg.webhook_channel,'wecom');assert.equal(m.cfg.webhook_url,'');assert.equal(m.urlConfigured,false);
});

test('SMTP saves one immutable snapshot, prevents duplicate writes and does not mark newer edits saved',async()=>{
 const pending=defer(),writes=[];const {c,events}=setup(async(url,opt)=>{if(opt?.method){writes.push(opt.body);return pending.promise;}return ok(data());});const m=c.smtpConfig();await m.fetch();m.cfg.smtp_host='submitted.example.com';const save=m.save();m.cfg.smtp_host='new-draft.example.com';await m.save();await m.test();await m.copyConfig();assert.equal(writes.length,1);assert.equal(writes[0].smtp_host,'submitted.example.com');pending.resolve(ok({}));await save;assert.equal(m.saving,false);assert.equal(m.dirty(),true);assert.equal(events[0].detail.smtp_host,'submitted.example.com');
});

test('SMTP test and export stay blocked for unsaved edits',async()=>{
 let writes=0;const {c}=setup(async(url,opt)=>{if(opt?.method)writes++;return ok(data());});const m=c.smtpConfig();await m.fetch();m.cfg.smtp_host='new.example.com';await m.test();await m.copyConfig();assert.equal(writes,0);
});

test('failed channel save retains the draft and never reports success',async()=>{
 let fail=true;const {c,toasts}=setup(async(url,opt)=>opt?.method? (fail?{success:false,message:'write failed'}:ok({})):ok(data()));const m=c.smtpConfig();await m.fetch();m.cfg.smtp_host='new.example.com';await m.save();assert.equal(m.operationError,'write failed');assert.equal(m.dirty(),true);assert.equal(toasts.some(t=>t[1]==='success'),false);fail=false;await m.save();assert.equal(m.operationError,'');assert.equal(m.dirty(),false);
});

test('rapid alert toggles serialize requests and converge on the latest complete draft',async()=>{
 const first=defer(),last=defer(),writes=[];const {c}=setup(async(url,opt)=>{writes.push(structuredClone(opt.body));return writes.length===1?first.promise:last.promise;});const m=c.alertManager();m.loaded=true;m.rules={alert_cpu:false,alert_memory:true};const saving=m.save();m.rules.alert_cpu=true;await m.save();m.rules.alert_memory=false;await m.save();assert.equal(writes.length,1);assert.equal(writes[0].alert_cpu,'false');first.resolve(ok({}));await new Promise(r=>setImmediate(r));assert.equal(writes.length,2);assert.deepEqual(writes[1],{alert_cpu:'true',alert_memory:'false'});last.resolve(ok({}));await saving;assert.equal(m.rulesSaving,false);assert.equal(m.rulesError,'');
});

test('failed queued rule save preserves new selections for explicit retry',async()=>{
 const first=defer();let calls=0;const {c}=setup(async()=>++calls===1?first.promise:ok({}));const m=c.alertManager();m.loaded=true;m.rules={alert_cpu:false};const saving=m.save();m.rules.alert_cpu=true;await m.save();first.reject(Error('offline'));await saving;assert.equal(m.rules.alert_cpu,true);assert.equal(m.rulesError,'offline');assert.equal(calls,1);await m.save();assert.equal(calls,2);assert.equal(m.rulesError,'');
});

test('numeric rules cannot write invalid thresholds and release their save lock on failure',async()=>{
 let calls=0;const {c}=setup(async()=>{calls++;throw Error('offline');});const m=c.alertManager();m.loaded=true;m.wpSecCfg.threshold=0;await m.saveWPSecCfg();assert.equal(calls,0);assert.equal(m.wpSecSaving,false);assert.equal(m.wpSecError,'followup.invalid_threshold');m.wpSecCfg.threshold=10;await m.saveWPSecCfg();assert.equal(calls,1);assert.equal(m.wpSecError,'offline');assert.equal(m.wpSecSaving,false);
});

test('logs distinguish failed loading from an empty successful result',async()=>{
 let fail=true;const {c}=setup(async()=>{if(fail)throw Error('log unavailable');return ok([]);});const m=c.alertManager();await m.fetchLog();assert.equal(m.logsLoaded,false);assert.equal(m.logsError,'log unavailable');fail=false;await m.fetchLog();assert.equal(m.logsLoaded,true);assert.equal(m.logsError,'');assert.equal(m.logsLoading,false);
});


test('the rule count includes existing boolean rules without serializing numeric security settings',async()=>{
 const d={...data(),alert_site:'true',alert_wp_code_integrity:'true'};let body;const {c}=setup(async(url,opt)=>{if(opt?.method){body=opt.body;return ok({});}return ok(url==='/alert/log'?[]:d);});const m=c.alertManager();await m.fetchAll();assert.equal(m.rules.alert_site,true);assert.equal(m.rules.alert_wp_code_integrity,true);await m.save();assert.equal(body.alert_site,'true');assert.equal(body.alert_wp_security_threshold,undefined);
});

test('saving an empty SMTP port displays the effective default without leaving a false dirty state',async()=>{
 const {c}=setup(async(url,opt)=>ok(opt?.method?{}:data()));const m=c.smtpConfig();await m.fetch();m.cfg.smtp_port='';await m.save();assert.equal(m.cfg.smtp_port,'587');assert.equal(m.dirty(),false);
});

test('email channel is configured only after loading all required sender and recipient fields',async()=>{
 const {c}=setup(async url=>ok(url==='/alert/log'?[]:data()));const m=c.alertManager();m.settings=data();assert.equal(m.smtpConfigured(),false);await m.fetchAll();assert.equal(m.smtpConfigured(),true);
 for(const key of ['smtp_host','smtp_user','smtp_pass_configured','admin_email']){const value=m.settings[key];for(const missing of ['', ' ', undefined]){m.settings[key]=missing;assert.equal(m.smtpConfigured(),false,key);}m.settings[key]=value;}
 assert.equal(m.smtpConfigured(),true);
});

test('alert refresh preserves existing and in-flight drafts while updating untouched settings and logs',async()=>{
 const pending=defer(),requests=[];let reads=0;const {c}=setup(async(url,opt)=>{requests.push({url,method:opt?.method||'GET'});if(url==='/alert/log')return ok([{message:'fresh log'}]);return ++reads===1?ok(data()):pending.promise;});
 const m=c.alertManager();await m.fetchAll();m.rules.alert_cpu=false;m.wpSecCfg.threshold=30;m.rulesError='previous save failed';
 const refresh=m.fetchAll();m.wpSecCfg.windowHours=48;pending.resolve(ok({...data(),alert_memory:'false',alert_wp_security_threshold:'15',alert_wp_security_window_hours:'72',smtp_host:'updated.example.com'}));await refresh;
 assert.equal(m.rules.alert_cpu,false);assert.equal(m.rules.alert_memory,false);assert.equal(m.wpSecCfg.threshold,30);assert.equal(m.wpSecCfg.windowHours,48);assert.equal(m.rulesError,'previous save failed');assert.equal(m.settings.smtp_host,'updated.example.com');assert.equal(m.logs[0].message,'fresh log');assert.equal(requests.some(r=>r.method!=='GET'),false);
});

test('saved alert baselines advance from submitted snapshots so later refreshes can update clean fields',async()=>{
 const pending=defer();let current=data(),writeBody;const {c}=setup(async(url,opt)=>{if(opt?.method){writeBody=opt.body;return pending.promise;}return ok(url==='/alert/log'?[]:current);});const m=c.alertManager();await m.fetchAll();
 m.wpSecCfg.threshold=20;const saving=m.saveWPSecCfg();m.wpSecCfg.windowHours=36;pending.resolve(ok({}));await saving;assert.equal(writeBody.alert_wp_security_threshold,'20');assert.equal(writeBody.alert_wp_security_window_hours,'24');
 current={...data(),alert_wp_security_threshold:'40',alert_wp_security_window_hours:'48'};await m.fetchAll();assert.equal(m.wpSecCfg.threshold,40);assert.equal(m.wpSecCfg.windowHours,36);
});

test('SMTP save feedback stays local while unrelated webhook and rule drafts remain usable',async()=>{
 const pending=defer(),requests=[];const {c}=setup(async(url,opt)=>{requests.push({url,method:opt?.method||'GET',body:opt?.body});return opt?.method?pending.promise:ok(url==='/alert/log'?[]:data());});
 const smtp=c.smtpConfig(),webhook=c.webhookConfig(),rules=c.alertManager();await Promise.all([smtp.fetch(),webhook.fetch(),rules.fetchAll()]);webhook.cfg.webhook_url='https://example.com/unsaved';rules.wpSecCfg.threshold=25;
 const saving=smtp.save();assert.equal(smtp.saving,true);assert.equal(webhook.busy(),false);assert.equal(rules.loading,false);assert.equal(rules.wpSecSaving,false);pending.resolve(ok({}));await saving;
 assert.equal(webhook.cfg.webhook_url,'https://example.com/unsaved');assert.equal(rules.wpSecCfg.threshold,25);assert.deepEqual(requests.filter(r=>r.method!=='GET').map(r=>[r.url,r.method]),[['/alert/settings','PUT']]);
});
