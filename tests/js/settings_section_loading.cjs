const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const html = fs.readFileSync(path.join(__dirname, '../../web/templates/settings.html'), 'utf8');
const source = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1].replace(/{{[\s\S]*?}}/g, 'translated')).join('\n');
const settle = async () => { for (let i = 0; i < 4; i++) await new Promise(resolve => setImmediate(resolve)); };
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
const packageCandidate = {name:'curl', version:'2', repo:'stable-security'};
function setup(section = 'general') {
    const calls = [], listeners = new Set(), timers = new Map(), storage = new Map();
    const context = {
        console, AbortController, URLSearchParams, t:key => key, showToast() {},
        setTimeout, clearTimeout,
        setInterval(fn) { const id = timers.size + 1; timers.set(id, fn); return id; },
        clearInterval(id) { timers.delete(id); },
        document:{hidden:false, addEventListener(_event, fn) { listeners.add(fn); }, removeEventListener(_event, fn) { listeners.delete(fn); }},
        localStorage:{getItem:key => storage.get(key), removeItem:key => storage.delete(key), setItem:(key, value) => storage.set(key, value)},
        api:async (url, options) => {
            calls.push({url, options});
            const data = url.includes('/logs?') ? {data:[], page:1, total:0, total_pages:1} : url === '/settings/wp-package' ? {available:true} : url.includes('/updates/status') ? {status:'idle'} : [];
            return {success:true, data};
        },
    };
    vm.createContext(context); vm.runInContext(source, context);
    const pages = ['wpPackage', 'dbBackup', 'operationLogs', 'systemUpdate', 'panelCertificateSettings'].map(name => {
        const page = context[name](); page.activeSection = section;
        page.$watch = (_name, fn) => { page.changed = fn; return () => { page.changed = null; }; };
        return page;
    });
    const activate = async (page, value) => { page.activeSection = value; if (page.changed) await page.changed(); await settle(); };
    return {context, pages, calls, listeners, timers, storage, activate};
}

test('hidden settings sections make no ordinary API reads and warm tab changes reuse data', async () => {
    const {pages, calls, activate, listeners} = setup();
    for (const page of pages) await page.init();
    await settle();
    assert.deepEqual(calls.map(c => c.url), ['/settings/panel-certificate']);
    await activate(pages[0], 'wordpress');
    assert.equal(calls.filter(c => c.url === '/settings/wp-package').length, 1);
    await activate(pages[0], 'general'); await activate(pages[0], 'wordpress');
    assert.equal(calls.filter(c => c.url === '/settings/wp-package').length, 1);
    for (const page of pages) page.destroy();
    assert.equal(listeners.size, 0);
});

test('rapid log searches cancel superseded reads and cannot publish stale results', async () => {
    const {pages, context} = setup('logs'); const page = pages[2], pending = [];
    context.api = (url, options) => new Promise(resolve => pending.push({url, options, resolve}));
    page.query = 'first'; const first = page.fetchLogs();
    page.query = 'second'; const second = page.fetchLogs();
    assert.equal(pending[0].options.signal.aborted, true);
    assert(pending[1].url.includes('q=second'));
    assert.equal(pending[1].options.timeout, 15000);
    pending[1].resolve({success:true, data:{data:[{id:2}], page:1}}); await second;
    pending[0].resolve({success:true, data:{data:[{id:1}], page:1}}); await first;
    assert.equal(page.logs[0].id, 2); assert.equal(page.loading, false);
});

test('leaving a section cancels a pending read, and an immediate return loads again', async () => {
    const {pages, context, activate} = setup('wordpress'); const page = pages[0], pending = [];
    context.api = (_url, options) => new Promise(resolve => pending.push({options, resolve}));
    page.init(); await settle();
    await activate(page, 'general');
    assert(pending[0].options.signal.aborted);
    page.activeSection = 'wordpress'; page.changed();
    pending[0].resolve({success:true, data:{available:true, version:'old'}}); await settle();
    assert.equal(pending.length, 2);
    pending[1].resolve({success:true, data:{available:true, version:'new'}}); await settle();
    assert.equal(page.pkg.version, 'new'); page.destroy();
});

test('failed backup and package reads remain unknown and do not become empty success', async () => {
    const {pages, context} = setup();
    context.api = async () => { throw new Error('Offline'); };
    for (const [page, method] of [[pages[0], 'fetchStatus'], [pages[1], 'fetchBackups']]) {
        assert.equal(await page[method](), false);
        assert.equal(page.loaded, false); assert.equal(page.loadError, 'Offline');
    }
    assert.match(html, /x-model="query" @input\.debounce\.400ms="applyFilters\(\)"/);
});

test('certificate polling pauses off-section but continues for a known running task', async () => {
    const {pages, calls, timers, activate} = setup(); const page = pages[4];
    await page.init(); const poll = [...timers.values()][0];
    await activate(page, 'logs'); poll(); await settle();
    assert.equal(calls.length, 1);
    page.status.running = true; poll(); await settle();
    assert.equal(calls.length, 2); page.destroy();
});

test('a system update response arriving after page destruction cannot restart polling', async () => {
    const {pages, context} = setup('updates'); const page = pages[3];
    let pending;
    context.api = () => new Promise(resolve => { pending = resolve; });
    const read = page.resume(); page.destroy();
    pending({success:true, data:{status:'running', message:'running'}}); await read;
    assert.equal(page.pollTimer, null); assert.equal(page.updating, false);
});

test('panel settings reads preserve draft fields through failure and retry and reject stale responses', async () => {
    const {context} = setup(), pending = [];
    context.api = (url, options) => { const request = deferred(); pending.push({url, options, ...request}); return request.promise; };
    const page = context.panelSettings(), first = page.fetchSettings();
    page.panelTitle = 'Unsaved title'; page.username = 'draft-user'; page.autoUpdate.window = '08:00-09:00';
    pending[0].reject(Error('offline')); await first; assert.equal(page.accountLoaded, false);
    const retry = page.fetchSettings(), newer = page.fetchSettings();
    pending[2].resolve({success:true,data:{username:'actual-user',basic_auth_user:'gateway',panel_title:'Saved title',hostname:'new-host',panel_auto_update:{panel_auto_update_enabled:'true'}}}); await newer;
    pending[1].resolve({success:true,data:{username:'old-user',basic_auth_user:'old-gateway',hostname:'old-host'}}); await retry;
    assert.equal(page.panelTitle, 'Unsaved title'); assert.equal(page.username, 'draft-user'); assert.equal(page.originalUsername, 'actual-user');
    assert.equal(page.basicAuthUser, 'gateway'); assert.equal(page.hostname, 'new-host'); assert.equal(page.autoUpdate.enabled, true); assert.equal(page.autoUpdate.window, '08:00-09:00');
    assert.equal(page.accountLoaded, true); assert.equal(page.accountLoadError, ''); assert(pending.every(request => request.url === '/settings' && !request.options.method)); page.destroy();
});

test('a saved settings snapshot advances its baseline without consuming newer edits', async () => {
    const {context} = setup(), pending = deferred(), calls = [];
    let data = {username:'admin',basic_auth_user:'gateway',panel_title:'Original',hostname:'old-host'};
    context.api = async (url, options) => { calls.push({url, options}); return options?.method ? pending.promise : {success:true,data}; };
    const page = context.panelSettings(); await page.fetchSettings(); page.panelTitle = 'Submitted';
    const saving = page.saveBasic(); page.panelTitle = 'Newer draft'; pending.resolve({success:true}); await saving;
    data = {...data,panel_title:'Submitted',hostname:'current-host'}; await page.fetchSettings();
    assert.equal(page.panelTitle, 'Newer draft'); assert.equal(page.hostname, 'current-host');
    assert.equal(calls.filter(call => call.options?.method).length, 1); assert.equal(calls[1].options.method, 'PUT'); assert.equal(calls[1].options.body.panel_title, 'Submitted');
    page.panelTitle = 'Submitted'; data = {...data,panel_title:'External update'}; await page.fetchSettings(); assert.equal(page.panelTitle, 'External update'); page.destroy();
});

test('Basic Auth completion clears only unchanged submitted secrets and leaves other form feedback idle', async () => {
    const {context} = setup(), pending = deferred(), calls = [];
    context.api = (url, options) => { calls.push({url, options}); return pending.promise; };
    const page = context.panelSettings(); page.accountLoaded = true; page.basicAuthUser = 'gateway';
    page.pw.basic = 'submitted-password'; page.pw.basicCurrent = 'current-password'; page.pw.basicCode = ' 123456 ';
    const saving = page.saveBasicAuth(); page.pw.basic = 'newer-password'; page.pw.basicCode = '654321'; page.pw.new1 = 'other-form-draft';
    assert.equal(page.accountSaving, 'basic'); assert.equal(page.ntpSyncing, false); assert.equal(page.proxyTesting, false);
    pending.resolve({success:true}); await saving;
    assert.equal(page.pw.basic, 'newer-password'); assert.equal(page.pw.basicCurrent, ''); assert.equal(page.pw.basicCode, '654321'); assert.equal(page.pw.new1, 'other-form-draft');
    assert.equal(calls.length, 1); assert.equal(calls[0].url, '/settings'); assert.equal(calls[0].options.body.basic_auth_password, 'submitted-password'); assert.equal(calls[0].options.body.code, '123456');
});

test('WordPress package refresh cannot replace a newer auto-check choice, including after a failed save', async () => {
    const {context, pages} = setup(), page = pages[0], read = deferred(), write = deferred(), calls = [];
    await page.fetchStatus();
    context.api = (url, options) => { calls.push({url, options}); return options?.method ? write.promise : read.promise; };
    const refresh = page.fetchStatus(); page.autoCheck.enabled = false; const saving = page.saveAutoCheck();
    read.resolve({success:true,data:{available:true,version:'new-package',auto_check:{wp_package_auto_check_enabled:'true'}}}); await refresh;
    assert.equal(page.pkg.version, 'new-package'); assert.equal(page.autoCheck.enabled, false);
    write.resolve({success:false,message:'not saved'}); await saving; assert.equal(page.autoCheckSaving, false);
    await page.fetchStatus(); assert.equal(page.autoCheck.enabled, false);
    assert.equal(calls.filter(call => call.options?.method).length, 1); assert.equal(calls[1].url, '/settings'); assert.equal(calls[1].options.body.wp_package_auto_check_enabled, 'false');
});

test('rapid WordPress auto-check edits serialize immutable requests and persist the latest choice', async () => {
    const {context, pages} = setup(), page = pages[0], writes = [];
    await page.fetchStatus();
    context.api = (url, options) => { const pending = deferred(); writes.push({url, options, ...pending}); return pending.promise; };
    page.autoCheck.enabled = false; const first = page.saveAutoCheck(); page.autoCheck.enabled = true; await page.saveAutoCheck();
    assert.equal(writes.length, 1); assert.equal(writes[0].options.body.wp_package_auto_check_enabled, 'false');
    writes[0].resolve({success:true}); await settle(); assert.equal(writes.length, 2); assert.equal(writes[1].options.body.wp_package_auto_check_enabled, 'true');
    writes[1].resolve({success:true}); await first; assert.equal(page.autoCheckSaving, false); assert.equal(page.savedAutoCheckEnabled, true);
    assert(writes.every(request => request.url === '/settings' && request.options.method === 'PUT'));
});

test('automatic panel update edits serialize the latest full snapshot without locking unrelated controls', async () => {
    const {context} = setup(), page = context.panelSettings(), writes = [];
    page.accountLoaded = true;
    context.api = (url, options) => { const pending = deferred(); writes.push({url, options, ...pending}); return pending.promise; };
    page.autoUpdate.enabled = true; const saving = page.saveAutoUpdate();
    page.autoUpdate.mode = 'all_stable'; await page.saveAutoUpdate(); page.autoUpdate.window = '08:00-09:00'; page.autoUpdate.delay = 30; await page.saveAutoUpdate();
    assert.equal(writes.length, 1); assert.equal(writes[0].options.body.panel_auto_update_mode, 'patch_only'); assert.equal(writes[0].options.body.panel_auto_update_window, '03:00-05:00');
    assert.equal(page.accountSaving, ''); assert.equal(page.ntpSyncing, false); assert.equal(page.proxyTesting, false); assert.equal(page.accountLoaded, true);
    writes[0].resolve({success:true}); await settle(); assert.equal(writes.length, 2);
    assert.deepEqual(JSON.parse(JSON.stringify(writes[1].options.body)), {panel_auto_update_enabled:'true',panel_auto_update_mode:'all_stable',panel_auto_update_window:'08:00-09:00',panel_auto_update_release_delay_minutes:'30',panel_auto_update_signature_timeout_minutes:'120'});
    writes[1].resolve({success:true}); await saving; assert.equal(page.autoUpdateSaving, false); assert.equal(page.autoUpdatePending, false); assert.equal(page.autoUpdateBaseline.window, '08:00-09:00');
    assert(writes.every(request => request.url === '/settings' && request.options.method === 'PUT'));
});

test('failed automatic update save retains newer edits, releases the queue, and waits for explicit retry', async () => {
    const {context} = setup(), page = context.panelSettings(), writes = [];
    page.accountLoaded = true;
    context.api = (url, options) => { const pending = deferred(); writes.push({url, options, ...pending}); return pending.promise; };
    const saving = page.saveAutoUpdate(); page.autoUpdate.window = '10:00-11:00'; await page.saveAutoUpdate();
    writes[0].resolve({success:false,message:'write failed'}); await saving; assert.equal(writes.length, 1); assert.equal(page.autoUpdateSaving, false); assert.equal(page.autoUpdatePending, false); assert.equal(page.autoUpdate.window, '10:00-11:00'); assert.equal(page.autoUpdateBaseline, null);
    assert.equal(page.autoUpdateSaveError, 'write failed');
    assert.equal(page.autoUpdateSaveRejected, true);
    const retry = page.saveAutoUpdate(); assert.equal(writes[1].options.body.panel_auto_update_window, '10:00-11:00'); writes[1].resolve({success:true}); await retry; assert.equal(page.autoUpdateBaseline.window, '10:00-11:00');
    assert.equal(page.autoUpdateSaveError, '');
});

test('auto-update settings keep the last confirmed value when the save response is lost', async () => {
    const {context} = setup(), page = context.panelSettings();
    page.accountLoaded = true;
    page.autoUpdateBaseline = {enabled:false};
    page.autoUpdate.enabled = true;
    context.api = async () => { throw new Error('Response lost'); };
    await page.saveAutoUpdate();
    assert.equal(page.autoUpdateSaveError, 'Response lost');
    assert.equal(page.autoUpdateSaveRejected, false);
    assert.equal(page.autoUpdateBaseline.enabled, false);
    assert.equal(page.autoUpdate.enabled, true);
});

test('an older settings read cannot replace the confirmed auto-update state after a save', async () => {
    const {context} = setup(), page = context.panelSettings(), write = deferred(), read = deferred();
    page.accountLoaded = true;
    context.api = (_url, options) => options?.method ? write.promise : read.promise;
    page.autoUpdate.enabled = true;
    const save = page.saveAutoUpdate(), fetch = page.fetchSettings();
    write.resolve({success:true}); await save;
    read.resolve({success:true, data:{username:'admin', basic_auth_user:'gate', panel_auto_update:{panel_auto_update_enabled:'false'}}}); await fetch;
    assert.equal(page.autoUpdate.enabled, true);
    assert.equal(page.autoUpdateBaseline.enabled, true);
    assert.equal(page.accountLoaded, true);
    page.destroy();
});

test('unknown restore status retains the job ID and blocks a second restore or backup', async () => {
    const {pages, context, storage, calls} = setup(); const page = pages[1];
    storage.set('olsWPanelDBRestoreID', 'running-job');
    context.setTimeout = fn => { queueMicrotask(fn); return 1; };
    context.api = async url => { calls.push({url}); throw new Error('Restarting'); };
    await page.waitForRestore('running-job');
    assert.equal(page.restoring, true); assert.equal(page.restorePolling, false);
    assert.equal(page.restoreStatusError, 'settings.panel_db_restore_status_unknown');
    assert.equal(storage.get('olsWPanelDBRestoreID'), 'running-job');
    const count = calls.length; await page.doBackup(); await page.doRestore('old.db');
    assert.equal(calls.length, count);
});

test('a lost restore response follows its own request through preparation and rollback', async () => {
    const {pages, context, storage} = setup('backups');
    const page = pages[1], notices = [];
    context.crypto = require('node:crypto').webcrypto;
    context.confirmModal = async () => true;
    context.showToast = (message, type) => notices.push({message, type});
    context.setTimeout = (fn, delay) => { if (delay === 2000) queueMicrotask(fn); return 1; };
    let requestID, writes = 0, reads = 0;
    const firstRead = deferred();
    context.api = async (url, options) => {
        if (url === '/settings/db-backup/restore') {
            writes++;
            requestID = options.body.request_id;
            assert.match(requestID, /^[a-f0-9]{32}$/);
            assert.equal(storage.get('olsWPanelDBRestoreID'), 'request:' + requestID);
            throw new Error('Connection lost after dispatch');
        }
        assert.equal(url, '/settings/db-backup/restore-status');
        reads++;
        if (reads === 1) return firstRead.promise;
        if (reads === 2) return {data:{status:'preparing'}};
        return {data:{id:'new-restore', request_id:requestID, status:'rolled_back', message:'Restored the safety backup'}};
    };
    const restoring = page.doRestore('selected.db');
    await settle();
    assert.equal(page.restoring, true);
    await page.doRestore('another.db');
    await page.doBackup();
    firstRead.resolve({data:{id:'previous-job', request_id:'another-request', status:'success'}});
    await restoring;
    assert.equal(writes, 1);
    assert.equal(reads, 3);
    assert.equal(page.restoring, false);
    assert.equal(storage.has('olsWPanelDBRestoreID'), false);
    assert.deepEqual(notices, [{message:'Restored the safety backup', type:'error'}]);
});

test('a superseded legacy restore does not claim another job or remove another tab’s tracking', async () => {
    const {pages, context, storage} = setup('backups');
    const page = pages[1], notices = [];
    storage.set('yubWPanelDBRestoreID', 'old-job');
    context.showToast = (message, type) => notices.push({message, type});
    context.setTimeout = fn => { queueMicrotask(fn); return 1; };
    let reads = 0;
    context.api = async () => {
        reads++;
        if (reads === 1) {
            storage.set('olsWPanelDBRestoreID', 'request:newer-request');
            return {data:{id:'new-job', status:'running'}};
        }
        return {data:{id:'new-job', status:'success', message:'Other job succeeded'}};
    };
    await page.resumeRestore();
    assert.equal(reads, 2);
    assert.equal(page.restoring, false);
    assert.equal(storage.has('yubWPanelDBRestoreID'), false);
    assert.equal(storage.get('olsWPanelDBRestoreID'), 'request:newer-request');
    assert.deepEqual(notices, [{message:'settings.panel_db_restore_result_unavailable', type:'error'}]);
});

test('a definitive restore rejection clears only its own tracking and shows the validation error', async () => {
    const {pages, context, storage} = setup('backups');
    const page = pages[1], notices = [];
    context.crypto = require('node:crypto').webcrypto;
    context.confirmModal = async () => true;
    context.showToast = (message, type) => notices.push({message, type});
    context.api = async url => {
        assert.equal(url, '/settings/db-backup/restore');
        throw Object.assign(new Error('Invalid backup'), {applicationRejected:true, status:400});
    };
    await page.doRestore('invalid.db');
    assert.equal(page.restoring, false);
    assert.equal(storage.has('olsWPanelDBRestoreID'), false);
    assert.deepEqual(notices, [{message:'Invalid backup', type:'error'}]);
});

test('restore preparation errors retain the server diagnosis without polling', async () => {
    const {pages, context, storage} = setup('backups');
    const page = pages[1], notices = [];
    context.crypto = require('node:crypto').webcrypto;
    context.confirmModal = async () => true;
    context.showToast = (message, type) => notices.push({message, type});
    context.api = async url => {
        assert.equal(url, '/settings/db-backup/restore');
        throw Object.assign(new Error('Cannot create safety backup: disk full'), {
            applicationRejected: true, status: 500, code: 'panel_db_restore_not_started'
        });
    };
    await page.doRestore('selected.db');
    assert.equal(page.restoring, false);
    assert.equal(storage.has('olsWPanelDBRestoreID'), false);
    assert.deepEqual(notices, [{message:'Cannot create safety backup: disk full', type:'error'}]);
});

test('update confirmation prevents duplicate writes for both panel and system updates', async () => {
    for (const factory of ['versionCheck', 'systemUpdate']) {
        const {context} = setup();
        const page = context[factory]();
        if (factory === 'systemUpdate') Object.assign(page, {packages:[packageCandidate], count:1, checked:true});
        let confirm, confirmations = 0, writes = 0;
        context.confirmModal = () => { confirmations++; return new Promise(resolve => { confirm = resolve; }); };
        context.api = async url => {
            if (url === '/system/updates?fresh=1') return {success:true, data:{packages:[packageCandidate],count:1}};
            if (url.endsWith('/do')) writes++;
            return {success:true, data:url.includes('/system/') ? {status:'running'} : {running:false, completed:true}};
        };
        const first = page.doUpdate(); await page.doUpdate();
        assert.equal(confirmations, 1); assert.equal(writes, 0);
        confirm(true); await first;
        assert.equal(writes, 1); page.destroy();
    }
});

test('accepted panel update plus unavailable status cannot invent completion', async () => {
    const {context} = setup(); const page = context.versionCheck();
    context.confirmModal = async () => true;
    context.api = async url => { if (url === '/update/status') throw new Error('Restarting'); return {success:true, data:{message:'Restart and health check pending'}}; };
    await page.doUpdate();
    assert.equal(page.updateStatus.completed, false);
    assert.equal(page.updateStatus.running, true);
    assert.notEqual(page.updateStatus.percent, 100);
    page.destroy();
});

test('a release changing during confirmation requires explicit approval of the new tag', async () => {
    const {context} = setup(), page = context.versionCheck(), dialog = deferred(), writes = [], toasts = [];
    page.latestVersion = 'v2.2.10';
    context.confirmModal = () => dialog.promise;
    context.showToast = message => toasts.push(message);
    context.api = async (url, options) => {
        if (url === '/update/status') return {success:true,data:{running:false}};
        if (url === '/update/check?fresh=1') return {success:true,data:{latest_version:'v2.2.11',has_update:true}};
        assert.equal(url, '/update/do');
        writes.push(options.body.target_version);
        throw Object.assign(new Error('Review the new release'), {status:409,code:'panel_update_target_changed'});
    };
    const pending = page.doUpdate();
    page.latestVersion = 'v2.2.11';
    dialog.resolve(true);
    await pending;
    assert.deepEqual(writes, ['v2.2.10']);
    assert.deepEqual(toasts, ['Review the new release']);
    assert.equal(page.hasUpdate, true);
    assert.equal(page.updating, false);
    assert.equal(page.pollTimer, null);
    page.destroy();
});

test('historic system update success reuses a warm section and probes packages once', async () => {
    const {context, pages, activate, calls} = setup('updates'); const page = pages[3];
    context.api = async url => {
        calls.push({url});
        return {success:true,data:url.endsWith('/status') ? {id:'old-job',status:'success',updated_at:'2026-10-11T10:00:00Z',remaining_count:0} : {packages:[],count:0}};
    };
    page.init(); await settle();
    assert.equal(calls.filter(c => c.url.startsWith('/system/updates') && !c.url.endsWith('/status')).length, 1);
    await activate(page, 'general'); await activate(page, 'updates');
    assert.equal(calls.filter(c => c.url.startsWith('/system/updates')).length, 2);
    page.destroy();
});

test('a running update received during confirmation prevents a second write', async () => {
    for (const factory of ['versionCheck', 'systemUpdate']) {
        const {context} = setup(); const page = context[factory]();
        if (factory === 'systemUpdate') Object.assign(page, {packages:[packageCandidate], count:1, checked:true});
        let confirm, writes = 0;
        context.confirmModal = () => new Promise(resolve => { confirm = resolve; });
        context.api = async () => { writes++; return {success:true,data:{status:'running'}}; };
        const action = page.doUpdate(); page.updating = true; confirm(true); await action;
        assert.equal(writes, 0); page.destroy();
    }
});

test('changed system package scope must be reviewed again even when the package count stays the same', async () => {
    const {context, pages, calls} = setup('updates'); const page = pages[3];
    Object.assign(page, {packages:[packageCandidate], count:1, checked:true, filter:'security'});
    const currentPackage = {...packageCandidate, version:'3'};
    context.confirmModal = async (_message, options) => { assert.equal(options.confirmLabel, 'settings.install_all_updates'); return true; };
    context.api = async (url, options) => {
        calls.push({url,options});
        if (url === '/system/updates?fresh=1') return {success:true, data:{packages:[currentPackage], count:1}};
        assert.equal(url, '/system/updates/do');
        return {success:true,data:{status:'running'}};
    };
    await page.doUpdate();
    assert.deepEqual(calls.map(call => call.url), ['/system/updates?fresh=1']);
    assert.equal(page.reviewMessage, 'settings.system_update_scope_changed');
    assert.equal(page.filter, 'all'); assert.equal(page.listOpen, true);
    await page.doUpdate();
    assert.deepEqual(calls.map(call => call.url), ['/system/updates?fresh=1', '/system/updates?fresh=1', '/system/updates/do']);
    assert.equal(page.reviewMessage, '');
    page.destroy();
});

test('lost update POST response preserves authoritative running state and blocks retry', async () => {
    const {context} = setup(); const page = context.versionCheck(); let writes = 0;
    context.confirmModal = async () => true;
    context.api = async url => {
        if (url === '/update/do') { writes++; throw new Error('Response lost'); }
        return {success:true,data:{running:true,completed:false,stage:'download_binary',percent:30}};
    };
    await page.doUpdate(); await page.doUpdate();
    assert.equal(writes, 1); assert.equal(page.updateStatus.running, true); assert.equal(page.updating, true);
    assert.equal(page.updateStatus.stage, 'download_binary'); assert.equal(page.updateStatus.percent, 30);
    page.destroy();
});

test('panel update waits through restart and reloads only after the target process answers', async () => {
    const {context} = setup(), page = context.versionCheck();
    let reloads = 0, status = {stage:'idle',instance:'old',current_version:'v1'};
    context.location = {reload(){reloads++;}};
    context.api = async url => {
        if(url === '/update/do') return {success:true,data:{target_version:'v2'}};
        if (status instanceof Error) throw status;
        return {success:true,data:status};
    };
    context.confirmModal = async () => true;
    await page.fetchUpdateStatus(); page.latestVersion = 'v2';
    await page.doUpdate();
    status = {completed:true,target_version:'v2',stage:'completed',current_version:'v1',instance:'old'};
    await page.fetchUpdateStatus();
    assert.equal(page.updating,true); assert.equal(reloads,0);
    status = new Error('503'); await page.fetchUpdateStatus(); assert.equal(reloads,0);
    status = {stage:'idle',current_version:'v2',instance:'new'}; await page.fetchUpdateStatus();
    assert.equal(reloads,1); assert.equal(page.pollTimer,null); assert.equal(page.updating,false);
    page.destroy();
});

test('a second panel tab releases its controls on failure or rollback', async () => {
    for (const outcome of ['failed','rollback']) {
        const {context} = setup(), page = context.versionCheck();
        let status = {running:true,target_version:'v2',current_version:'v1',instance:'old'};
        context.api = async () => ({success:true,data:status});
        await page.fetchUpdateStatus(); page.updating=true; page.startStatusPolling(false); await settle();
        status = outcome==='failed' ? {running:false,error:'failed',instance:'old'} : {stage:'idle',current_version:'v1',instance:'restarted'};
        await page.fetchUpdateStatus();
        assert.equal(page.updating,false); assert.equal(page.pollTimer,null); assert.ok(page.updateError);
        page.destroy();
    }
});

test('unchanged idle replies before update start still time out', async () => {
    const {context} = setup(), page = context.versionCheck();
    page.updating=true; page.startStatusPolling(); await settle();
    page.pollStartedAt=Date.now()-page.maxPollMs-1; await page.fetchUpdateStatus();
    assert.equal(page.updating,false); assert.equal(page.pollTimer,null); assert.equal(page.updateError,'settings.update_status_timeout');
    page.destroy();
});

test('first status after a restart recognizes a verified target even if the old process never replied', async () => {
    const {context}=setup(), page=context.versionCheck(); let reloads=0;
    context.location={reload(){reloads++}};
    context.api=async()=>({success:true,data:{instance:'new',stage:'idle',current_version:'v2'}});
    page.currentVersion='v1'; page.expectedVersion='v2'; page.updating=true; page.updateStarting=true;
    await page.fetchUpdateStatus();
    assert.equal(reloads,1); assert.equal(page.updating,false);
});

test('a refused update on an idle panel releases the update button', async () => {
    const {context}=setup(), page=context.versionCheck();
    context.confirmModal=async()=>true;
    context.api=async url=>{
        if(url==='/update/do') throw Object.assign(new Error('busy'),{status:409});
        return {success:true,data:{stage:'idle',current_version:'v1',instance:'old'}};
    };
    await page.doUpdate(); await settle();
    assert.equal(page.updating,false); assert.equal(page.pollTimer,null); assert.equal(page.updateError,'busy');
});

test('expired sessions verify the login page version before offering sign-in', async () => {
    for (const version of ['v2','v1',null]) {
        const {context}=setup(), page=context.versionCheck();
        context.document.body={dataset:{panelPrefix:'/panel'}}; context.AbortSignal=AbortSignal;
        page.updating=true; page.expectedVersion='v2';
        context.api=async (_url, opts)=>{
            assert.equal(opts.waitForPanelRestart,true); throw Object.assign(new Error('expired'),{status:401});
        };
        context.fetch=async(url,opts)=>{
            assert.equal(url,'/panel/login'); assert.equal(opts.cache,'no-store'); assert.equal(opts.credentials,'same-origin');
            return {ok:true,headers:{get:name=>name==='content-type'?'text/html':version}};
        };
        await page.fetchUpdateStatus();
        assert.equal(page.updating,false); assert.equal(page.loginRequired,true);
        assert.equal(page.updateStatus.completed,version==='v2');
        if(version==='v2') assert.equal(page.currentVersion,version);
        else assert.ok(page.updateError);
    }
});

test('a rejected update waits for the in-flight status read before unlocking', async () => {
    const {context}=setup(), page=context.versionCheck(),pending=deferred();
    context.confirmModal=async()=>true;
    context.api=async url=>{
        if(url==='/update/do') throw Object.assign(new Error('already running'),{status:409});
        return pending.promise;
    };
    const action=page.doUpdate(); await settle();
    assert.equal(page.updating,true);
    pending.resolve({success:true,data:{running:true,stage:'download_binary',target_version:'v2'}});
    await action; assert.equal(page.updating,true); assert.ok(page.pollTimer); page.destroy();
});

test('explicit server rejection before an update starts releases controls', async () => {
    const {context}=setup(), page=context.versionCheck();
    context.confirmModal=async()=>true;
    context.api=async url=>{
        if(url==='/update/do') throw Object.assign(new Error('maintenance'),{status:500,applicationRejected:true});
        return {success:true,data:{stage:'idle',running:false}};
    };
    await page.doUpdate(); assert.equal(page.updating,false); assert.equal(page.updateError,'maintenance');
});

test('a stale idle response cannot unlock an update already started by another tab', async () => {
    const {context}=setup(), page=context.versionCheck(), pending=deferred(); let reads=0;
    context.confirmModal=async()=>true;
    context.api=async url=>{
        if(url==='/update/do') throw Object.assign(new Error('already running'),{status:409});
        reads++;
        return reads===1 ? pending.promise : {success:true,data:{running:true,stage:'download_binary'}};
    };
    const action=page.doUpdate(); await settle();
    pending.resolve({success:true,data:{running:false,stage:'idle'}});
    await action;
    assert.equal(reads,2); assert.ok(page.pollTimer); assert.equal(page.updating,true); page.destroy();
});
