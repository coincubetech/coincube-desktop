#!/usr/bin/env node
/*
 * Offline verifier for the CDSK-70 auto-updater design.
 *
 *   node docs/design/auto-updater/verify.js            run every check (exit 1 on any failure)
 *   node docs/design/auto-updater/verify.js --matrix   print the README tables from the fixtures
 *
 * It reads README.md and mock.html next to this file, loads the mock's static
 * fixtures and its DOM-free model script into an empty node:vm context (no
 * window, document, fetch or require), and drives the state transitions.
 * No browser, release server, network or device is used.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const DIR = __dirname;
const html = fs.readFileSync(path.join(DIR, 'mock.html'), 'utf8');

function block(re, what) {
  const m = re.exec(html);
  if (!m) throw new Error('mock.html has no ' + what);
  return m[1];
}
const fixturesSrc = block(/<script type="application\/json" id="updater-fixtures">([\s\S]*?)<\/script>/, 'fixtures block');
const modelSrc = block(/<script id="updater-model">([\s\S]*?)<\/script>/, 'model block');
const viewSrc = block(/<script id="updater-view">([\s\S]*?)<\/script>/, 'view block');

const F = JSON.parse(fixturesSrc);
const sandbox = vm.createContext({});
vm.runInContext(modelSrc, sandbox, { filename: 'mock.html#updater-model' });
const M = sandbox.UpdaterModel.create(F);
const STATE = Object.fromEntries(F.states.map((s) => [s.id, s]));
const DEFAULT_PLATFORM_NOTE = 'mac';

/* ---------- derived copy (shared by --matrix and the checks) ---------- */
const chipText = (v) => (v.chip ? v.chip.label + (v.chip.meta ? ' ' + v.chip.meta : '') : '—');
const titleText = (v) => (v.panel ? v.panel.title : v.overlay ? v.overlay.title : v.toast ? v.toast.title : '—');
const NON_PRIMARY_EVENTS = new Set(['remindLater', 'closePanel', 'copyDetails', 'dismissToast']);
const NON_PRIMARY_LINKS = new Set(['release-notes', 'what-this-means', 'whats-new']);
function variantPrimary(v) {
  const p = v.panel || {};
  const all = [].concat(p.links || [], p.actions || []);
  const a = all.find((x) => !x.disabled && !NON_PRIMARY_EVENTS.has(x.event) && !(x.event === 'openExternal' && NON_PRIMARY_LINKS.has(x.arg)));
  return a ? a.label : '—';
}
function variantKeys(s) {
  if (!s.variantBy) return [];
  return s.id === 'restart-blocked' ? Object.keys(F.restartHolds) : Object.keys(s.variants);
}
function mainRows() {
  return F.states.map((s) => {
    const v = M.view(M.reach(s.id));
    return ['`' + s.id + '`', s.group, chipText(v), titleText(v), v.about.status, s.primary, s.result];
  });
}
function variantRows() {
  const rows = [];
  F.states.forEach((s) => variantKeys(s).forEach((k) => {
    const v = M.view(M.reach(s.id, k));
    rows.push(['`' + s.id + ':' + k + '`', titleText(v), v.about.status, variantPrimary(v)]);
  }));
  return rows;
}
function defaultRows() {
  return Object.entries(F.defaults).map(([k, val]) => ['`' + k + '`', '`' + JSON.stringify(val) + '`']);
}
const row = (cells) => '| ' + cells.join(' | ') + ' |';

if (process.argv.includes('--matrix')) {
  console.log('<!-- state-matrix:start -->');
  console.log('| ID | Group | Top bar chip | Panel title | About status line | Primary action | Result |');
  console.log('| --- | --- | --- | --- | --- | --- | --- |');
  mainRows().forEach((r) => console.log(row(r)));
  console.log('<!-- state-matrix:end -->\n');
  console.log('<!-- variant-matrix:start -->');
  console.log('| ID | Panel title | About status line | Primary action |');
  console.log('| --- | --- | --- | --- |');
  variantRows().forEach((r) => console.log(row(r)));
  console.log('<!-- variant-matrix:end -->\n');
  console.log('<!-- defaults:start -->');
  console.log('| Fixture key | Proposed value |');
  console.log('| --- | --- |');
  defaultRows().forEach((r) => console.log(row(r)));
  console.log('<!-- defaults:end -->');
  process.exit(0);
}

const spec = fs.readFileSync(path.join(DIR, 'README.md'), 'utf8');

/* ---------- tiny harness ---------- */
let passed = 0;
const failures = [];
let section = '';
function group(name) { section = name; console.log('\n' + name); }
function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log('  ok   ' + name);
  } catch (e) {
    failures.push(section + ' › ' + name + ': ' + e.message);
    console.log('  FAIL ' + name + '\n       ' + e.message);
  }
}
function eq(a, b, what) {
  if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error((what || 'value') + ': expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a));
}
function ok(cond, what) { if (!cond) throw new Error(what); }
const esc = M.esc;

/* Drive a sequence; every step must be accepted. Returns the final ctx and all effects. */
function drive(ctx, steps) {
  const r = M.run(ctx, steps);
  return { ctx: r.ctx, effects: r.log.flatMap((l) => l.effects), log: r.log };
}
function step(ctx, ev, arg) {
  const r = M.dispatch(ctx, ev, arg);
  if (!r.ok) throw new Error(ev + ' refused in ' + ctx.state + ': ' + r.reason);
  return r;
}
function refused(ctx, ev, arg) {
  const r = M.dispatch(ctx, ev, arg);
  ok(!r.ok, ev + (arg === undefined ? '' : '(' + arg + ')') + ' should be refused in ' + ctx.state);
  ok(r.ctx === ctx, 'a refused event must not change the context');
  return r.reason;
}
const chipButton = (h) => { const m = /<button[^>]*data-slot="update-chip"[\s\S]*?<\/button>/.exec(h); return m ? m[0] : null; };
const actionsOf = (v) => [].concat(v.panel ? (v.panel.links || []).concat(v.panel.actions || []) : [], v.about.actions || [], v.about.detail ? v.about.detail.actions || [] : []);
const launcher = (c, o) => M.renderChrome(c, 'launcher', Object.assign({ panelOpen: true }, o));
const cube = (c, o) => M.renderChrome(c, 'cube', Object.assign({ panelOpen: true }, o));
const about = (c, o) => M.renderAbout(c, o);

/* ---------- spec tables ---------- */
function tableRows(marker) {
  const m = new RegExp('<!-- ' + marker + ':start -->([\\s\\S]*?)<!-- ' + marker + ':end -->').exec(spec);
  if (!m) throw new Error('README.md has no ' + marker + ' table markers');
  return m[1].split('\n').map((l) => l.trim()).filter((l) => /^\| `/.test(l))
    .map((l) => l.replace(/^\|\s*|\s*\|$/g, '').split(/\s+\|\s+/));
}

console.log('CDSK-70 auto-updater design verification (offline, static fixtures)');
console.log('fixtures: ' + F.states.length + ' states, release ' + F.release.version + ', installed ' + F.versions.installed);

group('Mock file');
check('loads no external resource and makes no request', () => {
  ok(!/<link\b/i.test(html), 'mock.html has a <link> element');
  ok(!/\b(?:src|href)\s*=\s*["']?(?:https?:)?\/\//i.test(html), 'mock.html references a remote src/href');
  ok(!/@import|url\(\s*["']?https?:/i.test(html), 'mock.html imports remote CSS');
  [modelSrc, viewSrc].forEach((s) => ok(!/\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\b|\bimport\s*\(/.test(s), 'a script can reach the network'));
});
check('model block runs with no DOM and no globals', () => {
  ok(typeof sandbox.window === 'undefined' && typeof sandbox.document === 'undefined', 'sandbox gained DOM globals');
  ok(/typeof window !== 'undefined' \? window : globalThis/.test(modelSrc), 'model is not environment-neutral');
});
check('view block compiles and is guarded for non-browser hosts', () => {
  new vm.Script(viewSrc, { filename: 'mock.html#updater-view' });
  ok(/if \(typeof document === 'undefined'\) return;/.test(viewSrc), 'view does not guard on document');
});
check('exposes the fixture state selector, both chrome contexts, the About surface and simulated actions', () => {
  ['id="state-select"', 'data-context="launcher"', 'data-context="cube"', 'data-surface="about"', 'id="sim-events"', 'id="window-seg"', 'id="platform-seg"']
    .forEach((needle) => ok(html.includes(needle), 'missing ' + needle));
  ok(/\['launch'/.test(viewSrc) && /SIM = \[/.test(viewSrc), 'simulated action list missing');
});

group('Spec ↔ fixtures');
const specRows = tableRows('state-matrix');
check('README state matrix lists exactly the fixture state IDs, in order', () => {
  eq(specRows.map((r) => r[0].replace(/`/g, '')), M.STATE_IDS, 'state IDs');
});
check('fixture IDs are unique, kebab-case and declared by the model', () => {
  eq(new Set(M.STATE_IDS).size, M.STATE_IDS.length, 'unique IDs');
  M.STATE_IDS.forEach((id) => ok(/^[a-z]+(?:-[a-z]+)*$/.test(id), id + ' is not kebab-case'));
});
check('README matrix copy matches the mock (chip, panel title, About status, primary action, result)', () => {
  const want = mainRows();
  specRows.forEach((r, i) => eq(r, want[i], 'row ' + r[0]));
});
check('README variant table matches the mock variants', () => {
  eq(tableRows('variant-matrix'), variantRows(), 'variant rows');
});
check('README proposed defaults match the fixture defaults', () => {
  eq(tableRows('defaults'), defaultRows(), 'defaults');
});
check('every state the issue names has a state ID', () => {
  ['up-to-date', 'checking-manual', 'checking-background', 'available', 'remind-later', 'downloading', 'verifying', 'staged',
    'restart-blocked', 'check-offline', 'download-paused', 'verify-failed', 'read-only-install'].forEach((id) => ok(STATE[id], 'no state ' + id));
});
check('README records both chrome contexts and the About placement', () => {
  ['## Chrome placement', '### Launcher', '### Inside an open Cube', '## Settings › This device › About', 'Restart to update', '## Platform guidance', '## Open questions']
    .forEach((h) => ok(spec.includes(h), 'README lacks ' + h));
});

group('Every fixture state');
F.states.forEach((s) => {
  check(s.id + ': fixture path reaches it and every surface renders its copy', () => {
    const c = M.reach(s.id);
    eq(c.state, s.id, 'reached state');
    const v = M.view(c);
    const L = launcher(c), C = cube(c), A = about(c);
    const lc = chipButton(L), cc = chipButton(C);
    eq(!!lc, !!s.chip, 'chip present in Launcher');
    eq(lc && lc.replace(/data-chip="L"|aria-controls="pop-L"/g, ''), cc && cc.replace(/data-chip="C"|aria-controls="pop-C"/g, ''), 'same chip in Launcher and Cube');
    if (lc) {
      ok(lc.includes('aria-label="' + esc(v.chip.aria) + '"'), 'chip aria-label');
      ok(lc.includes('>' + esc(v.chip.label) + '<'), 'chip label');
      [L, C].forEach((h) => {
        const cl = /data-slot="right-cluster">([\s\S]*)$/.exec(h)[1];
        const iChip = cl.indexOf('data-slot="update-chip"'), iConn = cl.indexOf('data-slot="connect"'), iSet = cl.indexOf('data-slot="settings"');
        ok(iChip >= 0 && iChip < iConn && iConn < iSet, 'chip must sit left of Connect and Settings');
      });
      const ce = /data-slot="right-cluster">([\s\S]*)$/.exec(C)[1];
      ok(ce.indexOf('data-slot="update-chip"') < ce.indexOf('data-slot="eye"'), 'chip left of the eye in a Cube');
      const n = chipButton(launcher(c, { narrow: true }));
      ok(/class="uchip[^"]*icon-only/.test(n), 'narrow chip is icon-only');
      ok(!n.includes('class="lab"'), 'narrow chip drops its words');
      ok(n.includes('aria-label="' + esc(v.chip.aria) + '"') && n.includes('title="' + esc(v.chip.aria) + '"'), 'narrow chip keeps its accessible name and tooltip');
      if (v.chip.progress) ok(n.includes('class="bar"'), 'narrow chip keeps the progress line');
    }
    ok(A.includes(esc(v.about.status)), 'About status line');
    const order = ['version', 'software-update', 'auto-check', 'build-provenance'].map((r) => A.indexOf('data-row="' + r + '"'));
    ok(order.every((x, i) => x >= 0 && (i === 0 || x > order[i - 1])), 'About rows: Software update and Automatically check sit above Build provenance');
    eq(A.includes('data-nav-dot="about"'), !!s.navDot, 'About menu accent dot');
    if (v.panel && v.chip) ok(L.includes('id="pt-L">' + esc(v.panel.title) + '<'), 'panel title in Launcher');
  });
  check(s.id + ': every action is a model event with no bypass wording', () => {
    const c = M.reach(s.id);
    const v = M.view(c);
    actionsOf(v).forEach((a) => {
      ok(M.EVENTS.includes(a.event), a.label + ' → unknown event ' + a.event);
      ok(!/install anyway|skip (?:the )?(?:check|verification)|bypass|override|continue anyway|ignore/i.test(a.label), 'bypass wording: ' + a.label);
      if (!a.disabled) ok(M.dispatch(c, a.event, a.arg).ok, a.label + ' (' + a.event + ') refused in ' + s.id);
    });
  });
});

group('Checks: manual and background');
const fresh = () => M.initial();
check('manual check finds a newer release → available, announced politely', () => {
  const r = drive(fresh(), [['checkNow'], ['serverReply', 'newer']]);
  eq(r.ctx.state, 'available');
  ok(r.effects.includes('network:check') && r.effects.includes('announce:polite:Update available'), 'effects ' + r.effects);
});
check('manual check with no newer release → up-to-date, Last checked advances', () => {
  const r = drive(fresh(), [['tick', 5000], ['checkNow'], ['serverReply', 'same']]);
  eq(r.ctx.state, 'up-to-date'); eq(r.ctx.lastCheck, 5000, 'lastCheck');
});
check('manual check offline → check-offline; Try again starts a new manual check', () => {
  const r = drive(fresh(), [['checkNow'], ['serverReply', 'offline']]);
  eq(r.ctx.state, 'check-offline');
  eq(chipButton(launcher(r.ctx)), null, 'no chip for a failed check');
  eq(step(r.ctx, 'checkNow').ctx.state, 'checking-manual');
});
check('manual check gives up after 20 seconds → check-offline', () => {
  const a = drive(fresh(), [['checkNow'], ['tick', 19999]]);
  eq(a.ctx.state, 'checking-manual', 'at 19.999 s');
  eq(step(a.ctx, 'tick', 1).ctx.state, 'check-offline', 'at 20 s');
});
check('background check starts 60 s after launch, silent, nothing in the chrome', () => {
  eq(step(fresh(), 'tick', 59999).ctx.state, 'up-to-date', 'before 60 s');
  const c = step(fresh(), 'tick', 60000).ctx;
  eq(c.state, 'checking-background');
  eq(chipButton(launcher(c)), null, 'no chip while checking');
});
check('background check failure is silent: previous state, no effects, Last checked unchanged', () => {
  const c = step(fresh(), 'tick', 60000).ctx;
  const r = step(c, 'serverReply', 'offline');
  eq(r.ctx.state, 'up-to-date'); eq(r.effects, [], 'effects'); eq(r.ctx.lastCheck, 0, 'lastCheck');
  eq(r.ctx.nextBackgroundAt, 60000 + 24 * 3600000, 'next daily check');
});
check('background check finds a newer release → available; the next check is a day later', () => {
  const r = drive(fresh(), [['tick', 60000], ['serverReply', 'same'], ['tick', 24 * 3600000 - 1]]);
  eq(r.ctx.state, 'up-to-date', 'before the day is up');
  const d = drive(r.ctx, [['tick', 1], ['serverReply', 'newer']]);
  eq(d.ctx.state, 'available');
});
check('a hung background check gives up silently after 20 seconds and tries again the next day', () => {
  const c = step(fresh(), 'tick', 60000).ctx;
  eq(step(c, 'tick', 19999).ctx.state, 'checking-background', 'at 19.999 s');
  const r = step(step(c, 'tick', 19999).ctx, 'tick', 1);
  eq(r.ctx.state, 'up-to-date', 'at 20 s'); eq(r.effects, ['check:timeout'], 'silent'); eq(r.ctx.lastCheck, 0, 'lastCheck');
  eq(chipButton(launcher(r.ctx)), null, 'no chip');
  ok(!/data-event="checkNow"[^>]* disabled/.test(about(r.ctx)), 'About still stuck on Checking…');
  refused(r.ctx, 'serverReply', 'newer');
  const n = drive(r.ctx, [['tick', 24 * 3600000]]).ctx;
  eq(n.state, 'checking-background', 'next daily check');
  eq(drive(n, [['serverReply', 'newer']]).ctx.state, 'available');
});
check('a hung background check from a security failure returns to it silently', () => {
  const b = step(M.reach('verify-failed', 'signature'), 'tick', 24 * 3600000).ctx;
  eq(step(b, 'tick', 20000).ctx.state, 'verify-failed');
});
check('a manual timeout when the background check is also due keeps Try again', () => {
  const m = drive(fresh(), [['tick', 40000], ['checkNow']]).ctx;
  eq(m.state, 'checking-manual');
  const r = step(m, 'tick', 20000);
  eq(r.ctx.state, 'check-offline', 'at 20 s'); eq(r.effects, ['check:timeout'], 'no second request');
  const A = about(r.ctx);
  ok(A.includes('>Try again<') && !A.includes('Checking for updates…'), 'About offers Try again');
  eq(r.ctx.nextBackgroundAt, 60000 + 24 * 3600000, 'background check moved a day out');
  eq(step(r.ctx, 'tick', 24 * 3600000 - 1).ctx.state, 'check-offline', 'before the day is up');
  eq(drive(r.ctx, [['tick', 24 * 3600000]]).ctx.state, 'checking-background', 'next daily check');
});
check('daily checks keep running after a successful update', () => {
  const u = M.reach('updated');
  eq(step(u, 'tick', 59999).ctx.state, 'updated', 'before the startup delay');
  const b = step(u, 'tick', 60000);
  eq(b.ctx.state, 'checking-background', 'startup check on the new version'); ok(b.effects.includes('network:check'), 'request');
  refused(b.ctx, 'serverReply', 'newer');
  const o = step(b.ctx, 'serverReply', 'offline').ctx;
  eq(o.state, 'updated', 'silent failure keeps the updated state');
  const d = step(o, 'tick', 24 * 3600000).ctx;
  eq(d.state, 'checking-background', 'daily check after a failure');
  const s = step(d, 'serverReply', 'same').ctx;
  eq(s.state, 'up-to-date');
  const n = drive(s, [['publishRelease', '1.2.0'], ['tick', 24 * 3600000], ['serverReply', 'newer']]).ctx;
  eq(n.state, 'available'); eq(n.offered, '1.2.0', 'offered');
  ok(chipButton(launcher(n)).includes('COINCUBE 1.2.0') && about(n).includes('You have 1.1.0'), 'copy names the new versions');
});
check('a dismissed package-managed update returns when a newer release appears', () => {
  const c = step(M.reach('read-only-install', 'linux-pkg'), 'remindLater').ctx;
  const r = drive(c, [['tick', 7 * 24 * 3600000], ['launch'], ['tick', 60000]]);
  eq(r.ctx.state, 'checking-background', 'startup check after relaunch'); ok(r.effects.includes('network:check'), 'request');
  const same = step(r.ctx, 'serverReply', 'newer').ctx;
  eq(same.state, 'read-only-install'); eq(chipButton(launcher(same)), null, 'same version stays dismissed');
  const t = drive(same, [['publishRelease', '1.2.0'], ['tick', 24 * 3600000]]);
  eq(t.ctx.state, 'checking-background', 'daily check from read-only-install');
  const n = step(t.ctx, 'serverReply', 'newer').ctx;
  eq(n.state, 'read-only-install'); eq(n.offered, '1.2.0', 'offered');
  ok(chipButton(launcher(n)).includes('>Update available<') && chipButton(launcher(n)).includes('COINCUBE 1.2.0'), 'chip returns for 1.2.0');
  ok(!actionsOf(M.view(n)).some((a) => a.event === 'download'), 'still no download');
});
check('a manual check works from a read-only install', () => {
  const c = step(M.reach('read-only-install', 'mac-dmg'), 'checkNow').ctx;
  eq(c.state, 'checking-manual');
  eq(step(c, 'serverReply', 'newer').ctx.state, 'read-only-install');
  eq(step(c, 'serverReply', 'offline').ctx.state, 'check-offline');
});
check('automatic checks off: no background check ever, manual check still works', () => {
  const r = drive(fresh(), [['setAutoCheck', false], ['tick', 3 * 24 * 3600000]]);
  eq(r.ctx.state, 'auto-check-off');
  ok(!r.effects.includes('network:check'), 'contacted the server on its own');
  eq(drive(r.ctx, [['checkNow'], ['serverReply', 'same']]).ctx.state, 'auto-check-off');
  ok(about(r.ctx).includes('data-toggle="autoCheck"') && !/data-toggle="autoCheck"[^>]* checked/.test(about(r.ctx)), 'toggle shows off');
});

group('Update available and remind later');
check('Not now hides the chip in both contexts; About still offers the download', () => {
  const c = step(M.reach('available'), 'remindLater').ctx;
  eq(c.state, 'remind-later');
  eq(chipButton(launcher(c)), null, 'Launcher chip'); eq(chipButton(cube(c)), null, 'Cube chip');
  ok(about(c).includes('data-event="download"'), 'About has Download update');
});
check('the reminder returns after 24 hours', () => {
  const c = step(M.reach('available'), 'remindLater').ctx;
  eq(step(c, 'tick', 24 * 3600000 - 1).ctx.state, 'remind-later', 'before 24 h');
  eq(step(c, 'tick', 24 * 3600000).ctx.state, 'available', 'at 24 h');
});
check('the reminder returns on the next launch', () => {
  eq(step(step(M.reach('available'), 'remindLater').ctx, 'launch').ctx.state, 'available');
});
check('available never downloads or installs on its own', () => {
  const r = drive(M.reach('available'), [['tick', 7 * 24 * 3600000], ['launch'], ['tick', 3600000]]);
  ok(['available', 'checking-background'].includes(r.ctx.state), 'state ' + r.ctx.state);
  ok(!r.effects.some((e) => /download|install/.test(e)), 'effects ' + r.effects);
  eq(r.ctx.installed, '1.0.0', 'installed');
});

check('daily checks keep running while 1.1.0 is offered; publishing 1.2.0 replaces the offer', () => {
  const a = M.reach('available');
  const p = step(a, 'publishRelease', '1.2.0').ctx;
  const t = step(p, 'tick', 24 * 3600000);
  eq(t.ctx.state, 'available', 'check runs in place'); ok(t.effects.includes('network:check'), 'daily check request');
  ok(chipButton(launcher(t.ctx)).includes('COINCUBE 1.1.0'), 'chip unchanged while checking');
  const up = step(t.ctx, 'checkNow').ctx;
  eq(up.checkMode, 'manual', 'a manual check takes over the background one'); refused(up, 'checkNow');
  const n = step(t.ctx, 'serverReply', 'newer');
  eq(n.ctx.state, 'available'); eq(n.ctx.offered, '1.2.0', 'offered');
  ok(n.effects.includes('announce:polite:Update available'), 'announced');
  ok(chipButton(launcher(n.ctx)).includes('COINCUBE 1.2.0') && about(n.ctx).includes('COINCUBE 1.2.0 is available'), 'copy names 1.2.0');
  const d = drive(n.ctx, [['download'], ['progress', 42], ['downloadComplete'], ['verifyResult', 'pass']]).ctx;
  eq(d.state, 'staged'); ok(about(d).includes('1.2.0'), 'stages 1.2.0');
});
check('the review scenario: 1.1.0 found, 1.2.0 published, seven days pass → 1.2.0 offered', () => {
  const p = step(M.reach('available'), 'publishRelease', '1.2.0').ctx;
  const r = drive(p, [['tick', 7 * 24 * 3600000]]);
  ok(r.effects.includes('network:check'), 'a check ran');
  eq(step(r.ctx, 'serverReply', 'newer').ctx.offered, '1.2.0', 'offered after seven days');
  const l = drive(p, [['launch'], ['tick', 60000]]);
  ok(l.effects.includes('network:check'), 'startup check after relaunch');
  eq(step(l.ctx, 'serverReply', 'newer').ctx.offered, '1.2.0', 'offered after relaunch');
});
check('a check from remind-later keeps the reminder for the same release and ends it for a newer one', () => {
  const r = step(M.reach('remind-later'), 'checkNow');
  eq(r.ctx.state, 'remind-later'); ok(r.effects.includes('network:check'), 'manual check request');
  const same = step(r.ctx, 'serverReply', 'newer').ctx;
  eq(same.state, 'remind-later', 'same release'); eq(chipButton(launcher(same)), null, 'chip still hidden');
  eq(same.dismissedUntil, r.ctx.dismissedUntil, 'reminder time kept');
  const b = drive(same, [['publishRelease', '1.2.0'], ['tick', 24 * 3600000 - 1], ['checkNow'], ['serverReply', 'newer']]).ctx;
  eq(b.state, 'available', 'newer release ends the reminder'); eq(b.offered, '1.2.0', 'offered');
  ok(chipButton(launcher(b)).includes('COINCUBE 1.2.0'), 'chip back for 1.2.0');
});
check('a failed or hung check from a pending offer keeps the offer', () => {
  const t = step(M.reach('available'), 'tick', 24 * 3600000).ctx;
  const o = step(t, 'serverReply', 'offline');
  eq(o.ctx.state, 'available'); eq(o.effects, [], 'silent background failure'); eq(o.ctx.offered, '1.1.0', 'offer kept');
  const h = step(step(t, 'tick', 19999).ctx, 'tick', 1);
  eq(h.ctx.state, 'available'); eq(h.effects, ['check:timeout'], 'silent timeout');
  refused(h.ctx, 'serverReply', 'newer');
  const m = step(step(M.reach('remind-later'), 'checkNow').ctx, 'serverReply', 'offline');
  eq(m.ctx.state, 'remind-later'); ok(m.effects.includes('announce:polite:Couldn’t reach the update server'), 'manual failure announced');
  const mt = step(step(step(M.reach('available'), 'checkNow').ctx, 'tick', 19999).ctx, 'tick', 1);
  eq(mt.ctx.state, 'available', 'manual timeout keeps the offer'); ok(mt.effects.includes('check:timeout'), 'timed out');
});
check('a withdrawn offer returns to up-to-date; downloading ends an in-place check; auto-check off stops it', () => {
  const w = step(step(M.reach('available'), 'checkNow').ctx, 'serverReply', 'same').ctx;
  eq(w.state, 'up-to-date'); eq(w.offered, null, 'offer withdrawn');
  const dl = step(step(M.reach('available'), 'checkNow').ctx, 'download').ctx;
  eq(dl.state, 'downloading'); refused(dl, 'serverReply', 'newer');
  const off = step(step(M.reach('available'), 'tick', 24 * 3600000).ctx, 'setAutoCheck', false).ctx;
  refused(off, 'serverReply', 'newer');
  ok(!drive(off, [['tick', 3 * 24 * 3600000]]).effects.includes('network:check'), 'no background check with automatic checks off');
});

group('Downloading and cancel');
check('download progress shows on the chip and the panel', () => {
  const c = M.reach('downloading');
  const h = chipButton(launcher(c));
  ok(h.includes('>Updating<') && h.includes('>42%<') && h.includes('--p:42%') && h.includes('class="bar"'), 'chip ' + h);
  ok(launcher(c).includes('aria-valuenow="42"'), 'panel progress bar');
});
check('Cancel deletes the partial file at once and returns to available', () => {
  const r = step(M.reach('downloading'), 'cancel');
  eq(r.ctx.state, 'available'); eq(r.effects, ['delete:partial'], 'effects'); eq(r.ctx.partial, false, 'partial');
});
check('Cancel from a paused download also deletes the partial file', () => {
  const r = step(M.reach('download-paused'), 'cancel');
  eq(r.ctx.state, 'available'); eq(r.effects, ['delete:partial'], 'effects');
});
check('quitting while downloading discards the download', () => {
  const r = step(M.reach('downloading'), 'launch');
  eq(r.ctx.state, 'available'); ok(r.effects.includes('delete:partial'), 'no delete');
});
check('a dropped connection pauses and resumes from the same byte', () => {
  const p = M.reach('download-paused');
  eq(p.pct, 42, 'kept progress');
  const r = step(p, 'resume');
  eq(r.ctx.state, 'downloading'); eq(r.effects, ['network:download:range:42'], 'range resume');
  eq(drive(r.ctx, [['downloadComplete']]).ctx.state, 'verifying', 'resumed file is verified like a fresh one');
});

group('Verifying and staging');
check('a verified download is staged and announced; nothing is installed yet', () => {
  const r = step(M.reach('verifying'), 'verifyResult', 'pass');
  eq(r.ctx.state, 'staged'); ok(r.effects.includes('announce:polite:Update ready to install'), 'announce');
  eq(r.ctx.installed, '1.0.0', 'installed');
  ok(chipButton(launcher(r.ctx)).includes('>Restart to update<'), 'chip is Restart to update');
});
check('installation happens only through Restart to update', () => {
  const s = M.reach('staged');
  refused(s, 'installResult', 'ok');
  refused(s, 'commitRestart');
  const q = step(s, 'launch').ctx;
  eq(q.state, 'staged', 'after quit and reopen'); eq(q.installed, '1.0.0', 'quitting does not install');
  const r = drive(q, [['restart'], ['commitRestart']]);
  ok(r.effects.includes('verify:staged'), 'staged file is re-verified after a relaunch');
  ok(!r.effects.includes('lock:cubes') && !r.effects.includes('quit:install'), 'installs before the re-check passes: ' + r.effects);
  refused(r.ctx, 'installResult', 'ok');
  const p = drive(r.ctx, [['verifyResult', 'pass']]);
  eq(p.effects, ['lock:cubes', 'quit:install'], 'effects after the re-check passes');
  eq(drive(p.ctx, [['installResult', 'ok']]).ctx.installed, '1.1.0', 'installed after restart');
});
['signature', 'checksum'].forEach((k) => {
  check('a staged file that fails its re-check at restart (' + k + ') is deleted and never installed', () => {
    const q = step(M.reach('staged'), 'launch').ctx;
    const r = drive(q, [['restart'], ['commitRestart'], ['verifyResult', k]]);
    eq(r.ctx.state, 'verify-failed'); eq(r.ctx.failKind, k); eq(r.ctx.file, false, 'file kept');
    ok(r.effects.includes('delete:file') && !r.effects.includes('lock:cubes') && !r.effects.includes('quit:install'), 'effects ' + r.effects);
    eq(r.ctx.installed, '1.0.0', 'installed');
    refused(r.ctx, 'installResult', 'ok'); refused(r.ctx, 'restart');
  });
});
check('a hold started during the restart re-check still blocks the install', () => {
  const q = step(M.reach('staged'), 'launch').ctx;
  const r = drive(q, [['restart'], ['commitRestart'], ['startOp', 'kit'], ['verifyResult', 'pass']]);
  eq(r.ctx.state, 'restart-blocked');
  ok(!r.effects.includes('lock:cubes') && !r.effects.includes('quit:install'), 'effects ' + r.effects);
});
check('Restart to update shows the restarting screen in both contexts and About', () => {
  const c = M.reach('restarting');
  [launcher(c), cube(c), about(c)].forEach((h) => ok(h.includes('data-overlay="restarting"'), 'overlay missing'));
  ok(!launcher(c).includes('data-panel='), 'chip panel hidden behind the overlay');
});
check('updated shows a one-time toast, then up to date', () => {
  const c = M.reach('updated');
  ok(launcher(c).includes('data-toast="updated"') && launcher(c).includes('COINCUBE updated to 1.1.0'), 'toast');
  ok(about(c).includes('<span class="ctl val">1.1.0</span>'), 'version row');
  const d = step(c, 'dismissToast').ctx;
  ok(!launcher(d).includes('data-toast'), 'toast dismissed');
  const n = step(c, 'launch').ctx;
  eq(n.state, 'up-to-date'); ok(!launcher(n).includes('data-toast'), 'toast shows once');
});

group('Restart refusal during sensitive work');
Object.keys(F.restartHolds).forEach((op) => {
  check(op + ': Restart to update is disabled, not hidden, and says what is running', () => {
    const c = step(M.reach('staged'), 'startOp', op).ctx;
    eq(c.state, 'restart-blocked'); eq(c.blockedBy, op);
    const V = STATE['restart-blocked'].variants[op];
    const L = launcher(c), A = about(c);
    [L, A].forEach((h) => ok(/data-event="restart"[^>]* disabled aria-disabled="true"/.test(h), 'restart button not disabled'));
    ok(L.includes(esc(V.title)) && L.includes(esc(V.go)), 'panel copy');
    ok(A.includes(esc(V.status)), 'About status');
    eq(step(c, 'goToHold').effects, ['navigate:' + op], 'go-to button');
  });
  check(op + ': pressing Restart while it runs is refused and nothing locks or quits', () => {
    const r = step(step(M.reach('staged'), 'startOp', op).ctx, 'restart');
    eq(r.ctx.state, 'restart-blocked'); eq(r.effects, ['restart:refused:' + op], 'effects');
  });
  check(op + ': when it ends Restart enables in place, with no automatic restart', () => {
    const r = step(step(M.reach('staged'), 'startOp', op).ctx, 'endOp', op);
    eq(r.ctx.state, 'staged'); eq(r.effects, ['announce:polite:You can restart to update now.'], 'effects');
    ok(!/data-event="restart"[^>]* disabled/.test(about(r.ctx)), 'restart still disabled');
  });
});
check('the hold is checked at action time even if the screen was stale', () => {
  const s = M.reach('staged');
  const stale = Object.assign(JSON.parse(JSON.stringify(s)), { activeOps: ['send'] });
  const r = step(stale, 'restart');
  eq(r.ctx.state, 'restart-blocked'); eq(r.effects, ['restart:refused:send'], 'effects');
});
check('a hold started after the click still blocks at the moment of restart', () => {
  const r = drive(M.reach('staged'), [['restart'], ['startOp', 'psbt'], ['commitRestart']]);
  eq(r.ctx.state, 'restart-blocked');
  ok(r.effects.includes('restart:refused:psbt') && !r.effects.includes('lock:cubes') && !r.effects.includes('quit:install'), 'effects ' + r.effects);
});
check('two holds: ending one keeps the other blocking', () => {
  const r = drive(M.reach('staged'), [['startOp', 'psbt'], ['startOp', 'kit'], ['endOp', 'psbt']]);
  eq(r.ctx.state, 'restart-blocked'); eq(r.ctx.blockedBy, 'kit');
});
check('no hold: the click locks Cubes and quits to install', () => {
  const r = drive(M.reach('staged'), [['restart'], ['commitRestart']]);
  eq(r.effects, ['overlay:restarting', 'lock:cubes', 'quit:install'], 'effects');
});

group('Failures and fallbacks');
check('signature failure: file deleted first, no retry, no bypass', () => {
  const r = step(M.reach('verifying'), 'verifyResult', 'signature');
  eq(r.effects, ['delete:file', 'announce:assertive:Update blocked: failed a security check'], 'effects');
  eq(r.ctx.file, false, 'file kept');
  const v = M.view(r.ctx);
  ok(!actionsOf(v).some((a) => a.event === 'downloadAgain' || a.event === 'restart' || a.event === 'download'), 'retry or install offered');
  refused(r.ctx, 'downloadAgain'); refused(r.ctx, 'restart'); refused(r.ctx, 'commitRestart');
  ['installAnyway', 'skipVerification', 'forceInstall', 'continueAnyway'].forEach((e) => ok(/unknown event/.test(refused(r.ctx, e)), e + ' exists'));
  ok(launcher(r.ctx).includes('Install COINCUBE only from coincube.io.'), 'caution copy');
});
check('checksum failure: one Download again, then no retry', () => {
  const c = M.reach('verify-failed', 'checksum');
  ok(actionsOf(M.view(c)).some((a) => a.event === 'downloadAgain'), 'no Download again');
  const second = drive(c, [['downloadAgain'], ['progress', 42], ['downloadComplete'], ['verifyResult', 'checksum']]).ctx;
  eq(second.state, 'verify-failed'); eq(M.variantKey(second), 'checksum-final');
  ok(!actionsOf(M.view(second)).some((a) => a.event === 'downloadAgain'), 'second Download again offered');
  refused(second, 'downloadAgain');
});
check('checksum retry that passes is staged normally', () => {
  eq(drive(M.reach('verify-failed', 'checksum'), [['downloadAgain'], ['downloadComplete'], ['verifyResult', 'pass']]).ctx.state, 'staged');
});
Object.keys(STATE['read-only-install'].variants).forEach((k) => {
  check('read-only install ' + k + ': guidance instead of a download', () => {
    const c = M.reach('read-only-install', k);
    eq(c.state, 'read-only-install'); eq(c.install, k);
    const v = M.view(c);
    ok(chipButton(launcher(c)).includes('>Update available<'), 'chip still says an update exists');
    eq(v.panel.title, STATE['read-only-install'].variants[k].title, 'panel title');
    ok(!actionsOf(v).some((a) => a.event === 'download'), 'download offered');
    ok(/install location is not writable/.test(refused(c, 'download')), 'download not refused for the right reason');
    ok(!/<code|\b(?:nix|nix-env|apt|apt-get|dnf|yum|zypper|pacman|flatpak|snap)\s+(?:profile|install|upgrade|update|refresh|-[a-z])\b/i.test(launcher(c) + about(c)), 'speculative package command shown');
  });
});
check('read-only Not now hides the chip until a newer version; About keeps the guidance', () => {
  const c = step(M.reach('read-only-install', 'linux-pkg'), 'remindLater').ctx;
  eq(chipButton(launcher(c)), null, 'chip');
  eq(chipButton(launcher(step(c, 'launch').ctx)), null, 'chip after relaunch');
  ok(about(c).includes(esc(STATE['read-only-install'].variants['linux-pkg'].title)), 'About guidance');
});
check('Windows has no read-only case: choosing Windows resets to the signed installer path', () => {
  const c = step(M.reach('read-only-install', 'mac-perm'), 'setPlatform', 'win').ctx;
  eq(c.install, 'writable'); eq(c.state, 'available');
});
check('install failure rolls back; Try again re-verifies the staged file', () => {
  const c = M.reach('install-rolled-back');
  eq(c.installed, '1.0.0', 'still on the old version');
  const r = drive(c, [['retryInstall'], ['restart'], ['commitRestart']]);
  ok(r.effects.includes('verify:staged'), 'not re-verified');
  ok(!r.effects.includes('quit:install'), 'installs before the re-check');
  eq(drive(r.ctx, [['verifyResult', 'signature']]).ctx.state, 'verify-failed', 'failed re-check after Try again');
  eq(drive(r.ctx, [['verifyResult', 'pass'], ['installResult', 'ok']]).ctx.state, 'updated', 'passed re-check after Try again');
});
['signature', 'checksum'].forEach((k) => {
  check('security failure (' + k + ') recovers: the next daily check fetches a fresh manifest', () => {
    const c = M.reach('verify-failed', k);
    eq(step(c, 'tick', 24 * 3600000 - 1).ctx.state, 'verify-failed', 'before a day');
    const b = step(c, 'tick', 24 * 3600000).ctx;
    eq(b.state, 'checking-background', 'daily check from verify-failed');
    eq(step(b, 'serverReply', 'offline').ctx.state, 'verify-failed', 'silent failure keeps the warning');
    const n = step(b, 'serverReply', 'newer').ctx;
    eq(n.state, 'available'); eq(n.failKind, null, 'failKind'); eq(n.retriesUsed, 0, 'retries');
    eq(step(b, 'serverReply', 'same').ctx.state, 'up-to-date');
  });
});
check('checksum-final also recovers on the daily check', () => {
  const c = M.reach('verify-failed', 'checksum-final');
  eq(drive(c, [['tick', 24 * 3600000], ['serverReply', 'newer']]).ctx.state, 'available');
});
check('security failure clears on the next launch; the file is never brought back', () => {
  const r = step(M.reach('verify-failed', 'signature'), 'launch');
  eq(r.ctx.state, 'up-to-date'); eq(r.ctx.file, false, 'file');
  eq(chipButton(launcher(r.ctx)), null, 'blocked chip after relaunch');
  eq(drive(r.ctx, [['tick', 60000], ['serverReply', 'newer']]).ctx.state, 'available', 'startup check');
});
check('security failure with automatic checks off: honest copy, manual check after reopening', () => {
  const c = M.reach('verify-failed', 'signature', { autoCheck: false });
  const L = launcher(c);
  ok(L.includes(esc(STATE['verify-failed'].footAutoCheckOff)) && !L.includes('check again tomorrow'), 'foot copy');
  const t = step(c, 'tick', 3 * 24 * 3600000);
  eq(t.ctx.state, 'verify-failed'); ok(!t.effects.includes('network:check'), 'contacted the server on its own');
  const o = step(c, 'launch').ctx;
  eq(o.state, 'auto-check-off');
  eq(drive(o, [['checkNow'], ['serverReply', 'newer']]).ctx.state, 'available');
});
check('Windows installer prompt: copy before restart, declining rolls back', () => {
  const s = M.reach('staged', null, { platform: 'win' });
  ok(launcher(s).includes('Windows will ask once for permission to run the COINCUBE installer.'), 'staged panel copy');
  const rs = step(s, 'restart').ctx;
  ok(launcher(rs).includes('Handing over to the Windows installer'), 'restarting step');
  const rb = drive(rs, [['commitRestart'], ['installResult', 'declined']]).ctx;
  eq(rb.state, 'install-rolled-back');
  ok(launcher(rb).includes('If you said No to the Windows permission prompt, try again and choose Yes.'), 'rolled-back copy');
  refused(drive(M.reach('staged'), [['restart'], ['commitRestart']]).ctx, 'installResult', 'declined');
});

console.log('\n' + passed + ' passed, ' + failures.length + ' failed');
if (failures.length) {
  failures.forEach((f) => console.log('  - ' + f));
  process.exit(1);
}
