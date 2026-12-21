#!/usr/bin/env node
/*
 * Checks the Desktop auto-updater design (CDSK-70) from the terminal.
 *
 *   node docs/design/auto-updater/verify.js
 *
 * It needs Node only: no browser, release server, device or npm package.
 * It reads README.md (the spec) and mock.html (the mock), runs the mock's own
 * model and static fixtures in a Node VM, and checks that
 *   1. the state ids, copy, primary actions and results in the spec match the mock;
 *   2. the mock exposes the state selector, both chrome contexts and About;
 *   3. simulated checks, cancel, staging, restart refusal and the failure,
 *      recovery and fallback cases behave as the spec says.
 * It also compares its own output with verify-output.txt, so the committed
 * transcript cannot go stale. After an intended change, refresh it with
 *   node docs/design/auto-updater/verify.js --update-output
 */
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const DIR = __dirname;
const read = name => fs.readFileSync(path.join(DIR, name), 'utf8');
const readme = read('README.md');
const html = read('mock.html');

const lines = [];
let passed = 0, failed = 0;
function say(line){ lines.push(line); console.log(line); }
function section(title){ say(''); say(title); }
function check(name, fn){
  try { fn(); passed += 1; say('  ok    ' + name); }
  catch (err) { failed += 1; say('  FAIL  ' + name); say('        ' + String(err.message).split('\n').join('\n        ')); }
}
const same = (actual, expected, what) => assert.strictEqual(actual, expected, `${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
const list = a => JSON.stringify(Array.from(a));

say('Desktop auto-updater design: spec and mock verification (CDSK-70)');

/* ---------- load the mock: fixtures block and model, no DOM ---------- */
const fixturesSrc = /<script type="application\/json" id="fixtures">([\s\S]*?)<\/script>/.exec(html);
const scriptSrc = /<script id="mock-script">([\s\S]*?)<\/script>/.exec(html);
if (!fixturesSrc || !scriptSrc) { say('  FAIL  mock.html must contain #fixtures and #mock-script'); process.exit(1); }
const fixtures = JSON.parse(fixturesSrc[1]);
const sandbox = { CDSK70_FIXTURES: fixtures };
vm.runInNewContext(scriptSrc[1], sandbox, { filename: 'mock.html#mock-script' });
const M = sandbox.CDSK70_MOCK;
const NEW = fixtures.app.offered, CUR = fixtures.app.current;

/* helpers over the model */
function at(fixtureId, opts){
  const p = fixtureId.split('.');
  const ui = M.createUi();
  M.dispatch(ui, { type: 'select', state: p[0], variant: p[1] });
  assert.ok(!ui.rejected, 'selector rejected ' + fixtureId);
  Object.entries(opts || {}).forEach(([k, v]) => {
    if (k === 'plat') M.dispatch(ui, { type: 'setPlatform', value: v });
    else if (k === 'win') M.dispatch(ui, { type: 'setWindow', value: v });
    else M.dispatch(ui, { type: 'setEnv', key: k, value: v });
    assert.ok(!ui.rejected, `could not set ${k}=${v}`);
  });
  return ui;
}
const go = (ui, type, extra) => M.dispatch(ui, Object.assign({ type }, extra || {}));
const env = (ui, key, value) => go(ui, 'setEnv', { key, value });
const d = ui => M.describe(ui);
const labels = acts => acts.map(a => a.label);
const chipIn = h => (/<button[^>]*data-chip="[LC]"[^>]*>[\s\S]*?<\/button>/.exec(h) || [null])[0];
const CHIP_STATES = ['available', 'downloading', 'verifying', 'ready', 'blocked', 'paused', 'verifyfail', 'readonly', 'rolledback'];
const QUIET_STATES = ['idle', 'manual', 'background', 'autooff', 'updated', 'offline'];

/* ---------- parse the spec ---------- */
function block(name){
  const m = new RegExp(`<!-- ${name}:begin -->([\\s\\S]*?)<!-- ${name}:end -->`).exec(readme);
  assert.ok(m, `README.md has no "${name}" block`);
  return m[1];
}
function rows(name){
  return block(name).split('\n').filter(l => /^\| `/.test(l)).map(l => l.replace(/^\|\s*/, '').replace(/\s*\|\s*$/, '').split(/\s+\|\s+/));
}
const unTick = s => s.replace(/^`|`$/g, '');

section('Spec and mock declare the same states');
const specStates = rows('state-ids').map(r => unTick(r[0]));
const matrix = rows('state-matrix');
check(`README lists the ${fixtures.states.length} state ids the mock declares, in the same order`, () => {
  same(list(specStates), list(fixtures.states.map(s => s.id)), 'state ids');
});
check('every declared state has a view in the mock, and no view is undeclared', () => {
  same(list(Array.from(M.views).sort()), list(fixtures.states.map(s => s.id).sort()), 'views');
});
check(`README state matrix has one row per fixture (${M.fixtureIds().length} with variants)`, () => {
  same(list(matrix.map(r => unTick(r[0]))), list(M.fixtureIds()), 'fixture ids');
});
check('the states the issue names all map to declared ids', () => {
  const need = ['idle', 'manual', 'background', 'available', 'available.dismissed', 'downloading', 'verifying', 'ready', 'blocked.psbt', 'blocked.send', 'blocked.kit', 'offline', 'paused', 'verifyfail.signature', 'verifyfail.checksum', 'readonly.mac-dmg', 'readonly.mac-perm', 'readonly.linux-nix', 'readonly.linux-pkg'];
  const have = new Set(M.fixtureIds().concat(fixtures.states.map(s => s.id)));
  need.forEach(id => assert.ok(have.has(id), 'missing ' + id));
});

section('Spec copy, primary action and result match what the mock renders');
function primaryCell(p){
  if (!p) return 'None';
  return p.label + (p.disabled ? ' (disabled)' : '') + (p.ext ? ' (opens browser)' : '');
}
function afterPrimary(ui){
  const p = d(ui).primary;
  if (p && p.do && !p.disabled) go(ui, p.do);
  else if (p && p.ext) go(ui, 'external', { ext: p.ext, label: p.label });
  else go(ui, 'advance');
  return ui.state;
}
matrix.forEach(r => {
  const id = unTick(r[0]);
  check(`${id}: chip, panel title, status line, primary action, result`, () => {
    same(r.length, 7, 'matrix columns');
    const ui = at(id), v = d(ui);
    same(v.id, id, 'fixture id');
    same(r[1], v.name, 'state name');
    same(r[2], v.chip ? v.chip.label : '—', 'chip');
    same(r[3], v.panelTitle || '—', 'panel title');
    same(r[4], v.status || '—', 'status line');
    same(r[5], primaryCell(v.primary), 'primary action');
    const next = /`([a-z]+)`/.exec(r[6]);
    assert.ok(next, 'the Result cell must start with a state id');
    same(afterPrimary(ui), next[1], 'state after the primary action or the next event');
    if (v.primary && v.chip && !v.overlay && !v.primary.disabled) assert.ok(labels(v.panelActions).includes(v.primary.label), 'the chip panel offers the same action as About');
  });
});
check('every line of body copy quoted in the spec is on the boards', () => {
  const parts = block('state-copy').split(/^#### /m).slice(1);
  same(list(parts.map(p => unTick(p.split('\n')[0].trim()))), list(M.fixtureIds()), 'copy sections');
  let n = 0;
  parts.forEach(p => {
    const id = unTick(p.split('\n')[0].trim());
    const ui = at(id);
    const hay = M.text(M.html.launcher(ui)) + ' ' + M.text(M.html.about(ui));
    p.split('\n').filter(l => l.startsWith('> ')).forEach(l => {
      n += 1;
      assert.ok(hay.includes(l.slice(2).trim()), `${id}: not in the mock: ${l.slice(2)}`);
    });
  });
  assert.ok(n >= M.fixtureIds().length, 'expected quoted copy for every fixture');
});

section('Mock surfaces');
check('mock.html is self-contained (no http or https reference anywhere)', () => {
  assert.ok(!/https?:\/\//i.test(html), 'found an absolute URL');
  assert.ok(!/<link\b|@import|\bsrc=/i.test(html), 'found an external resource tag');
});
check('page has the state selector, both chrome boards and the About board', () => {
  ['id="rail"', 'id="pickSel"', 'id="fLaunch" data-context="launcher"', 'id="fCube" data-context="cube"', 'id="fSet" data-context="about"', 'id="sim"', 'id="winSeg"', 'id="platSeg"', 'aria-live="polite"', 'aria-live="assertive"']
    .forEach(s => assert.ok(html.includes(s), 'missing ' + s));
});
check('selector (rail and narrow-page select) offers every fixture state', () => {
  const ui = M.createUi();
  const rail = M.html.rail(ui), pick = M.html.pick(ui);
  fixtures.states.forEach(s => {
    assert.ok(rail.includes(`data-state="${s.id}"`), 'rail lacks ' + s.id);
    assert.ok(pick.includes(`<option value="${s.id}"`), 'select lacks ' + s.id);
  });
  ['available', 'blocked', 'verifyfail', 'readonly'].forEach(s => assert.ok(M.html.variant(at(s)).includes('data-seg="variant"'), s + ' has no variant control'));
});
check('one chrome slot: the chip sits left of the fixed controls in the Launcher and in a Cube', () => {
  M.fixtureIds().filter(id => CHIP_STATES.includes(id.split('.')[0]) && id !== 'available.dismissed').forEach(id => {
    const ui = at(id);
    const L = M.html.launcher(ui), C = M.html.cube(ui);
    const order = (h, marks) => marks.map(m => h.indexOf(m));
    const l = order(L, ['data-slot="update-chip"', 'data-chip="L"', '<b>Connect</b>', '<span>Settings</span>']);
    const c = order(C, ['data-slot="update-chip"', 'data-chip="C"', 'class="ico"', '<b>Connect</b>', '<span>Settings</span>']);
    [l, c].forEach(o => assert.ok(o.every((x, i) => x >= 0 && (i === 0 || x > o[i - 1])), id + ': wrong slot order'));
    const norm = h => chipIn(h).replace(/data-chip="[LC]"/, '').replace(/aria-controls="pop-[LC]"/, '').replace(/aria-expanded="(true|false)"/, '');
    same(norm(L), norm(C), id + ' chip in both contexts');
  });
});
check('chrome shows nothing when up to date, checking, offline or dismissed', () => {
  QUIET_STATES.concat(['available.dismissed']).forEach(id => {
    const ui = at(id);
    assert.ok(!chipIn(M.html.launcher(ui)) && !chipIn(M.html.cube(ui)), id + ' draws a chip');
    same(d(ui).navDot, id === 'available.dismissed', id + ' About dot');
  });
});
check('chip labels and tones match the design', () => {
  const want = { available: ['Update available', 'plain'], downloading: ['Updating 42%', 'plain'], verifying: ['Verifying update', 'plain'], ready: ['Restart to update', 'ready'], blocked: ['Restart to update', 'ready'], paused: ['Update paused', 'warn'], verifyfail: ['Update blocked', 'bad'], readonly: ['Update available', 'plain'], rolledback: ['Update didn’t install', 'warn'] };
  Object.entries(want).forEach(([s, [label, tone]]) => { const c = d(at(s)).chip; same(c.label, label, s); same(c.tone, tone, s + ' tone'); });
});
check('About: Software update and the automatic-check toggle sit above Build provenance, keeping Download Stats', () => {
  const A = M.html.about(at('idle'));
  const o = ['COINCUBE Desktop version', 'data-row="software-update"', 'data-row="auto-check"', 'data-row="build-provenance"', 'data-row="component-versions"', 'data-row="download-stats"', 'data-row="open-source-licenses"'].map(m => A.indexOf(m));
  assert.ok(o.every((x, i) => x >= 0 && (i === 0 || x > o[i - 1])), 'row order');
  assert.ok(/IP address and the version it runs/.test(M.text(A)), 'toggle says what the server sees');
  assert.ok(/id="autochk"[^>]* checked/.test(A), 'toggle on');
  assert.ok(!/id="autochk"[^>]* checked/.test(M.html.about(at('autooff'))), 'toggle off in autooff');
  assert.ok(M.text(A).includes('Download Stats') && M.text(A).includes('View Download Stats'), 'Download Stats row preserved');
});
check('About: Component versions toggles and shows lockstep daemon, Spark bridge and coincube-mcp numbers after update', () => {
  const ui = at('idle');
  let A = M.html.about(ui);
  assert.ok(/data-do="toggleComponents"[^>]*aria-expanded="false"/.test(A), 'collapsed by default');
  assert.ok(!A.includes('data-component="coincubed"'), 'component rows hidden when collapsed');
  go(ui, 'toggleComponents');
  A = M.html.about(ui);
  assert.ok(/data-do="toggleComponents"[^>]*aria-expanded="true"/.test(A), 'expanded after toggle');
  ['coincubed', 'coincube-spark-bridge', 'coincube-mcp'].forEach(c => {
    assert.ok(new RegExp(`data-component="${c}"[\\s\\S]*?<span class="ctl val">${CUR.replace(/\./g, '\\.')}</span>`).test(A), `${c} shows ${CUR}`);
  });
  go(ui, 'toggleComponents');
  assert.ok(/data-do="toggleComponents"[^>]*aria-expanded="false"/.test(M.html.about(ui)), 'collapsed again');

  const u2 = at('ready');
  go(u2, 'restart'); go(u2, 'advance');
  const A2 = M.html.about(u2);
  assert.ok(/data-do="toggleComponents"[^>]*aria-expanded="true"/.test(A2), 'expanded after update');
  ['coincubed', 'coincube-spark-bridge', 'coincube-mcp'].forEach(c => {
    assert.ok(new RegExp(`data-component="${c}"[\\s\\S]*?<span class="ctl val">${NEW.replace(/\./g, '\\.')}</span>`).test(A2), `${c} shows ${NEW} after restart`);
  });
});
check('narrow window: chip keeps icon, tooltip and accessible name, drops its words, keeps the progress line', () => {
  M.fixtureIds().filter(id => CHIP_STATES.includes(id.split('.')[0]) && id !== 'available.dismissed').forEach(id => {
    const wide = chipIn(M.html.launcher(at(id))), narrow = chipIn(M.html.cube(at(id, { win: 'narrow' })));
    assert.ok(/class="lbl"/.test(wide), id + ': desktop chip has words');
    assert.ok(!/class="lbl"|class="meta"/.test(narrow), id + ': narrow chip still has words');
    assert.ok(/<svg/.test(narrow) && /aria-label="[^"]+"/.test(narrow) && /title="[^"]+"/.test(narrow), id + ': narrow chip lost icon or name');
  });
  assert.ok(/class="bar"/.test(chipIn(M.html.launcher(at('downloading', { win: 'narrow' })))), 'progress line');
  same(/aria-label="([^"]+)"/.exec(chipIn(M.html.launcher(at('available', { win: 'narrow' }))))[1], `Update available: COINCUBE ${NEW}`, 'accessible name');
});

section('Checks: manual and silent background');
check('manual check that finds a release: Checking… in About only, then the chip appears', () => {
  const ui = at('idle', { release: 'newer' });
  go(ui, 'check');
  same(ui.state, 'manual', 'state'); same(d(ui).chip, null, 'chip while checking');
  same(d(ui).primary.label, 'Checking…', 'button'); same(d(ui).primary.disabled, true, 'button disabled');
  go(ui, 'advance');
  same(ui.state, 'available', 'state'); same(d(ui).chip.label, 'Update available', 'chip');
  same(ui.announce.text, 'Update available', 'announcement'); same(ui.announce.level, 'polite', 'politeness');
  same(ui.file, 'none', 'nothing downloads by itself');
});
check('manual check with nothing newer returns to up to date with a fresh time', () => {
  const ui = at('offline', { network: 'online', release: 'none' });
  go(ui, 'check'); go(ui, 'advance');
  same(ui.state, 'idle', 'state'); same(d(ui).status, `COINCUBE is up to date. Checked ${fixtures.clock.checkedNow}.`, 'status');
});
check('manual check offline: result stays in About with Try again; no chip; last-check date unchanged', () => {
  const ui = at('idle', { network: 'offline', release: 'newer' });
  const before = ui.lastChecked = fixtures.clock.checkedBefore;
  go(ui, 'check'); go(ui, 'advance');
  same(ui.state, 'offline', 'state'); same(d(ui).chip, null, 'chip');
  same(d(ui).status, `Couldn’t reach the update server. Last checked ${before}.`, 'status');
  same(d(ui).primary.label, 'Try again', 'action');
  env(ui, 'network', 'online'); go(ui, 'check'); go(ui, 'advance');
  same(ui.state, 'available', 'retry after reconnecting');
});
check('background check is silent while running and opens no panel when it finds a release', () => {
  const ui = at('idle', { release: 'newer' });
  go(ui, 'backgroundCheck');
  same(ui.state, 'background', 'state'); same(d(ui).chip, null, 'chip while checking');
  go(ui, 'advance');
  same(ui.state, 'available', 'state');
  assert.ok(chipIn(M.html.launcher(ui)) && chipIn(M.html.cube(ui)), 'chip in both contexts');
  assert.ok(!M.html.launcher(ui).includes('data-pop=') && !M.html.cube(ui).includes('data-pop='), 'panel stays closed');
});
check('failed background check is silent: no chip, no offline state, only the stale date', () => {
  const ui = at('idle', { network: 'offline' });
  ui.lastChecked = fixtures.clock.checkedBefore;
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(ui.state, 'idle', 'state'); same(d(ui).chip, null, 'chip'); same(ui.announce.text, 'Showing state: Up to date', 'no new announcement');
  assert.ok(d(ui).status.includes(fixtures.clock.checkedBefore), 'stale date shown');
});
check('failed background check from offline or updated preserves that status and the Updated toast', () => {
  const off = at('offline');
  const offN = off.announce.n;
  go(off, 'backgroundCheck');
  same(off.state, 'background', 'offline starts background check'); same(d(off).chip, null, 'no chip');
  go(off, 'advance');
  same(off.state, 'offline', 'failed background check keeps offline state');
  same(d(off).status, `Couldn’t reach the update server. Last checked ${fixtures.clock.checkedBefore}.`, 'offline status preserved');
  same(d(off).primary.label, 'Try again', 'Try again preserved');
  same(d(off).chip, null, 'no chip'); same(off.announce.n, offN, 'silent');
  env(off, 'network', 'online'); env(off, 'release', 'none');
  go(off, 'backgroundCheck'); go(off, 'advance');
  same(off.state, 'idle', 'successful background check clears offline to idle');
  same(d(off).status, `COINCUBE is up to date. Checked ${fixtures.clock.checkedNow}.`, 'fresh check time');
  const offAuto = at('offline');
  go(offAuto, 'backgroundCheck'); go(offAuto, 'toggleAuto', { on: false });
  same(offAuto.state, 'offline', 'turning auto off during background check restores offline'); same(offAuto.auto, false, 'auto off');

  const upd = at('updated', { network: 'offline' });
  const updN = upd.announce.n;
  go(upd, 'backgroundCheck');
  same(upd.state, 'background', 'updated starts background check');
  same(d(upd).toast, true, 'background check does not clear the Updated toast');
  go(upd, 'advance');
  same(upd.state, 'updated', 'failed background check keeps updated state');
  same(d(upd).status, `Updated to ${NEW} ${fixtures.clock.updatedAt}. COINCUBE is up to date.`, 'Updated status preserved');
  same(d(upd).toast, true, 'Updated toast preserved after failed background check');
  same(d(upd).chip, null, 'no chip'); same(upd.announce.n, updN, 'silent');

  const updQuiet = at('updated', { network: 'offline' });
  go(updQuiet, 'dismissToast');
  go(updQuiet, 'backgroundCheck'); go(updQuiet, 'advance');
  same(updQuiet.state, 'updated', 'failed background check keeps updated state when toast already hidden');
  same(d(updQuiet).toast, false, 'dismissed toast stays hidden');

  const updNone = at('updated', { network: 'online', release: 'none' });
  go(updNone, 'backgroundCheck'); go(updNone, 'advance');
  same(updNone.state, 'updated', 'online background check with nothing newer keeps updated state');
  same(d(updNone).status, `Updated to ${NEW} ${fixtures.clock.updatedAt}. COINCUBE is up to date.`, 'Updated status kept');
  same(d(updNone).toast, true, 'toast kept until dismissed or expired');

  const updLater = at('updated', { network: 'online', release: 'later' });
  go(updLater, 'backgroundCheck'); go(updLater, 'advance');
  same(updLater.state, 'available', 'background check from updated surfaces a newer release');
  same(d(updLater).toast, false, 'Updated toast cleared when newer release is offered');
  same(d(updLater).panelTitle, `COINCUBE ${fixtures.app.later.version} is available`, 'panel title names newer release');
  assert.ok(!M.html.launcher(updLater).includes('data-pop=') && !M.html.cube(updLater).includes('data-pop='), 'panel stays closed');

  const updAuto = at('updated');
  go(updAuto, 'backgroundCheck'); go(updAuto, 'toggleAuto', { on: false });
  same(updAuto.state, 'updated', 'turning auto off during background check restores updated'); same(d(updAuto).toast, true, 'toast preserved');

  const updQuit = at('updated');
  go(updQuit, 'backgroundCheck'); go(updQuit, 'relaunch');
  same(updQuit.state, 'idle', 'relaunch during background check from updated returns to idle'); same(d(updQuit).toast, false, 'toast cleared on relaunch');
});
check('automatic checks off: no background check runs; manual check still works; toggle returns to idle', () => {
  const ui = at('idle');
  go(ui, 'toggleAuto', { on: false });
  same(ui.state, 'autooff', 'state');
  go(ui, 'backgroundCheck');
  same(ui.rejected, true, 'background check refused'); same(ui.state, 'autooff', 'state unchanged');
  go(ui, 'check'); same(ui.state, 'manual', 'manual check');
  go(ui, 'advance'); same(ui.state, 'autooff', 'back to automatic checks off');
  go(ui, 'toggleAuto', { on: true }); same(ui.state, 'idle', 'toggle on');
});

section('Update available and remind later');
check('available: highlights, release notes link, Download update and Not now', () => {
  const v = d(at('available'));
  fixtures.app.highlights.forEach(h => { assert.ok(v.panelText.includes(h), 'panel lacks highlight'); assert.ok(v.aboutText.includes(h), 'About lacks highlight'); });
  same(list(labels(v.panelActions)), list(['Release notes', 'Download update', 'Not now']), 'panel actions');
  same(v.panelActions[0].ext, 'release-notes', 'release notes leave the app');
});
check('Not now hides the chip in both contexts; About keeps the update, its dot and Download', () => {
  const ui = at('available');
  go(ui, 'notNow');
  same(M.fixtureId(ui), 'available.dismissed', 'fixture');
  assert.ok(!chipIn(M.html.launcher(ui)) && !chipIn(M.html.cube(ui)), 'chip hidden');
  same(d(ui).navDot, true, 'About dot'); same(d(ui).primary.label, 'Download update', 'About action');
  same(d(ui).status, `COINCUBE ${NEW} is available. You have ${CUR}.`, 'status');
});
check('the chip returns on the next launch; downloading from About also brings it back', () => {
  const ui = at('available.dismissed');
  go(ui, 'relaunch'); same(M.fixtureId(ui), 'available.shown', 'after relaunch');
  const u2 = at('available.dismissed');
  go(u2, 'download'); same(u2.state, 'downloading', 'state'); same(d(u2).chip.label, 'Updating 42%', 'chip');
});
const LATER = fixtures.app.later.version;
const noPanel = ui => assert.ok(!M.html.launcher(ui).includes('data-pop=') && !M.html.cube(ui).includes('data-pop='), 'panel stays closed');
const hidden = (ui, what) => assert.ok(!chipIn(M.html.launcher(ui)) && !chipIn(M.html.cube(ui)), what + ': chip must stay hidden');
function dailyCheck(ui){
  go(ui, 'backgroundCheck'); same(ui.rejected, false, 'daily check accepted');
  go(ui, 'advance'); same(ui.rejected, false, 'daily check answered');
}
check('24 hours after Not now the chip returns by itself in both contexts, with the panel closed', () => {
  const ui = at('available');
  go(ui, 'notNow'); hidden(ui, 'after Not now');
  go(ui, 'advance');
  same(ui.rejected, false, 'the 24 hours are a simulated event'); same(M.fixtureId(ui), 'available.shown', 'fixture');
  assert.ok(chipIn(M.html.launcher(ui)) && chipIn(M.html.cube(ui)), 'chip in both contexts'); noPanel(ui);
  same(ui.announce.text, 'Update available', 'announcement'); same(ui.announce.level, 'polite', 'politeness');
  same(ui.file, 'none', 'nothing downloads by itself');
  go(ui, 'advance'); same(ui.rejected, true, 'nothing else is pending once the chip is back');
});
check('daily check after Not now: the same release leaves the chip hidden; a newer release brings it back', () => {
  const ui = at('available.dismissed');
  go(ui, 'backgroundCheck');
  same(ui.rejected, false, 'daily check accepted'); same(M.fixtureId(ui), 'available.dismissed', 'silent while it runs'); hidden(ui, 'while checking');
  go(ui, 'backgroundCheck'); same(ui.rejected, true, 'one check at a time');
  const n = ui.announce.n;
  go(ui, 'advance');
  same(M.fixtureId(ui), 'available.dismissed', 'same release'); hidden(ui, 'same release'); same(ui.announce.n, n, 'silent');
  env(ui, 'network', 'offline'); dailyCheck(ui);
  same(M.fixtureId(ui), 'available.dismissed', 'unreachable server'); same(ui.announce.n, n, 'silent');
  env(ui, 'network', 'online'); env(ui, 'release', 'later'); dailyCheck(ui);
  same(M.fixtureId(ui), 'available.shown', 'newer release'); noPanel(ui);
  const v = d(ui);
  same(v.chip.name, `Update available: COINCUBE ${LATER}`, 'chip names the newer version');
  same(v.status, `COINCUBE ${LATER} is available. You have ${CUR}.`, 'status');
  fixtures.app.later.highlights.forEach(h => assert.ok(v.aboutText.includes(h), 'About shows the newer highlights'));
  assert.ok(!v.aboutText.includes(fixtures.app.highlights[0]), 'the older highlights are gone');
  same(ui.announce.text, 'Update available', 'announcement'); same(ui.file, 'none', 'nothing downloads by itself');
});
check('the newer release installs like any other, and is not offered again afterwards', () => {
  const ui = at('available.dismissed', { release: 'later' });
  dailyCheck(ui);
  go(ui, 'download'); go(ui, 'advance'); go(ui, 'advance'); go(ui, 'restart'); go(ui, 'advance');
  same(ui.state, 'updated', 'state'); same(d(ui).version, LATER, 'installed version'); same(d(ui).panelTitle, `COINCUBE updated to ${LATER}`, 'toast');
  go(ui, 'check'); go(ui, 'advance'); same(ui.state, 'idle', 'nothing newer than the version just installed');
  const u2 = at('updated', { release: 'later' });
  go(u2, 'check'); go(u2, 'advance');
  same(d(u2).status, `COINCUBE ${LATER} is available. You have ${NEW}.`, 'a later release after an update names both versions');
});
check('no daily check starts while an update is downloading, staged or installing, or with automatic checks off', () => {
  ['downloading', 'paused', 'verifying', 'ready', 'blocked', 'restarting', 'rolledback'].forEach(s => {
    const ui = at(s); go(ui, 'backgroundCheck');
    same(ui.rejected, true, s + ' refuses'); same(ui.state, s, s + ' unchanged');
  });
  const ui = at('available.dismissed');
  go(ui, 'backgroundCheck'); go(ui, 'toggleAuto', { on: false });
  go(ui, 'backgroundCheck'); same(ui.rejected, true, 'no background check with automatic checks off');
  go(ui, 'advance'); same(M.fixtureId(ui), 'available.shown', 'the 24 hours still bring the chip back');
});

section('Download, cancel and offline retry');
check('download runs in the background with progress on the chip and in About', () => {
  const ui = at('available');
  go(ui, 'download');
  const v = d(ui);
  same(ui.state, 'downloading', 'state'); same(ui.file, 'partial', 'file'); same(v.chip.progress, true, 'chip progress line');
  assert.ok(/role="progressbar"[^>]*aria-valuenow="42"/.test(M.html.launcher(ui)), 'panel progress bar');
  assert.ok(/role="progressbar"[^>]*aria-valuenow="42"/.test(M.html.about(ui)), 'About progress bar');
  same(v.version, CUR, 'installed version unchanged');
});
check('downloading chip accessible name omits percentages; progress bars carry aria-valuenow', () => {
  ['desktop', 'narrow'].forEach(win => {
    const ui = at('downloading', { win });
    same(d(ui).chip.name, `Downloading COINCUBE ${NEW}`, `${win} chip accessible name`);
    [M.html.launcher(ui), M.html.cube(ui)].forEach((board, idx) => {
      const chip = chipIn(board);
      const label = /aria-label="([^"]+)"/.exec(chip);
      assert.ok(label, `${win} board ${idx} chip aria-label`);
      same(label[1], `Downloading COINCUBE ${NEW}`, `${win} board ${idx} aria-label`);
      assert.ok(!/%|percent/i.test(label[1]) && !label[1].includes(String(fixtures.download.percent)), `${win} board ${idx} aria-label must not announce percentages`);
    });
  });
});
check('Cancel download: one click, no confirmation, partial file deleted, back to available', () => {
  const ui = at('downloading');
  same(list(labels(d(ui).panelActions)), list(['Cancel download']), 'panel actions');
  go(ui, 'cancel');
  same(ui.state, 'available', 'state'); same(ui.file, 'none', 'partial file'); same(ui.rejected, false, 'accepted');
  go(ui, 'cancel'); same(ui.rejected, true, 'nothing left to cancel');
});
check('connection drops mid-download: paused in warn tone, file kept, resumes by itself or on request', () => {
  const ui = at('downloading');
  env(ui, 'network', 'offline');
  same(ui.state, 'paused', 'state'); same(ui.file, 'partial', 'file kept'); same(d(ui).chip.tone, 'warn', 'tone');
  same(ui.announce.text, 'Download stopped', 'announcement');
  go(ui, 'advance'); same(ui.rejected, true, 'still offline');
  env(ui, 'network', 'online'); same(ui.state, 'downloading', 'auto resume');
  const u2 = at('paused'); go(u2, 'resume'); same(u2.state, 'downloading', 'Resume download');
  const u3 = at('paused'); go(u3, 'cancel'); same(u3.state, 'available', 'cancel from paused'); same(u3.file, 'none', 'file deleted');
});
check('quitting during a download discards it; the next launch starts from available', () => {
  const ui = at('downloading'); go(ui, 'relaunch');
  same(ui.state, 'available', 'state'); same(ui.file, 'none', 'file');
});

section('Verifying, staging and Restart to update');
check('download → verifying (no actions) → staged; nothing is installed yet', () => {
  const ui = at('downloading');
  go(ui, 'advance');
  same(ui.state, 'verifying', 'state'); same(d(ui).panelActions.length, 0, 'panel actions'); same(d(ui).aboutActions.length, 0, 'About actions');
  go(ui, 'advance');
  same(ui.state, 'ready', 'state'); same(ui.file, 'staged', 'file'); same(ui.announce.text, 'Update ready to install', 'announcement');
  same(d(ui).version, CUR, 'installed version unchanged'); same(d(ui).chip.tone, 'ready', 'chip tone');
});
check('quitting does not install a staged update; Later only closes the panel', () => {
  const ui = at('ready');
  go(ui, 'later'); same(ui.state, 'ready', 'Later'); assert.ok(chipIn(M.html.launcher(ui)), 'chip stays');
  go(ui, 'relaunch');
  same(ui.state, 'ready', 'state after relaunch'); same(d(ui).version, CUR, 'version after relaunch'); same(ui.file, 'staged', 'file');
});
check('only Restart to update installs: restart → restarting → updated, toast once', () => {
  const ui = at('ready');
  const reach = new Set();
  ['advance', 'later', 'relaunch', 'toggleChip', 'escape', 'copy', 'check', 'backgroundCheck', 'download', 'tryAgain'].forEach(t => { const u = at('ready'); go(u, t, { where: 'L' }); reach.add(u.state); });
  same(list(reach), list(['ready']), 'states reachable from ready without Restart to update');
  go(ui, 'restart');
  same(ui.state, 'restarting', 'state'); same(d(ui).overlay, true, 'window-wide screen'); same(d(ui).panelTitle, 'Restarting to update', 'title');
  go(ui, 'advance');
  same(ui.state, 'updated', 'state'); same(d(ui).version, NEW, 'installed version'); same(d(ui).toast, true, 'toast'); same(d(ui).chip, null, 'chip');
  go(ui, 'relaunch'); same(ui.state, 'idle', 'second launch'); same(d(ui).toast, false, 'toast shows once'); same(d(ui).version, NEW, 'version kept');
  go(ui, 'check'); go(ui, 'advance'); same(ui.state, 'idle', 'no update offered for the version just installed');
});
check('Updated toast hides after 10 seconds (Next event) or on close while keeping the Updated status', () => {
  const ui = at('updated');
  same(d(ui).toast, true, 'toast shown on first launch');
  go(ui, 'advance');
  same(ui.rejected, false, '10-second expiry accepted'); same(ui.state, 'updated', 'state stays updated');
  same(d(ui).toast, false, 'toast hidden'); same(d(ui).panelTitle, null, 'no toast title');
  same(d(ui).version, NEW, 'installed version kept');
  assert.ok(!M.html.launcher(ui).includes('class="toast"') && !M.html.cube(ui).includes('class="toast"'), 'toast removed from both contexts');
  go(ui, 'advance'); same(ui.rejected, true, 'nothing else pending once the toast is gone');
});
check('Windows: the installer permission prompt is announced before and during restart, and nowhere on macOS', () => {
  const prompt = 'Windows will ask once for permission';
  ['ready', 'restarting'].forEach(s => {
    assert.ok(M.text(M.html.launcher(at(s, { plat: 'win' }))).includes(prompt), s + ' on Windows');
    assert.ok(!M.text(M.html.launcher(at(s, { plat: 'mac' }))).includes(prompt), s + ' on macOS');
  });
  assert.ok(M.text(M.html.about(at('ready', { plat: 'win' }))).includes('Windows will ask once for permission to run the installer.'), 'About on Windows');
  assert.ok(d(at('rolledback', { plat: 'win' })).panelText.includes('If you said No to the Windows permission prompt, try again and choose Yes.'), 'declined prompt');
});
check('install that does not complete: old version kept, Try again returns to ready', () => {
  const ui = at('ready', { installResult: 'rolledback' });
  go(ui, 'restart'); go(ui, 'advance');
  same(ui.state, 'rolledback', 'state'); same(d(ui).version, CUR, 'version'); same(d(ui).chip.tone, 'warn', 'tone');
  go(ui, 'tryAgain'); same(ui.state, 'ready', 'Try again'); same(ui.file, 'staged', 'file');
});

section('Restart refusal during signing, send/broadcast and Recovery Kit changes');
Object.keys(fixtures.operations).forEach(op => {
  const f = fixtures.operations[op];
  check(`${f.label}: Restart to update is disabled, not hidden; pressing it is refused; it comes back without restarting`, () => {
    const ui = at('ready');
    env(ui, 'op', op);
    same(M.fixtureId(ui), 'blocked.' + op, 'fixture');
    const v = d(ui);
    [v.panelActions, v.aboutActions].forEach(a => { const r = a.find(x => x.label === 'Restart to update'); assert.ok(r, 'button hidden'); same(r.disabled, true, 'button disabled'); });
    same(v.panelTitle, f.title, 'title'); same(v.status, f.status, 'status');
    assert.ok(labels(v.panelActions).includes(f.go) && labels(v.aboutActions).includes(f.go), 'button to go to the operation');
    go(ui, 'restart');
    same(ui.rejected, true, 'refused'); same(ui.state, 'blocked', 'state'); same(d(ui).version, CUR, 'nothing installed');
    env(ui, 'op', 'none');
    same(ui.state, 'ready', 'state when the operation ends'); same(ui.announce.text, 'You can restart to update now.', 'announcement');
    same(d(ui).primary.disabled, false, 'button enabled again');
  });
});
check('state is checked again at action time: an operation that starts as Restart is pressed still blocks it', () => {
  const ui = at('ready');
  env(ui, 'opRace', true); env(ui, 'op', 'send');
  same(ui.state, 'ready', 'the view has not seen the operation'); same(d(ui).primary.disabled, false, 'button still enabled');
  go(ui, 'restart');
  same(ui.rejected, true, 'refused at action time'); same(M.fixtureId(ui), 'blocked.send', 'fixture');
  go(ui, 'advance'); same(ui.state, 'ready', 'operation ends');
  go(ui, 'restart'); same(ui.state, 'restarting', 'restart once nothing is running');
});
check('Try again after a failed install is held by the same guard', () => {
  const ui = at('rolledback', { op: 'kit' });
  go(ui, 'tryAgain'); same(M.fixtureId(ui), 'blocked.kit', 'fixture');
});
check('verification finishing during a sensitive operation holds restart and does not announce ready', () => {
  Object.keys(fixtures.operations).forEach(op => {
    const f = fixtures.operations[op];
    const ui = at('verifying', { op });
    go(ui, 'advance');
    same(M.fixtureId(ui), 'blocked.' + op, op + ' fixture'); same(ui.file, 'staged', op + ' staged');
    same(d(ui).primary.disabled, true, op + ' Restart disabled');
    same(ui.announce.level, 'polite', op + ' politeness');
    same(ui.announce.text, 'Update staged. ' + f.status, op + ' waiting announcement');
    assert.ok(ui.announce.text !== 'Update ready to install', op + ' must not announce ready while held');
    env(ui, 'op', 'none');
    same(ui.state, 'ready', op + ' ready once operation ends');
    same(ui.announce.text, 'You can restart to update now.', op + ' ready announcement');
  });
});

section('Verification failure: no bypass');
const BYPASS = /install|continue|anyway|skip|ignore|override|proceed|trust|restart/i;
function noBypass(ui, allowed){
  const v = d(ui);
  v.panelActions.concat(v.aboutActions).forEach(a => {
    assert.ok(allowed.includes(a.label), 'unexpected action: ' + a.label);
    if (a.label !== 'Download again') assert.ok(!BYPASS.test(a.label), 'bypass wording: ' + a.label);
  });
  ['restart', 'download', 'resume', 'tryAgain', 'cancel', 'later'].forEach(t => {
    const u = at(M.fixtureId(ui)); u.retriesLeft = ui.retriesLeft; u.auto = ui.auto; go(u, t);
    same(u.state, 'verifyfail', t + ' must not leave the failure state'); same(u.file, 'none', t + ' must not bring the file back');
  });
}
check('signature failure: file deleted, assertive warning, no retry and no way to install', () => {
  const ui = at('downloading', { verify: 'signature' });
  go(ui, 'advance'); go(ui, 'advance');
  same(M.fixtureId(ui), 'verifyfail.signature', 'fixture'); same(ui.file, 'none', 'file deleted');
  same(ui.announce.level, 'assertive', 'announced assertively'); same(d(ui).chip.label, 'Update blocked', 'chip'); same(d(ui).version, CUR, 'version');
  noBypass(ui, ['Copy details', 'What this means']);
  go(ui, 'downloadAgain'); same(ui.rejected, true, 'no retry after a signature failure');
  assert.ok(d(ui).panelText.includes('Install COINCUBE only from coincube.io.'), 'caution');
});
check('checksum failure: one Download again, and a second failure removes it', () => {
  const ui = at('downloading', { verify: 'checksum' });
  go(ui, 'advance'); go(ui, 'advance');
  same(M.fixtureId(ui), 'verifyfail.checksum', 'fixture'); same(ui.file, 'none', 'file deleted');
  noBypass(ui, ['Download again', 'Copy details', 'What this means']);
  go(ui, 'downloadAgain'); same(ui.state, 'downloading', 'retry');
  go(ui, 'advance'); go(ui, 'advance');
  same(ui.state, 'verifyfail', 'second failure'); same(ui.file, 'none', 'file deleted again');
  noBypass(ui, ['Copy details', 'What this means']);
  go(ui, 'downloadAgain'); same(ui.rejected, true, 'no second retry');
});
/* A staged file is verified again before every install attempt. `how` reaches that attempt. */
const KIND = { signature: ['Copy details', 'What this means'], checksum: ['Download again', 'Copy details', 'What this means'] };
function rejectedStaged(ui, kind){
  same(M.fixtureId(ui), 'verifyfail.' + kind, 'fixture'); same(ui.file, 'none', 'staged file deleted');
  same(d(ui).version, CUR, 'nothing installed'); same(d(ui).chip.label, 'Update blocked', 'chip');
  same(ui.announce.level, 'assertive', 'announced assertively'); same(ui.announce.text, 'This update failed a security check', 'announcement');
  noBypass(ui, KIND[kind]);
  ['restart', 'tryAgain'].forEach(t => { go(ui, t); same(ui.rejected, true, t + ' refused'); same(ui.state, 'verifyfail', t + ' changes nothing'); same(ui.file, 'none', t + ' must not bring the file back'); });
  go(ui, 'advance'); same(ui.rejected, true, 'no install is in progress'); same(d(ui).version, CUR, 'still nothing installed');
}
Object.keys(KIND).forEach(kind => {
  check(`Try again after a failed install: a staged file that fails its ${kind} check is deleted, and Restart to update is never reached`, () => {
    const ui = at('rolledback', { verify: kind });
    same(ui.file, 'staged', 'file before'); same(d(ui).primary.label, 'Try again', 'action');
    go(ui, 'tryAgain');
    same(ui.rejected, false, 'Try again ran the verification'); assert.ok(ui.state !== 'ready', 'must not report a successful re-verification');
    rejectedStaged(ui, kind);
    const u2 = at('rolledback', { verify: kind, op: 'psbt' });
    go(u2, 'tryAgain'); same(M.fixtureId(u2), 'verifyfail.' + kind, 'verified before the restart guard is consulted');
  });
  check(`Restart to update: a staged file that fails its ${kind} check at the click is deleted and nothing installs`, () => {
    const ui = at('ready', { verify: kind });
    go(ui, 'restart');
    assert.ok(ui.state !== 'restarting', 'must not restart'); rejectedStaged(ui, kind);
    const u2 = at('ready'); go(u2, 'relaunch'); env(u2, 'verify', kind); go(u2, 'restart');
    same(M.fixtureId(u2), 'verifyfail.' + kind, 'a staged file kept across a relaunch is verified again too'); same(u2.file, 'none', 'file');
    const u3 = at('blocked.send', { verify: kind }); go(u3, 'advance'); same(u3.state, 'ready', 'operation ends'); go(u3, 'restart');
    same(M.fixtureId(u3), 'verifyfail.' + kind, 'after a refused restart'); same(d(u3).version, CUR, 'version');
  });
});
check('after a staged file is rejected: checksum allows one new download, signature none; only a download that passes is staged', () => {
  const sig = at('rolledback', { verify: 'signature' }); go(sig, 'tryAgain');
  go(sig, 'downloadAgain'); same(sig.rejected, true, 'no retry after a signature failure'); same(sig.state, 'verifyfail', 'state');
  const ui = at('rolledback', { verify: 'checksum' }); go(ui, 'tryAgain');
  go(ui, 'downloadAgain'); same(ui.state, 'downloading', 'one new download'); go(ui, 'advance'); go(ui, 'advance');
  same(ui.state, 'verifyfail', 'second failure'); go(ui, 'downloadAgain'); same(ui.rejected, true, 'no second retry');
  const u2 = at('rolledback', { verify: 'checksum' }); go(u2, 'tryAgain');
  go(u2, 'downloadAgain'); env(u2, 'verify', 'pass'); go(u2, 'advance'); go(u2, 'advance');
  same(u2.state, 'ready', 'state'); same(u2.file, 'staged', 'file'); go(u2, 'restart'); same(u2.state, 'restarting', 'a verified file restarts');
});
check('a retry that verifies is staged like any other download', () => {
  const ui = at('verifyfail.checksum');
  go(ui, 'downloadAgain'); env(ui, 'verify', 'pass'); go(ui, 'advance'); go(ui, 'advance');
  same(ui.state, 'ready', 'state'); same(ui.file, 'staged', 'file');
});
check('cancelling or quitting during Download again restores the retry budget for a later fresh download; resuming a paused retry keeps it used', () => {
  const c1 = at('verifyfail.checksum');
  go(c1, 'downloadAgain'); go(c1, 'cancel');
  same(c1.state, 'available', 'cancel returns to available'); same(c1.file, 'none', 'partial file deleted');
  go(c1, 'download'); go(c1, 'advance'); go(c1, 'advance');
  same(M.fixtureId(c1), 'verifyfail.checksum', 'new download failed checksum'); same(c1.file, 'none', 'file deleted');
  same(d(c1).primary.label, 'Download again', 'fresh download after cancel still gets one Download again');
  go(c1, 'downloadAgain'); go(c1, 'advance'); go(c1, 'advance');
  same(d(c1).primary, null, 'second consecutive failure still removes Download again');

  const c2 = at('verifyfail.checksum');
  go(c2, 'downloadAgain'); env(c2, 'network', 'offline'); go(c2, 'cancel');
  same(c2.state, 'available', 'cancel from paused returns to available');
  env(c2, 'network', 'online'); go(c2, 'download'); go(c2, 'advance'); go(c2, 'advance');
  same(d(c2).primary.label, 'Download again', 'fresh download after paused cancel still gets Download again');

  const q1 = at('verifyfail.checksum');
  go(q1, 'downloadAgain'); go(q1, 'relaunch');
  same(q1.state, 'available', 'relaunch discards retry download'); same(q1.file, 'none', 'file deleted');
  go(q1, 'download'); go(q1, 'advance'); go(q1, 'advance');
  same(M.fixtureId(q1), 'verifyfail.checksum', 'new download after relaunch failed checksum');
  same(d(q1).primary.label, 'Download again', 'fresh download after relaunch still gets one Download again');

  const r1 = at('verifyfail.checksum');
  go(r1, 'downloadAgain'); env(r1, 'network', 'offline'); same(r1.state, 'paused', 'retry paused');
  go(r1, 'resume'); same(r1.state, 'downloading', 'retry resumed');
  go(r1, 'advance'); go(r1, 'advance');
  same(M.fixtureId(r1), 'verifyfail.checksum', 'resumed retry failed checksum');
  same(d(r1).primary, null, 'resuming a paused retry does not grant an extra retry');

  const ex = exhaustedChecksum();
  go(ex, 'relaunch');
  same(M.fixtureId(ex), 'verifyfail.checksum', 'relaunch after exhausted retry keeps warning');
  same(d(ex).primary, null, 'relaunch after exhausted retry does not restore Download again');
});

section('Verification failure: recovery through a fresh manifest only');
const PROMISE = 'COINCUBE will check again tomorrow.';
function exhaustedChecksum(){
  const ui = at('verifyfail.checksum');
  go(ui, 'downloadAgain'); go(ui, 'advance'); go(ui, 'advance');
  same(M.fixtureId(ui), 'verifyfail.checksum', 'fixture'); same(ui.retriesLeft, 0, 'retry used');
  return ui;
}
function staysRejected(ui){
  same(ui.file, 'none', 'nothing on disk');
  ['restart', 'tryAgain', 'resume'].forEach(t => {
    const before = ui.state;
    go(ui, t);
    same(ui.rejected, true, t + ' refused'); same(ui.state, before, t + ' changes nothing'); same(ui.file, 'none', t + ' must not bring the file back');
  });
}
[['signature failure', () => at('verifyfail.signature')], ['checksum failure with the retry used', exhaustedChecksum]].forEach(([name, start]) => {
  check(`${name}: the promised daily check runs, and a fresh manifest offers the release again with nothing on disk`, () => {
    const ui = start(), kind = ui.vkind;
    assert.ok(d(ui).panelText.includes(PROMISE), 'panel promises the check');
    go(ui, 'backgroundCheck');
    same(ui.rejected, false, 'background check accepted'); same(ui.state, 'verifyfail', 'warning stays while the check runs'); same(d(ui).chip.label, 'Update blocked', 'chip');
    staysRejected(ui);
    go(ui, 'backgroundCheck'); same(ui.rejected, true, 'one check at a time');
    go(ui, 'advance');
    same(M.fixtureId(ui), 'available.shown', 'fresh manifest offers the release'); same(ui.announce.text, 'Update available', 'announcement');
    assert.ok(!M.html.launcher(ui).includes('data-pop='), 'a background result opens no panel');
    assert.ok(!d(ui).status.includes('failed a security check'), 'warning cleared');
    staysRejected(ui);
    go(ui, 'download'); go(ui, 'advance');
    same(ui.state, 'verifying', 'the new download is verified from the start');
    go(ui, 'advance');
    same(M.fixtureId(ui), 'verifyfail.' + kind, 'a download that still fails is rejected again'); same(ui.file, 'none', 'and deleted again'); same(d(ui).version, CUR, 'nothing installed');
  });
});
check('after a fresh manifest, only a new download that passes verification is staged', () => {
  const ui = exhaustedChecksum();
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(ui.state, 'available', 'state'); staysRejected(ui);
  env(ui, 'verify', 'pass');
  go(ui, 'download'); go(ui, 'advance'); go(ui, 'advance');
  same(ui.state, 'ready', 'state'); same(ui.file, 'staged', 'file'); same(d(ui).version, CUR, 'still waits for Restart to update');
});
check('a fresh check that cannot reach the server leaves the warning; a manifest with no release clears it', () => {
  const ui = at('verifyfail.signature', { network: 'offline' });
  const n = ui.announce.n;
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(M.fixtureId(ui), 'verifyfail.signature', 'warning stays'); same(ui.announce.n, n, 'silent'); same(ui.rejected, false, 'not an error');
  go(ui, 'advance'); same(ui.rejected, true, 'nothing else is in progress');
  env(ui, 'network', 'online'); env(ui, 'release', 'none');
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(ui.state, 'idle', 'state'); same(d(ui).chip, null, 'chip'); same(ui.file, 'none', 'file');
});
check('the check after quitting and reopening recovers the same way', () => {
  const ui = at('verifyfail.signature');
  go(ui, 'backgroundCheck'); go(ui, 'relaunch');
  same(ui.state, 'verifyfail', 'warning survives a relaunch'); same(ui.file, 'none', 'file');
  go(ui, 'advance'); same(ui.rejected, true, 'the interrupted check was dropped');
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(ui.state, 'available', 'startup check');
});
check('on a read-only install the fresh check leads to guidance, not a download', () => {
  const ui = at('verifyfail.signature', { install: 'linux-pkg' });
  go(ui, 'backgroundCheck'); go(ui, 'advance');
  same(M.fixtureId(ui), 'readonly.linux-pkg', 'fixture'); same(ui.file, 'none', 'file');
});
check('checksum failure while Download again is offered: backgroundCheck is refused until no retry is left', () => {
  const ui = at('verifyfail.checksum');
  same(d(ui).primary.label, 'Download again', 'Download again is offered');
  go(ui, 'backgroundCheck');
  same(ui.rejected, true, 'backgroundCheck refused while Download again is offered');
  same(M.fixtureId(ui), 'verifyfail.checksum', 'warning stays'); same(ui.origin, null, 'no check started');
  go(ui, 'advance'); same(ui.rejected, true, 'nothing pending'); same(ui.file, 'none', 'nothing on disk');
  go(ui, 'downloadAgain'); go(ui, 'advance'); go(ui, 'advance');
  same(d(ui).primary, null, 'retry now exhausted');
  go(ui, 'backgroundCheck'); same(ui.rejected, false, 'backgroundCheck accepted once no retry is left');
  go(ui, 'advance'); same(M.fixtureId(ui), 'available.shown', 'fresh manifest now offers release');
});
check('automatic checks off: no promise of a daily check; Check for updates fetches the fresh manifest instead', () => {
  const ui = at('verifyfail.signature');
  same(d(ui).primary, null, 'no manual check while the daily check is promised');
  go(ui, 'check'); same(ui.rejected, true, 'manual check not offered with automatic checks on');
  go(ui, 'toggleAuto', { on: false });
  let v = d(ui);
  assert.ok(!v.panelText.includes(PROMISE), 'promise withdrawn');
  assert.ok(v.panelText.includes('Automatic checks are off, so COINCUBE won’t check again by itself.'), 'panel says why');
  same(v.primary.label, 'Check for updates', 'About action'); assert.ok(labels(v.panelActions).includes('Check for updates'), 'panel action');
  noBypass(ui, ['Check for updates', 'Copy details', 'What this means']);
  go(ui, 'backgroundCheck'); same(ui.rejected, true, 'no background check');
  go(ui, 'check');
  same(ui.rejected, false, 'manual check accepted'); same(ui.state, 'verifyfail', 'warning stays while checking');
  v = d(ui); same(v.primary.label, 'Checking…', 'button'); same(v.primary.disabled, true, 'button disabled');
  staysRejected(ui);
  go(ui, 'advance');
  same(M.fixtureId(ui), 'available.shown', 'fixture'); same(ui.file, 'none', 'file');
  assert.ok(M.html.launcher(ui).includes('data-pop="L"'), 'a manual result opens the panel');
  const u2 = at('verifyfail.checksum'); go(u2, 'toggleAuto', { on: false });
  same(d(u2).primary.label, 'Download again', 'Download again comes first'); go(u2, 'check'); same(u2.rejected, true, 'no check while a retry is offered');
  const u3 = exhaustedChecksum(); go(u3, 'toggleAuto', { on: false });
  same(d(u3).primary.label, 'Check for updates', 'after the retry is used');
  go(u3, 'check'); env(u3, 'network', 'offline'); go(u3, 'advance');
  same(u3.state, 'verifyfail', 'an unreachable server leaves the warning'); same(d(u3).primary.label, 'Check for updates', 'it can be pressed again');
});

section('Read-only and package-managed installs: guidance instead of a download');
Object.keys(fixtures.installs).filter(k => k !== 'writable').forEach(k => {
  const r = fixtures.installs[k];
  check(`${r.label}: found before any download; panel explains; no Download action`, () => {
    const ui = at('idle', { release: 'newer', install: k });
    go(ui, 'check'); go(ui, 'advance');
    same(M.fixtureId(ui), 'readonly.' + k, 'fixture'); same(ui.file, 'none', 'nothing downloaded'); same(ui.plat, r.plat, 'platform');
    const v = d(ui);
    same(v.chip.label, 'Update available', 'chip'); same(v.panelTitle, r.title, 'title');
    v.panelActions.concat(v.aboutActions).forEach(a => assert.ok(!/download update|restart/i.test(a.label), 'offers ' + a.label));
    go(ui, 'download'); same(ui.rejected, true, 'download refused'); same(ui.state, 'readonly', 'state');
    go(ui, 'notNow'); same(d(ui).chip, null, 'Not now hides the chip'); same(d(ui).navDot, true, 'About still shows it');
    go(ui, 'relaunch'); same(d(ui).chip, null, 'hidden until a newer version, not just the next launch');
  });
  check(`${r.label}: after Not now, 24 hours and a daily check of the same release keep the chip hidden; a newer release brings it back`, () => {
    const ui = at('readonly.' + k);
    go(ui, 'notNow');
    go(ui, 'advance'); same(ui.rejected, false, 'the 24 hours are a simulated event'); hidden(ui, 'after 24 hours');
    go(ui, 'relaunch'); hidden(ui, 'after a relaunch');
    const n = ui.announce.n;
    dailyCheck(ui); hidden(ui, 'same release'); same(ui.announce.n, n, 'silent');
    env(ui, 'network', 'offline'); dailyCheck(ui); hidden(ui, 'unreachable server');
    same(M.fixtureId(ui), 'readonly.' + k, 'fixture'); same(d(ui).navDot, true, 'About still shows the update');
    env(ui, 'network', 'online'); env(ui, 'release', 'later'); dailyCheck(ui);
    same(M.fixtureId(ui), 'readonly.' + k, 'still guidance, not a download'); noPanel(ui);
    assert.ok(chipIn(M.html.launcher(ui)) && chipIn(M.html.cube(ui)), 'chip back in both contexts');
    const v = d(ui);
    same(v.chip.name, `Update available: COINCUBE ${LATER}`, 'chip names the newer version');
    same(v.status, `COINCUBE ${LATER} is available. ${r.title}.`, 'status'); same(ui.announce.text, 'Update available', 'announcement');
    same(ui.file, 'none', 'nothing downloaded'); go(ui, 'download'); same(ui.rejected, true, 'download refused');
    go(ui, 'notNow'); dailyCheck(ui); hidden(ui, 'the newer release, dismissed in turn');
  });
});
check('package commands: no variant names a command or offers Copy; the guidance is to use the package manager', () => {
  Object.keys(fixtures.installs).forEach(k => {
    const r = fixtures.installs[k];
    assert.ok(!('cmd' in r) && !('cmdPlaceholder' in r), k + ' fixture declares a command');
    if (k === 'writable') return;
    const ui = at('readonly.' + k), v = d(ui);
    assert.ok(!/<code\b|class="cmd"/.test(M.html.launcher(ui) + M.html.cube(ui) + M.html.about(ui)), k + ' draws a command box');
    v.panelActions.concat(v.aboutActions).forEach(a => assert.ok(a.do !== 'copy' && !/^cop/i.test(a.label), k + ' offers ' + a.label));
  });
  const COMMAND = /\bnix[ -](profile|env|upgrade|flake|run|shell)\b|nixos-rebuild|\b(apt|apt-get|dnf|yum|pacman|zypper|flatpak|snap|brew) (install|upgrade|update|refresh|-S)/i;
  [['mock.html', html], ['README.md', readme]].forEach(([name, src]) => { const m = COMMAND.exec(src); assert.ok(!m, name + ' names a package command: ' + (m && m[0])); });
  const nix = d(at('readonly.linux-nix'));
  same(nix.primary, null, 'the Nix variant has nothing to copy or run');
  [nix.panelText, nix.aboutText].forEach(t => assert.ok(t.includes(`Update it with Nix to get ${NEW}.`), 'Nix guidance'));
  assert.ok(!/placeholder/i.test(block('platform-guidance')), 'README platform guidance still describes a placeholder command');
});
check('Windows never shows the read-only state: it updates through its installer', () => {
  const ui = at('readonly.mac-dmg');
  go(ui, 'setPlatform', { value: 'win' });
  same(ui.state, 'available', 'state'); same(ui.env.install, 'writable', 'install');
  assert.ok(!Object.values(fixtures.installs).some(r => r.plat === 'win'), 'no Windows read-only fixture');
});

section('Page wiring, driven through stand-in DOM objects (no browser)');
/* Runs the page half of the mock script against minimal stand-ins for document and window,
   then fires the same events a click, key press or control change would. It proves the
   handlers reach the model and repaint every board; it does not lay anything out. */
function openPage(hash){
  const els = {}, handlers = {}, timers = [], timerDelays = [], activeTimers = new Set(), calls = { theme: null, hash: null };
  const el = id => els[id] || (els[id] = { id, innerHTML: '', textContent: '', style: {}, dataset: {}, classList: { toggle(){} }, querySelector(){ return null; }, getBoundingClientRect(){ return { left: 0, width: 0 }; }, focus(){} });
  el('fixtures').textContent = fixturesSrc[1];
  const page = {
    document: { getElementById: el, querySelector(){ return null; }, querySelectorAll(){ return []; }, addEventListener(t, f){ handlers[t] = f; }, activeElement: null, body: null,
      documentElement: { setAttribute(k, v){ calls.theme = v; }, removeAttribute(){ calls.theme = null; } } },
    window: { addEventListener(){} },
    location: { hash: hash || '' },
    history: { replaceState(a, b, h){ calls.hash = h; } },
    localStorage: { getItem(){ return null; }, setItem(){} },
    setTimeout(f, ms){ const id = timers.length + 1; timers.push(f); timerDelays.push(ms); activeTimers.add(id); return id; },
    clearTimeout(id){ activeTimers.delete(id); }
  };
  vm.runInNewContext(scriptSrc[1], page, { filename: 'mock.html#mock-script' });
  const target = props => {
    const t = Object.assign({ dataset: {}, disabled: false, textContent: '' }, props);
    t.closest = sel => sel.split(',').some(s => { const m = /^\[data-([a-z]+)(?:="([^"]+)")?\]$/.exec(s.trim()); return m && m[1] in t.dataset && (!m[2] || t.dataset[m[1]] === m[2]); }) ? t : null;
    return t;
  };
  return {
    el, calls, timers, timerDelays, activeTimers,
    click: dataset => handlers.click({ target: target({ dataset }) }),
    change: props => handlers.change({ target: target(props) }),
    key: key => handlers.keydown({ key })
  };
}
check('page opens on the fixture named in the URL and paints the selector, three boards, notes and copy table', () => {
  const p = openPage('#blocked.send');
  same(p.el('stName').textContent, 'Restart refused', 'heading'); same(p.calls.hash, '#blocked.send', 'URL fragment');
  assert.ok(p.el('rail').innerHTML.includes('data-state="blocked" aria-current="true"'), 'rail marks the state');
  assert.ok(p.el('fLaunch').innerHTML.includes('Wait for the payment to send'), 'Launcher panel');
  assert.ok(p.el('fCube').innerHTML.includes('data-chip="C"'), 'Cube chip');
  assert.ok(p.el('fSet').innerHTML.includes('Waiting for a payment from “Spending” to finish broadcasting.'), 'About status');
  assert.ok(p.el('notes').innerHTML.includes('<dt>Re-check</dt>') && p.el('sim').innerHTML.includes('data-env="op"'), 'notes and simulation strip');
  same((p.el('copyTable').innerHTML.match(/<tr>/g) || []).length, M.fixtureIds().length + 1, 'copy table rows');
  same(openPage('#nonsense').el('stName').textContent, 'Update available', 'unknown fragment falls back to the default');
});
check('clicks, the selector, the toggle and Esc reach the model and repaint', () => {
  const p = openPage('');
  p.click({ state: 'idle' });
  same(p.el('stName').textContent, 'Up to date', 'rail click');
  p.click({ do: 'check' });
  assert.ok(p.el('fSet').innerHTML.includes('Checking for updates…'), 'manual check started'); same(p.timers.length, 1, 'check answers by timer');
  p.change({ dataset: { env: 'release' }, value: 'newer' });
  p.timers[0]();
  same(p.el('stName').textContent, 'Update available', 'check result'); same(p.el('live').textContent, 'Update available', 'polite announcement');
  assert.ok(p.el('fLaunch').innerHTML.includes('data-pop="L"'), 'panel open');
  p.key('Escape');
  assert.ok(!p.el('fLaunch').innerHTML.includes('data-pop="L"') && p.el('fLaunch').innerHTML.includes('data-chip="L"'), 'Esc closes the panel, chip stays');
  p.click({ chip: 'C' });
  assert.ok(p.el('fCube').innerHTML.includes('data-pop="C"'), 'chip opens the panel inside a Cube');
  p.click({ do: 'download' }); p.click({ do: 'advance' });
  p.change({ dataset: { env: 'verify' }, value: 'signature' }); p.click({ do: 'advance' });
  same(p.el('stName').textContent, 'Security check failed', 'failed verification'); same(p.el('alert').textContent, 'This update failed a security check', 'assertive announcement');
  p.click({ do: 'backgroundCheck' });
  same(p.el('stName').textContent, 'Security check failed', 'warning stays during the daily check'); assert.ok(p.el('sim').innerHTML.includes('fetching a fresh manifest'), 'daily check reported');
  p.click({ do: 'advance' });
  same(p.el('stName').textContent, 'Update available', 'fresh manifest'); same(p.el('live').textContent, 'Update available', 'polite announcement after the fresh check');
  p.click({ do: 'download' }); p.click({ do: 'advance' }); p.click({ do: 'advance' });
  same(p.el('stName').textContent, 'Security check failed', 'a download that still fails is rejected again');
  p.click({ ext: 'verification-help' }, 'What this means');
  assert.ok(p.el('sim').innerHTML.includes('opens in the system browser'), 'external link only reports');
  p.change({ id: 'pickSel', value: 'idle' });
  p.change({ id: 'autochk', checked: false });
  same(p.el('stName').textContent, 'Automatic checks off', 'toggle off');
  p.change({ name: 'win', value: 'narrow' }); p.change({ id: 'pickSel', value: 'ready' });
  assert.ok(/class="uchip ready icon"/.test(p.el('fLaunch').innerHTML), 'narrow chip');
  p.change({ name: 'plat', value: 'win' });
  assert.ok(p.el('fSet').innerHTML.includes('Windows will ask once for permission to run the installer.'), 'platform switch');
  p.change({ dataset: { race: '' }, checked: true }); p.change({ dataset: { env: 'op' }, value: 'psbt' });
  same(p.el('stName').textContent, 'Ready to restart', 'operation not yet seen');
  p.click({ do: 'restart' });
  same(p.el('stName').textContent, 'Restart refused', 'restart refused at the click');
  p.change({ dataset: { seg: 'variant' }, value: 'kit' });
  assert.ok(p.el('fSet').innerHTML.includes('Finish the Recovery Kit first'), 'variant control');
  p.change({ name: 'theme', value: 'dark' }); same(p.calls.theme, 'dark', 'theme');
});
check('simulation strip: Next event plays the 24-hour reminder, Background check a newer release, and Verification a failed re-check', () => {
  const p = openPage('#available');
  p.click({ do: 'notNow' });
  assert.ok(!p.el('fLaunch').innerHTML.includes('data-chip="L"') && !p.el('fCube').innerHTML.includes('data-chip="C"'), 'chip hidden');
  p.click({ do: 'advance' });
  assert.ok(p.el('fLaunch').innerHTML.includes('data-chip="L"') && p.el('fCube').innerHTML.includes('data-chip="C"'), 'chip back after 24 hours');
  assert.ok(p.el('sim').innerHTML.includes('24 hours passed'), 'event reported');
  p.change({ id: 'pickSel', value: 'readonly' });
  p.click({ do: 'notNow' }); p.click({ do: 'advance' });
  assert.ok(!p.el('fLaunch').innerHTML.includes('data-chip="L"'), 'read-only chip stays hidden after 24 hours');
  assert.ok(p.el('sim').innerHTML.includes(`<option value="later"`), 'the strip offers a release after the one on offer');
  p.change({ dataset: { env: 'release' }, value: 'later' }); p.click({ do: 'backgroundCheck' }); p.click({ do: 'advance' });
  assert.ok(p.el('fLaunch').innerHTML.includes(`Update available: COINCUBE ${LATER}`), 'read-only chip back for the newer release');
  p.change({ id: 'pickSel', value: 'rolledback' });
  p.change({ dataset: { env: 'verify' }, value: 'checksum' }); p.click({ do: 'tryAgain' });
  same(p.el('stName').textContent, 'Security check failed', 'Try again with a failing re-check'); same(p.el('alert').textContent, 'This update failed a security check', 'assertive announcement');
  assert.ok(!p.el('fSet').innerHTML.includes('Restart to update'), 'no restart offered');
});
check('Checking fixture stays selected without auto-advancing; Check for updates uses a timer that select or Next event cancels', () => {
  const p = openPage('');
  p.click({ state: 'manual' });
  same(p.el('stName').textContent, 'Checking, by hand', 'rail selects manual');
  same(p.timers.length, 0, 'rail selection starts no auto-advance timer');
  p.change({ name: 'win', value: 'narrow' });
  p.change({ name: 'plat', value: 'win' });
  p.change({ dataset: { env: 'network' }, value: 'offline' });
  same(p.el('stName').textContent, 'Checking, by hand', 'manual stays selected across control changes');
  same(p.timers.length, 0, 'control changes on the manual fixture start no timer');
  p.change({ id: 'pickSel', value: 'idle' });
  p.change({ id: 'pickSel', value: 'manual' });
  same(p.el('stName').textContent, 'Checking, by hand', 'select picks manual');
  same(p.timers.length, 0, 'select picking manual starts no timer');
  p.click({ do: 'advance' });
  same(p.el('stName').textContent, 'Update available', 'Next event still advances from the manual fixture');
  p.click({ state: 'idle' });
  p.click({ do: 'check' });
  same(p.activeTimers.size, 1, 'Check for updates starts one timer');
  p.change({ dataset: { env: 'release' }, value: 'newer' });
  same(p.activeTimers.size, 1, 'changing simulation env keeps the single running timer');
  p.click({ state: 'manual' });
  same(p.activeTimers.size, 0, 'selecting the manual fixture cancels the pending check timer');
  p.click({ state: 'verifyfail' });
  p.change({ id: 'autochk', checked: false });
  p.click({ do: 'check' });
  same(p.activeTimers.size, 1, 'manual re-check in verifyfail starts a timer');
  p.click({ do: 'advance' });
  same(p.activeTimers.size, 0, 'Next event clears the pending timer');
});
check('page live region announces waiting status when verification finishes during an operation, and Next event hides the Updated toast', () => {
  const p = openPage('#verifying');
  p.change({ dataset: { env: 'op' }, value: 'psbt' });
  p.click({ do: 'advance' });
  same(p.el('stName').textContent, 'Restart refused', 'state is Restart refused');
  same(p.el('live').textContent, 'Update staged. ' + fixtures.operations.psbt.status, 'live region announces held status, not ready');
  p.click({ state: 'updated' });
  assert.ok(p.el('fLaunch').innerHTML.includes('class="toast"'), 'Updated toast initially shown');
  assert.ok(p.el('fSet').innerHTML.includes('data-component="coincube-mcp"'), 'Updated shows Component versions');
  p.click({ do: 'toggleComponents' });
  assert.ok(!p.el('fSet').innerHTML.includes('data-component="coincube-mcp"'), 'Component versions collapses on click');
  p.click({ do: 'toggleComponents' });
  assert.ok(p.el('fSet').innerHTML.includes('data-component="coincube-mcp"'), 'Component versions expands on click');
  p.click({ do: 'advance' });
  assert.ok(!p.el('fLaunch').innerHTML.includes('class="toast"') && !p.el('fCube').innerHTML.includes('class="toast"'), 'Next event hides the Updated toast');
});
section('Late review findings on PR #390 (CDSK-85)');
check("TestLateFinding1: selecting manual leaves ui.state==='manual' with no auto-advance; only check starts the 1.6s timer", () => {
  const ui = M.createUi();
  go(ui, 'select', { state: 'manual' });
  same(ui.rejected, false, 'model select manual accepted');
  same(ui.state, 'manual', 'model ui.state after selecting manual');

  const fromHash = openPage('#manual');
  same(fromHash.calls.hash, '#manual', 'opening #manual leaves ui.state manual');
  same(fromHash.el('stName').textContent, 'Checking, by hand', 'opening #manual heading');
  assert.ok(fromHash.el('fSet').innerHTML.includes('Checking for updates…'), 'opening #manual keeps Checking board drawn');
  same(fromHash.timers.length, 0, 'opening #manual starts no timer');
  same(fromHash.activeTimers.size, 0, 'opening #manual leaves no active timer');

  const p = openPage('');
  const expectManualNoTimer = label => {
    same(p.calls.hash, '#manual', label + ': ui.state stays manual');
    same(p.el('stName').textContent, 'Checking, by hand', label + ': heading stays Checking, by hand');
    assert.ok(p.el('rail').innerHTML.includes('data-state="manual" aria-current="true"'), label + ': rail stays on manual');
    assert.ok(p.el('fSet').innerHTML.includes('Checking for updates…'), label + ': Checking board still drawn');
    same(p.timers.length, 0, label + ': no timer scheduled');
    same(p.activeTimers.size, 0, label + ': no active timer');
  };

  p.click({ state: 'manual' });
  expectManualNoTimer('rail select manual');

  p.click({ state: 'manual' });
  expectManualNoTimer('rail re-select manual when already shown');

  p.change({ id: 'pickSel', value: 'idle' });
  p.change({ id: 'pickSel', value: 'manual' });
  expectManualNoTimer('select dropdown manual');

  /* Non-check actions and a rejected check while on manual must not schedule a timer. */
  p.change({ name: 'win', value: 'narrow' });
  p.change({ name: 'plat', value: 'linux' });
  p.change({ name: 'theme', value: 'dark' });
  p.change({ id: 'autochk', checked: false });
  p.change({ dataset: { env: 'network' }, value: 'offline' });
  p.change({ dataset: { env: 'release' }, value: 'none' });
  p.change({ dataset: { race: '' }, checked: true });
  ['toggleChip', 'backgroundCheck', 'toggleComponents', 'later', 'notNow', 'escape', 'copy', 'download', 'tryAgain', 'restart', 'check'].forEach(action => {
    p.click({ do: action });
  });
  expectManualNoTimer('non-check actions and rejected check on manual');

  const relaunched = openPage('#manual');
  relaunched.click({ do: 'relaunch' });
  same(relaunched.timers.length, 0, 'relaunch on manual starts no timer');
  same(relaunched.activeTimers.size, 0, 'relaunch on manual leaves no active timer');

  /* Selecting fixtures, background checks, and other non-check actions start no timer. */
  fixtures.states.forEach(s => { p.click({ state: s.id }); });
  p.click({ state: 'idle' });
  p.click({ do: 'backgroundCheck' });
  same(p.calls.hash, '#background', 'backgroundCheck enters background');
  p.click({ state: 'available' });
  p.click({ do: 'check' });
  p.click({ do: 'download' });
  p.click({ do: 'cancel' });
  same(p.timers.length, 0, 'non-check actions and fixture selects start no timer');

  /* Only an accepted check action schedules the 1600 ms auto-advance timer. */
  let expectedCount = 0;
  ['idle', 'autooff', 'updated', 'offline'].forEach(start => {
    const release = start === 'updated' ? 'later' : 'newer';
    p.click({ state: start });
    p.change({ dataset: { env: 'network' }, value: 'online' });
    p.change({ dataset: { env: 'release' }, value: release });
    p.click({ do: 'check' });
    expectedCount += 1;
    same(p.calls.hash, '#manual', start + ': check enters manual');
    same(p.timers.length, expectedCount, start + ': check schedules a timer');
    same(p.activeTimers.size, 1, start + ': check leaves one active timer');
    same(p.timerDelays[expectedCount - 1], 1600, start + ': check delay is 1600ms');

    p.change({ dataset: { env: 'release' }, value: release });
    same(p.timers.length, expectedCount, start + ': simulation env change schedules no new timer');
    same(p.activeTimers.size, 1, start + ': simulation env change keeps the single active timer');

    p.click({ do: 'check' });
    same(p.timers.length, expectedCount, start + ': rejected duplicate check schedules no second timer');
    same(p.activeTimers.size, 1, start + ': rejected duplicate check keeps the active timer');

    p.activeTimers.delete(expectedCount);
    p.timers[expectedCount - 1]();
    same(p.calls.hash, '#available.shown', start + ': check timer advances to available');
    same(p.timers.length, expectedCount, start + ': firing timer schedules no follow-up timer');
    same(p.activeTimers.size, 0, start + ': no active timer after firing');
  });

  /* Manual re-check from verifyfail (with automatic checks off) also uses the 1600 ms timer. */
  p.click({ state: 'verifyfail' });
  p.change({ id: 'autochk', checked: false });
  p.click({ do: 'check' });
  expectedCount += 1;
  same(p.timers.length, expectedCount, 'verifyfail: manual check schedules a timer');
  same(p.activeTimers.size, 1, 'verifyfail: one active timer');
  same(p.timerDelays[expectedCount - 1], 1600, 'verifyfail: check delay is 1600ms');
  p.click({ state: 'manual' });
  same(p.calls.hash, '#manual', 'verifyfail -> select manual: ui.state is manual');
  same(p.timers.length, expectedCount, 'verifyfail -> select manual: no new timer scheduled');
  same(p.activeTimers.size, 0, 'verifyfail -> select manual: pending timer cleared');

  /* Selecting manual via rail or pickSel clears a running check timer without restarting it. */
  [
    ['rail', () => p.click({ state: 'manual' })],
    ['pickSel', () => p.change({ id: 'pickSel', value: 'manual' })]
  ].forEach(([via, pickManual]) => {
    p.click({ state: 'idle' });
    p.click({ do: 'check' });
    expectedCount += 1;
    same(p.timers.length, expectedCount, via + ': check started timer');
    same(p.activeTimers.size, 1, via + ': timer active before select');
    same(p.timerDelays[expectedCount - 1], 1600, via + ': check delay is 1600ms');
    pickManual();
    same(p.calls.hash, '#manual', via + ': ui.state stays manual');
    same(p.timers.length, expectedCount, via + ': selecting manual schedules no new timer');
    same(p.activeTimers.size, 0, via + ': selecting manual clears the running timer');
  });

  /* Next event (advance) also clears a pending check timer without scheduling another. */
  p.click({ state: 'idle' });
  p.click({ do: 'check' });
  expectedCount += 1;
  same(p.timers.length, expectedCount, 'advance: check started timer');
  same(p.activeTimers.size, 1, 'advance: timer active before Next event');
  p.click({ do: 'advance' });
  same(p.timers.length, expectedCount, 'advance: Next event schedules no new timer');
  same(p.activeTimers.size, 0, 'advance: Next event clears the pending timer');
});
check('TestLateFinding2: stage announces staged+status when blocked by an operation and ready text only when state stays ready', () => {
  const READY_MSG = 'Update ready to install';
  const expectedStatus = {
    psbt: 'Waiting for signing in “Family Vault” to finish.',
    send: 'Waiting for a payment from “Spending” to finish broadcasting.',
    kit: 'Waiting for your Recovery Kit change to finish.'
  };
  same(list(Object.keys(fixtures.operations)), list(Object.keys(expectedStatus)), 'covered operations');

  /* Spy on every assignment to ui.announce so an intermediate announcement cannot hide behind the last. */
  const heard = ui => {
    const log = []; let cur = ui.announce;
    Object.defineProperty(ui, 'announce', {
      get(){ return cur; },
      set(v){ cur = v; if (v) log.push(v.level + ': ' + v.text); },
      enumerable: true, configurable: true
    });
    return log;
  };

  Object.entries(expectedStatus).forEach(([op, status]) => {
    const want = 'Update staged. ' + status;
    same(fixtures.operations[op].status, status, op + ' fixture status');

    const ui = at('verifying', { verify: 'pass', op });
    const log = heard(ui);
    const beforeN = ui.announce.n;
    go(ui, 'advance');
    same(ui.rejected, false, op + ': stage accepted');
    same(ui.state, 'blocked', op + ': state is blocked');
    same(M.fixtureId(ui), 'blocked.' + op, op + ': fixture id');
    same(ui.file, 'staged', op + ': file is staged');
    same(d(ui).status, status, op + ': announced status matches screen status');
    same(d(ui).primary.disabled, true, op + ': Restart to update disabled');
    same(ui.announce.n, beforeN + 1, op + ': exactly one announcement (no prior ready message)');
    same(list(log), list(['polite: ' + want]), op + ': recorded announcements made by stage');
    same(ui.announce.level, 'polite', op + ': announcement level');
    same(ui.announce.text, want, op + ': announcement text');
    assert.notStrictEqual(ui.announce.text, READY_MSG, op + ': must not announce ready text while blocked');

    /* Leaving blocked later announces that restart is possible, never the ready text. */
    env(ui, 'op', 'none');
    same(ui.state, 'ready', op + ': ready when operation ends');
    same(list(log.slice(1)), list(['polite: You can restart to update now.']), op + ': unblock announcement');
    assert.ok(!log.includes('polite: ' + READY_MSG), op + ': ready text never announced while held or unblocked');

    /* Operation starting during download yields the same single blocked announcement at staging. */
    const dl = at('downloading');
    const dlLog = heard(dl);
    env(dl, 'op', op);
    go(dl, 'advance');
    same(dl.state, 'verifying', op + ': download finished');
    dlLog.length = 0;
    go(dl, 'advance');
    same(dl.state, 'blocked', op + ': blocked when operation began during download');
    same(list(dlLog), list(['polite: ' + want]), op + ': single blocked announcement after download');

    /* When opRace hides the operation at staging time, state stays ready and ready text fires. */
    const race = at('verifying', { verify: 'pass', op, opRace: true });
    const raceLog = heard(race);
    const raceBeforeN = race.announce.n;
    go(race, 'advance');
    same(race.state, 'ready', op + ' opRace: state stays ready');
    same(race.announce.n, raceBeforeN + 1, op + ' opRace: exactly one announcement');
    same(list(raceLog), list(['polite: ' + READY_MSG]), op + ' opRace: ready announcement fires when state stays ready');

    const p = openPage('#verifying');
    p.change({ dataset: { env: 'op' }, value: op });
    p.click({ do: 'advance' });
    same(p.calls.hash, '#blocked.' + op, op + ' page: hash is blocked');
    same(p.el('stName').textContent, 'Restart refused', op + ' page: heading is Restart refused');
    same(p.el('live').textContent, want, op + ' page: polite live region text');
    same(p.el('alert').textContent, '', op + ' page: assertive region untouched');
  });

  /* Ready announcement fires when stage() leaves ui.state==='ready' (no running operation). */
  const clear = at('verifying', { verify: 'pass', op: 'none' });
  const clearLog = heard(clear);
  const clearBeforeN = clear.announce.n;
  go(clear, 'advance');
  same(clear.state, 'ready', 'no op: state stays ready');
  same(clear.file, 'staged', 'no op: file is staged');
  same(clear.announce.n, clearBeforeN + 1, 'no op: exactly one announcement');
  same(list(clearLog), list(['polite: ' + READY_MSG]), 'no op: recorded ready announcement');
  same(clear.announce.level, 'polite', 'no op: announcement level');
  same(clear.announce.text, READY_MSG, 'no op: ready announcement text');

  const pClear = openPage('#verifying');
  pClear.click({ do: 'advance' });
  same(pClear.calls.hash, '#ready', 'no op page: hash is ready');
  same(pClear.el('live').textContent, READY_MSG, 'no op page: polite live region gets ready text');
  same(pClear.el('alert').textContent, '', 'no op page: assertive region untouched');

  /* Failed verification does not stay ready and must not announce the ready text. */
  ['signature', 'checksum'].forEach(kind => {
    const fail = at('verifying', { verify: kind, op: 'none' });
    const failLog = heard(fail);
    go(fail, 'advance');
    same(fail.state, 'verifyfail', kind + ': state is verifyfail');
    assert.ok(!failLog.includes('polite: ' + READY_MSG), kind + ': must not announce ready text');
    assert.notStrictEqual(fail.announce.text, READY_MSG, kind + ': final announcement must not be ready text');
  });
});

section('Spec sections');
check('README records placement, platform guidance, proposals and open questions', () => {
  ['## Placement', '### Launcher / Home', '### Inside an open Cube', '### Settings › This device › About', '### Narrow window', '## State matrix', '## Platform guidance', '## Proposed defaults', '## Open questions', '## Verification']
    .forEach(hd => assert.ok(readme.includes('\n' + hd + '\n'), 'missing heading: ' + hd));
  const g = block('platform-guidance');
  ['disk image', '/Applications', 'package', 'Windows'].forEach(w => assert.ok(g.includes(w), 'platform guidance lacks ' + w));
  const q = block('open-questions');
  ['Tor', 'Automatic-check default', 'restart holds', 'Manifest signing scheme', 'VERIFY.md', 'CDSK-71'].forEach(w => assert.ok(q.includes(w), 'open questions lack ' + w));
});
check('signature scheme is not hardcoded to Ed25519 outside Open questions', () => {
  assert.ok(!/ed25519/i.test(html), 'mock.html should not hardcode Ed25519');
  const outsideQuestions = readme.replace(/<!-- open-questions:begin -->[\s\S]*?<!-- open-questions:end -->/, '');
  assert.ok(!/ed25519/i.test(outsideQuestions), 'README outside Open questions should not hardcode Ed25519');
});

/* ---------- transcript ---------- */
say('');
say(failed ? `${failed} failed, ${passed} passed` : `All ${passed} checks passed.`);
const OUT = path.join(DIR, 'verify-output.txt');
const transcript = lines.join('\n') + '\n';
if (process.argv.includes('--update-output')) {
  if (failed) { console.log('Not writing verify-output.txt while checks fail.'); process.exit(1); }
  fs.writeFileSync(OUT, transcript);
  console.log('Wrote verify-output.txt');
} else if (!failed) {
  const saved = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : null;
  if (saved !== transcript) {
    console.log('verify-output.txt does not match this run. Refresh it with: node docs/design/auto-updater/verify.js --update-output');
    process.exit(1);
  }
  console.log('verify-output.txt matches this run.');
}
process.exit(failed ? 1 : 0);
