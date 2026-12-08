import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

import { freshForeground, matchesProtectedSpend, nativeExportControl, nativeKitPathField, nativeOpenSelection, nativeSavePanel, observedAfterAction, observedTransition, requestFixtureActivation, sameProtectedKit, validReceipt, waitForForeground, waitForNativeKitPicker } from './recovery_controls.mjs';

test('requires fresh, scoped and unambiguous receipt data', () => {
  const now = 10_000;
  const receipt = {
    version: 1, pid: 321, sequence: 10, written_unix_ms: now - 100, captured_unix_ms: now - 110,
    boot_id: '7c978e3b-6ca4-4e2a-b673-c8028ad4c5f0', owns_foreground: true,
    layout: {ambiguous: false, controls: {}, bounds: {}},
  };
  assert.equal(validReceipt(receipt, 321, now), true);
  assert.equal(validReceipt(receipt, 322, now), false);
  assert.equal(validReceipt(receipt, 321, now + 3000), false);
  assert.equal(validReceipt(receipt, 321, now - 200), false);
  assert.equal(validReceipt({...receipt, captured_unix_ms: now - 2200}, 321, now), false);
  assert.equal(validReceipt({...receipt, captured_unix_ms: now - 95}, 321, now), false);
  assert.equal(validReceipt({...receipt, layout: {...receipt.layout, ambiguous: true}}, 321, now), false);
});

test('only a real false-to-true preference change proves each toggle', () => {
  for (const role of ['developer_mode', 'blake2b_beta']) {
    const off = {stage: 'preferences', [role]: false};
    const on = {stage: 'preferences', [role]: true};
    assert.equal(observedTransition(role, off, on), true);
    assert.equal(observedTransition(role, off, off), false);
    assert.equal(observedTransition(role, on, on), false);
    assert.equal(observedTransition(role, on, off), false);
    assert.equal(observedTransition(role, {stage: 'preferences'}, on), false);
  }
});

test('requires visibility of the newly displayed Developer navigation controls', () => {
  const appearance = {stage: 'preferences', controls: {}};
  const developer = {stage: 'preferences', controls: {developer_mode: {focused: false}}};
  assert.equal(observedTransition('developer_section', appearance, developer), true);
  assert.equal(observedTransition('developer_section', appearance, appearance), false);
});

test('allows transition only from the designated view to its expected result', () => {
  const launcher = {stage: 'launcher'};
  const restore = {stage: 'restore_hub'};
  assert.equal(observedTransition('open_restore', launcher, restore), true);
  assert.equal(observedTransition('open_restore', launcher, launcher), false);
  assert.equal(observedTransition('open_restore', restore, restore), false);
  assert.equal(observedTransition('restore_password', launcher, restore), false);
});

test('requires the selected chain to match the native Testnet choice', () => {
  const networkMenu = {stage: 'network_menu'};
  const ordinary = {stage: 'launcher', chain: 'testnet4'};
  const blake = {stage: 'launcher', chain: 'bitcoin_blake2b_testnet4'};
  assert.equal(observedTransition('select_testnet4', networkMenu, ordinary), true);
  assert.equal(observedTransition('select_testnet4', networkMenu, blake), false);
  assert.equal(observedTransition('select_blake2b_testnet4', networkMenu, ordinary), false);
  assert.equal(observedTransition('select_blake2b_testnet4', networkMenu, blake), true);
});


test('requires a prompt new affirmative native foreground sample before input', () => {
  const receipt = {written_unix_ms: 1010, captured_unix_ms: 1000, owns_foreground: true};
  assert.equal(freshForeground(receipt, 999, 1040), true);
  assert.equal(freshForeground(receipt, 1000, 1040), false);
  assert.equal(freshForeground(receipt, 999, 1300), false);
  assert.equal(freshForeground({ ...receipt, owns_foreground: false }, 999, 1040), false);
});

test('waits for delayed macOS activation and only accepts a fresh foreground capture', async () => {
  let elapsed = 0;
  let requests = 0;
  let verifiedAt;
  const sample = async () => ({
    owns_foreground: elapsed < 80 || elapsed >= 1600,
    captured_unix_ms: elapsed < 80 ? 9990 : 10_000 + elapsed,
    written_unix_ms: 10_000 + elapsed,
  });
  const receipt = await waitForForeground(sample, async () => { requests++; }, async () => { verifiedAt = elapsed; }, {
    wallNow: () => 10_000 + elapsed,
    monotonicNow: () => elapsed,
    pause: async milliseconds => { elapsed += milliseconds; },
  });

  assert.equal(requests, 1);
  assert.equal(verifiedAt, 1600);
  assert.equal(receipt.captured_unix_ms, 11_640);
});

test('persistent background state expires after at most two spaced activation requests', async () => {
  let elapsed = 0;
  const requests = [];
  await assert.rejects(
    waitForForeground(async () => ({owns_foreground: false}), async () => { requests.push(elapsed); }, async () => assert.fail("background window was verified"), {
      monotonicNow: () => elapsed,
      pause: async milliseconds => { elapsed += milliseconds; },
    }),
    /GUI_RECOVERY_PUBLIC_CONTROL_FOREGROUND_UNAVAILABLE/,
  );
  assert.deepEqual(requests, [0, 2000]);
  assert.equal(elapsed, 4000);
});

test('refuses a different or ambiguous AX window even after native foreground returns', async () => {
  let elapsed = 0;
  const sample = async () => ({
    owns_foreground: elapsed >= 800,
    captured_unix_ms: 10_000 + elapsed,
    written_unix_ms: 10_000 + elapsed,
  });
  await assert.rejects(
    waitForForeground(sample, async () => {}, async () => { throw new Error('ambiguous AX window'); }, {
      wallNow: () => 10_000 + elapsed,
      monotonicNow: () => elapsed,
      pause: async milliseconds => { elapsed += milliseconds; },
    }),
    /ambiguous AX window/,
  );
});

test('allows a post-AX foreground publish after delayed activation near the deadline', async () => {
  let elapsed = 0;
  let requests = 0;
  let verifiedAt;
  const sample = async () => {
    if (elapsed < 3960) return {owns_foreground: false};
    const publishedAt = 3960 + Math.floor((elapsed - 3960) / 400) * 400;
    return {
      owns_foreground: true,
      captured_unix_ms: 10_000 + publishedAt,
      written_unix_ms: 10_000 + publishedAt,
    };
  };
  const receipt = await waitForForeground(
    sample,
    async () => { requests++; },
    async () => {
      verifiedAt = elapsed;
      elapsed += 120;
    },
    {
      wallNow: () => 10_000 + elapsed,
      monotonicNow: () => elapsed,
      pause: async milliseconds => { elapsed += milliseconds; },
    },
  );

  assert.equal(requests, 2);
  assert.equal(verifiedAt, 3960);
  assert.equal(receipt.captured_unix_ms, 14_360);
});

test('fails promptly if foreground drops or stalls during post-AX confirmation past the activation deadline', async () => {
  let droppedElapsed = 0;
  let droppedRequests = 0;
  let droppedVerifications = 0;
  await assert.rejects(
    waitForForeground(
      async () => {
        if (droppedElapsed < 3960 || droppedElapsed === 4200) return {owns_foreground: false};
        if (droppedElapsed > 4200) {
          return {owns_foreground: true, captured_unix_ms: 10_000 + droppedElapsed, written_unix_ms: 10_000 + droppedElapsed};
        }
        return {owns_foreground: true, captured_unix_ms: 13_960, written_unix_ms: 13_960};
      },
      async () => { droppedRequests++; },
      async () => {
        droppedVerifications++;
        droppedElapsed += 120;
      },
      {
        wallNow: () => 10_000 + droppedElapsed,
        monotonicNow: () => droppedElapsed,
        pause: async milliseconds => { droppedElapsed += milliseconds; },
      },
    ),
    /GUI_RECOVERY_PUBLIC_CONTROL_FOREGROUND_UNAVAILABLE/,
  );
  assert.equal(droppedRequests, 2);
  assert.equal(droppedVerifications, 1);
  assert.equal(droppedElapsed, 4200);

  let preDeadlineDropElapsed = 0;
  let preDeadlineVerifications = 0;
  await assert.rejects(
    waitForForeground(
      async () => {
        if (preDeadlineDropElapsed === 3800) {
          return {owns_foreground: true, captured_unix_ms: 13_800, written_unix_ms: 13_800};
        }
        if (preDeadlineDropElapsed >= 4000) {
          return {owns_foreground: true, captured_unix_ms: 10_000 + preDeadlineDropElapsed, written_unix_ms: 10_000 + preDeadlineDropElapsed};
        }
        return {owns_foreground: false};
      },
      async () => {},
      async () => { preDeadlineVerifications++; },
      {
        wallNow: () => 10_000 + preDeadlineDropElapsed,
        monotonicNow: () => preDeadlineDropElapsed,
        pause: async milliseconds => { preDeadlineDropElapsed += milliseconds; },
      },
    ),
    /GUI_RECOVERY_PUBLIC_CONTROL_FOREGROUND_UNAVAILABLE/,
  );
  assert.equal(preDeadlineVerifications, 1);
  assert.equal(preDeadlineDropElapsed, 4000);

  let stalledElapsed = 0;
  await assert.rejects(
    waitForForeground(
      async () => (stalledElapsed < 3960
        ? {owns_foreground: false}
        : {owns_foreground: true, captured_unix_ms: 13_960, written_unix_ms: 13_960}),
      async () => {},
      async () => { stalledElapsed += 120; },
      {
        wallNow: () => 10_000 + stalledElapsed,
        monotonicNow: () => stalledElapsed,
        pause: async milliseconds => { stalledElapsed += milliseconds; },
      },
    ),
    /GUI_RECOVERY_PUBLIC_CONTROL_FOREGROUND_UNAVAILABLE/,
  );
  assert.equal(stalledElapsed, 5080);
});
test('renews an expired request for the same live boot without replacing it', async t => {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'coincube-qa-reopen-'));
  t.after(() => fs.rm(profile, {recursive: true, force: true}));
  const bootId = '7c978e3b-6ca4-4e2a-b673-c8028ad4c5f0';
  const request = path.join(profile, `qa-recovery-focus-${bootId}`);
  await fs.writeFile(request, '', {flag: 'wx', mode: 0o600});
  const expired = new Date(Date.now() - 10_000);
  await fs.utimes(request, expired, expired);
  const before = await fs.stat(request);

  await requestFixtureActivation(profile, bootId);
  const renewed = await fs.stat(request);
  assert.equal(renewed.ino, before.ino);
  assert.ok(renewed.mtimeMs > before.mtimeMs);
  assert.equal(renewed.mode & 0o777, 0o600);

  await fs.unlink(request);
  await requestFixtureActivation(profile, bootId);
  assert.equal((await fs.stat(request)).size, 0);
});

test('does not refresh a symlink or an overly broad activation request', async t => {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'coincube-qa-reopen-'));
  t.after(() => fs.rm(profile, {recursive: true, force: true}));
  const bootId = '7c978e3b-6ca4-4e2a-b673-c8028ad4c5f0';
  const request = path.join(profile, `qa-recovery-focus-${bootId}`);
  const unrelated = path.join(profile, 'unrelated');
  await fs.writeFile(unrelated, '', {flag: 'wx', mode: 0o600});
  const before = await fs.stat(unrelated);
  await fs.symlink(unrelated, request);
  await assert.rejects(requestFixtureActivation(profile, bootId));
  assert.equal((await fs.stat(unrelated)).mtimeMs, before.mtimeMs);

  await fs.unlink(request);
  await fs.writeFile(request, '', {flag: 'wx', mode: 0o600});
  await fs.chmod(request, 0o644);
  await assert.rejects(requestFixtureActivation(profile, bootId), /GUI_RECOVERY_PUBLIC_CONTROL_UNVERIFIED/);
});


test('a later sequence cannot report a state captured before the input completes', () => {
  const before = {sequence: 10, captured_unix_ms: 1000};
  const completed = 1200;
  assert.equal(observedAfterAction({sequence: 11, captured_unix_ms: 1160, written_unix_ms: 1201}, before, completed), false);
  assert.equal(observedAfterAction({sequence: 11, captured_unix_ms: 1200, written_unix_ms: 1202}, before, completed), false);
  assert.equal(observedAfterAction({sequence: 10, captured_unix_ms: 1201, written_unix_ms: 1201}, before, completed), false);
  assert.equal(observedAfterAction({sequence: 12, captured_unix_ms: 1201, written_unix_ms: 1201}, before, completed), true);
});


test('restore entry is verified on the selected chain using that chain’s actual path', () => {
  const bitcoin = {stage: 'restore_hub', chain: 'testnet4'};
  const blake2b = {stage: 'restore_hub', chain: 'bitcoin_blake2b_testnet4'};
  const file = {...bitcoin, stage: 'restore_kit_file'};
  const signIn = {...blake2b, stage: 'restore_connect_sign_in'};
  const connect = {...blake2b, stage: 'restore_connect_kit'};
  assert.equal(observedTransition('open_testnet4_kit_file', bitcoin, file), true);
  assert.equal(observedTransition('open_testnet4_kit_file', blake2b, file), false);
  assert.equal(observedTransition('open_blake2b_connect_kit', blake2b, signIn), true);
  assert.equal(observedTransition('open_blake2b_connect_kit', blake2b, connect), true);
  assert.equal(observedTransition('open_blake2b_connect_kit', blake2b, file), false);
  assert.equal(observedTransition('open_blake2b_connect_kit', bitcoin, connect), false);
  assert.equal(observedTransition('open_blake2b_connect_kit', blake2b, {...connect, chain: bitcoin.chain}), false);
  const signedIn = {...signIn, stage: 'restore_connect_signed_in'};
  assert.equal(observedTransition('close_blake2b_connect_sheet', signedIn, blake2b), true);
  assert.equal(observedTransition('close_blake2b_connect_sheet', signIn, blake2b), false);
  assert.equal(observedTransition('close_blake2b_connect_sheet', signedIn, bitcoin), false);
});

test('binds protected input to the exact Cube, chain, file and installer instance', () => {
  const cubeId = '150dbca2-551d-4828-8d93-664857c1a750';
  const fileSha256 = 'a'.repeat(64);
  const fixture = {chain: 'testnet4', cubeId, fileSha256};
  const kit = {instance: 4, cube_sha256: createHash('sha256').update(cubeId).digest('hex'),
    file_sha256: fileSha256, password_empty: true, connect_kit_sha256: null};
  const state = {chain: 'testnet4', kit_restore: kit};
  assert.equal(sameProtectedKit(state, fixture, 4), true);
  assert.equal(sameProtectedKit(state, fixture, 5), false);
  assert.equal(sameProtectedKit(state, {...fixture, fileSha256: 'b'.repeat(64)}), false);
  assert.equal(sameProtectedKit(state, {...fixture, cubeId: '00cd8c28-535a-46f6-be4f-7ed21da36c2d'}), false);
  const cloudState = {chain: 'bitcoin_blake2b_testnet4', kit_restore: {...kit, file_sha256: null}};
  const cloud = {...fixture, chain: 'bitcoin-blake2b-testnet4', fileSha256: null,
    connectKitSha256: 'd'.repeat(64)};
  assert.equal(sameProtectedKit(cloudState, cloud, 4), true);
  assert.equal(sameProtectedKit(cloudState, fixture, 4), false);
  assert.equal(sameProtectedKit(cloudState, {...cloud, fileSha256}, 4), false);
});

test('binds Connect-sealed kit files to header Connect id before open and seed UUID after open', () => {
  const cubeId = '150dbca2-551d-4828-8d93-664857c1a750';
  const headerCubeId = '42';
  const fileSha256 = 'a'.repeat(64);
  const fixture = {chain: 'testnet4', cubeId, headerCubeId, fileSha256};
  const headerHash = createHash('sha256').update(headerCubeId).digest('hex');
  const seedHash = createHash('sha256').update(cubeId).digest('hex');
  const passwordLayout = {
    stage: 'restore_kit_password',
    chain: 'testnet4',
    kit_restore: {
      instance: 4,
      cube_sha256: headerHash,
      file_sha256: fileSha256,
      password_empty: true,
      connect_kit_sha256: null,
    },
  };
  const openedLayout = {
    stage: 'restore_kit_opened',
    chain: 'testnet4',
    kit_restore: {
      instance: 4,
      cube_sha256: seedHash,
      file_sha256: fileSha256,
      password_empty: null,
      connect_kit_sha256: null,
    },
  };
  assert.equal(sameProtectedKit(passwordLayout, fixture, 4), true);
  assert.equal(sameProtectedKit(openedLayout, fixture, 4), true);
  // Password stage must not accept seed UUID when header carries Connect id, and vice versa.
  assert.equal(sameProtectedKit({...passwordLayout, kit_restore: {...passwordLayout.kit_restore, cube_sha256: seedHash}}, fixture, 4), false);
  assert.equal(sameProtectedKit({...openedLayout, kit_restore: {...openedLayout.kit_restore, cube_sha256: headerHash}}, fixture, 4), false);
  assert.equal(sameProtectedKit({...passwordLayout, stage: undefined}, fixture, 4), false);
  // Non-canonical Connect ids or Blake2b header overrides must be refused.
  for (const bad of ['0', '042', '+42', 'not-an-id', '18446744073709551616', 42]) {
    assert.equal(sameProtectedKit(passwordLayout, {...fixture, headerCubeId: bad}, 4), false);
  }
  const cloudLayout = {
    stage: 'restore_kit_password',
    chain: 'bitcoin_blake2b_testnet4',
    kit_restore: {instance: 4, cube_sha256: seedHash, file_sha256: null, password_empty: true, connect_kit_sha256: null},
  };
  assert.equal(sameProtectedKit(cloudLayout, {
    chain: 'bitcoin-blake2b-testnet4', cubeId, headerCubeId, fileSha256: null, connectKitSha256: 'd'.repeat(64),
  }, 4), false);
});

test('refuses a different encrypted Blake2b backup for the same Cube', () => {
  const cubeId = '150dbca2-551d-4828-8d93-664857c1a750';
  const connectKitSha256 = 'd'.repeat(64);
  const fixture = {chain: 'bitcoin-blake2b-testnet4', cubeId, fileSha256: null, connectKitSha256};
  const layout = {chain: 'bitcoin_blake2b_testnet4', stage: 'restore_kit_opened',
    kit_restore: {instance: 4, cube_sha256: createHash('sha256').update(cubeId).digest('hex'),
      file_sha256: null, password_empty: null, connect_kit_sha256: connectKitSha256}};
  assert.equal(sameProtectedKit(layout, fixture, 4), true);
  assert.equal(sameProtectedKit({...layout, kit_restore: {...layout.kit_restore,
    connect_kit_sha256: 'e'.repeat(64)}}, fixture, 4), false);
  assert.equal(sameProtectedKit({...layout, kit_restore: {...layout.kit_restore,
    connect_kit_sha256: null}}, fixture, 4), false);
  assert.equal(sameProtectedKit(layout, {...fixture, connectKitSha256: null}, 4), false);
});


test('binds export to the exact restored Cube, chain and unsigned spend', () => {
  const cubeId = '150dbca2-551d-4828-8d93-664857c1a750';
  const txid = '1'.repeat(64);
  const layout = {stage: 'restore_spend_export', chain: 'testnet4',
    controls: {restore_spend_export: {focused: true}},
    spend_export: {unsigned_txid: txid, cube_sha256: createHash('sha256').update(cubeId).digest('hex')}};
  assert.equal(matchesProtectedSpend(layout, 'testnet4', cubeId, txid), true);
  assert.equal(matchesProtectedSpend(layout, 'bitcoin-blake2b-testnet4', cubeId, txid), false);
  assert.equal(matchesProtectedSpend(layout, 'testnet4', cubeId, '2'.repeat(64)), false);
  assert.equal(matchesProtectedSpend({...layout, controls: {}}, 'testnet4', cubeId, txid), false);
});

test('native save requires one observed enabled control in one window', () => {
  const ax = 'Window: "Save", App: COINCUBE QA.\n0 standard window ID: save-panel\n\t1 button ID: OKButton';
  assert.equal(nativeExportControl(ax, 'OKButton', 'button'), 1);
  assert.throws(() => nativeExportControl(ax + '\n\t2 button ID: OKButton', 'OKButton', 'button'));
  assert.throws(() => nativeExportControl(ax + '\nWindow: "Another", App: COINCUBE QA.', 'OKButton', 'button'));
  assert.throws(() => nativeExportControl(ax + ', disabled', 'OKButton', 'button'));
});


test('identifies the native Save panel as a window or an attached sheet', () => {
  for (const role of ['standard window', 'sheet']) {
    const ax = `Window: "Save", App: COINCUBE QA.
0 ${role} ID: save-panel
	1 button ID: OKButton`;
    assert.equal(nativeSavePanel(ax), 0);
  }
  const unrelated = 'Window: "Save", App: COINCUBE QA.\n0 sheet ID: open-panel';
  assert.throws(() => nativeSavePanel(unrelated));
  const ambiguous = unrelated + '\n1 sheet ID: save-panel\n2 standard window ID: save-panel';
  assert.throws(() => nativeSavePanel(ambiguous));
  assert.throws(() => nativeSavePanel(unrelated + '\n1 sheet ID: save-panel'));
});


test('requires the exact selected file in the native Open sheet', () => {
  const kit = '/private/tmp/testnet4/gui-full.cubekit';
  const row = '  37 text field (selected, settable) URL: file://' + kit + ', Value: gui-full.cubekit';
  const ax = ['Window: "Open", App: COINCUBE QA.', '0 sheet ID: open-panel', row, '  78 button Open, ID: OKButton'].join('\n');
  assert.equal(nativeOpenSelection(ax, kit), 78);
  assert.throws(() => nativeOpenSelection(ax, '/private/tmp/other/gui-full.cubekit'));
  assert.throws(() => nativeOpenSelection(ax.replace('(selected, settable)', '(settable)'), kit));
  assert.throws(() => nativeOpenSelection(ax.replace('ID: open-panel', 'ID: save-panel'), kit));
  assert.throws(() => nativeOpenSelection(ax + '\n' + row, kit));
  assert.throws(() => nativeOpenSelection(ax.replace('  78 button', '78 button'), kit));
  assert.throws(() => nativeOpenSelection(ax.replace(' URL: ', ' Description: URL: '), kit));
  assert.throws(() => nativeOpenSelection(ax + '\n  79 sheet ID: GoToWindow', kit));

  const commaKit = '/private/tmp/case, 1/testnet4/gui-full.cubekit';
  const commaUrl = pathToFileURL(commaKit).href;
  const openPanel = body => ['Window: "Open", App: COINCUBE QA.', '0 sheet ID: open-panel', body, '  78 button Open, ID: OKButton'].join('\n');
  assert.equal(nativeOpenSelection(openPanel(`  37 text field (selected, settable) URL: ${commaUrl}, Value: gui-full.cubekit`), commaKit), 78);
  assert.equal(nativeOpenSelection(openPanel(`  37 text field (selected, settable) ID: NameField, URL: ${commaUrl}, Value: gui-full.cubekit`), commaKit), 78);
  assert.equal(nativeOpenSelection(openPanel(`  37 text field (selected, settable) Value: gui-full.cubekit, URL: ${commaUrl}`), commaKit), 78);
  const tightCommaKit = '/private/tmp/case,1/testnet4/gui-full.cubekit';
  const tightCommaUrl = pathToFileURL(tightCommaKit).href;
  assert.equal(nativeOpenSelection(openPanel(`  37 text field (selected) ID: NameField, URL: ${tightCommaUrl}, Value: gui-full.cubekit`), tightCommaKit), 78);
  assert.throws(() => nativeOpenSelection(openPanel(`  37 text field (selected, settable) URL: ${commaUrl.replaceAll(',', '%2C')}, Value: gui-full.cubekit`), commaKit));
  assert.throws(() => nativeOpenSelection(openPanel(`  37 text field (selected, settable) URL: file:///private/tmp/other/gui-full.cubekit, Value: gui-full.cubekit, URL: ${commaUrl}`), commaKit));
});


test('Go To Folder uses one field inside the bound sheet and reads back the exact path', () => {
  const kit = '/private/tmp/testnet4/gui-full.cubekit';
  const field = `2 text field (settable) Value: ${kit}, ID: PathTextField`;
  const sheet = ['Window: "", App: COINCUBE QA.', '0 sheet ID: GoToWindow'].join('\n');
  assert.equal(nativeKitPathField(sheet + '\n  ' + field, kit), 2);
  assert.equal(nativeKitPathField(sheet + `\n  2 text field (settable) ID: PathTextField, Value: ${kit}`, kit), 2);
  assert.equal(nativeKitPathField(sheet + `\n  2 text field (settable) ID: PathTextField, Value: ${kit}, Placeholder: Path`, kit), 2);
  assert.equal(nativeKitPathField(sheet + `\n  2 text field ID: PathTextField, Value: ${kit}`, kit), 2);
  const commaKit = '/private/tmp/case, 1/testnet4/gui-full.cubekit';
  assert.equal(nativeKitPathField(sheet + `\n  2 text field (settable) ID: PathTextField, Value: ${commaKit}`, commaKit), 2);
  assert.equal(nativeKitPathField(sheet + `\n  2 text field (settable) Value: ${commaKit}, ID: PathTextField`, commaKit), 2);
  assert.throws(() => nativeKitPathField(sheet + `\n  2 text field (settable) ID: PathTextField, Description: Value: ${kit}`, kit));
  assert.throws(() => nativeKitPathField(sheet + `\n  2 text field (settable) ID: PathTextField, Value: /other, Value: ${kit}`, kit));
  assert.throws(() => nativeKitPathField(sheet + '\n' + field, kit));
  assert.throws(() => nativeKitPathField(sheet + '\n  ' + field.replace(kit, kit + '.wrong'), kit));
  assert.throws(() => nativeKitPathField(sheet + '\n  ' + field + '\n  ' + field.replace('2 ', '3 '), kit));
});

test('Go To Folder can be nested under the native Open panel', () => {
  const kit = '/private/tmp/testnet4/gui-full.cubekit';
  const panel = 'Window: "Open", App: COINCUBE QA.\n0 sheet ID: open-panel';
  const sheet = '\n\t1 sheet ID: GoToWindow';
  const field = `2 text field (settable) Value: ${kit}, ID: PathTextField`;
  const ax = panel + sheet + '\n\t\t' + field;

  assert.equal(nativeKitPathField(ax, kit), 2);
  assert.throws(() => nativeKitPathField(ax.replace('ID: open-panel', 'ID: save-panel'), kit));
  assert.throws(() => nativeKitPathField(panel + sheet + '\n\t' + field, kit));
  assert.throws(() => nativeKitPathField(panel + '\n1 sheet ID: GoToWindow\n\t' + field, kit));
});

test('waits through a normal native foreground tick after the picker appears', async () => {
  let elapsed = 0;
  const clocks = {
    wallNow: () => elapsed,
    monotonicNow: () => elapsed,
    pause: async milliseconds => { elapsed += milliseconds; },
  };
  const observe = async () => elapsed >= 200 ? 17 : null;
  const select = target => { if (target === null) throw Error('not shown'); return target; };
  const sample = async () => ({
    written_unix_ms: Math.floor(elapsed / 400) * 400,
    captured_unix_ms: Math.floor(elapsed / 400) * 400,
    owns_foreground: true,
    layout: {stage: 'restore_kit_file', chain: 'testnet4'},
  });

  assert.equal(await waitForNativeKitPicker(observe, sample, select, clocks), 17);
  assert.equal(elapsed, 400);
  elapsed = 0;
  await assert.rejects(waitForNativeKitPicker(observe, async () => ({
    ...await sample(), owns_foreground: false,
  }), select, clocks), /UNVERIFIED/);
  assert.equal(elapsed, 400);
});


test('a late foreground receipt cannot extend the native picker deadline', async () => {
  let elapsed = 0;
  await assert.rejects(waitForNativeKitPicker(async () => 17, async () => {
    elapsed = 4001;
    return {written_unix_ms: elapsed, captured_unix_ms: elapsed, owns_foreground: true,
      layout: {stage: 'restore_kit_file', chain: 'testnet4'}};
  }, value => value, {
    wallNow: () => elapsed,
    monotonicNow: () => elapsed,
    pause: async milliseconds => { elapsed += milliseconds; },
  }), /GUI_RECOVERY_NATIVE_PICKER_UNVERIFIED/);
});

test('a modal that changes during the native foreground wait refuses input', async () => {
  let elapsed = 0;
  let obsolete = false;
  const observe = async () => (obsolete ? null : 17);
  const select = target => { if (target === null) throw Error('picker changed'); return target; };
  const sample = async () => {
    if (elapsed >= 400) obsolete = true;
    const captured = obsolete ? elapsed : 0;
    return {written_unix_ms: captured, captured_unix_ms: captured, owns_foreground: true,
      layout: {stage: 'restore_kit_file', chain: 'testnet4'}};
  };
  await assert.rejects(waitForNativeKitPicker(observe, sample, select, {
    wallNow: () => elapsed,
    monotonicNow: () => elapsed,
    pause: async milliseconds => { elapsed += milliseconds; },
  }), /picker changed/);
});

test('waits for a post-AX foreground tick when observe exceeds the sample age cap', async () => {
  let elapsed = 0;
  let observations = 0;
  const observe = async () => {
    observations++;
    elapsed += 200;
    return 17;
  };
  const sample = async () => {
    const tick = Math.floor(elapsed / 400) * 400;
    return {
      written_unix_ms: tick,
      captured_unix_ms: tick,
      owns_foreground: true,
      layout: {stage: 'restore_kit_file', chain: 'testnet4'},
    };
  };
  const target = await waitForNativeKitPicker(observe, sample, value => value, {
    wallNow: () => elapsed,
    monotonicNow: () => elapsed,
    pause: async milliseconds => { elapsed += milliseconds; },
  });
  assert.equal(target, 17);
  assert.equal(observations, 2);
  assert.equal(elapsed, 800);
});

test('rejects promptly if foreground drops or ticks stall during post-AX picker confirmation', async () => {
  let droppedElapsed = 0;
  await assert.rejects(
    waitForNativeKitPicker(
      async () => { droppedElapsed += 200; return 17; },
      async () => {
        const tick = Math.floor(droppedElapsed / 400) * 400;
        return {
          written_unix_ms: tick,
          captured_unix_ms: tick,
          owns_foreground: droppedElapsed < 640,
          layout: {stage: 'restore_kit_file', chain: 'testnet4'},
        };
      },
      value => value,
      {
        wallNow: () => droppedElapsed,
        monotonicNow: () => droppedElapsed,
        pause: async milliseconds => { droppedElapsed += milliseconds; },
      },
    ),
    /GUI_RECOVERY_PUBLIC_CONTROL_UNVERIFIED/,
  );
  assert.equal(droppedElapsed, 640);

  let stalledElapsed = 0;
  let stalledObservations = 0;
  await assert.rejects(
    waitForNativeKitPicker(
      async () => { stalledObservations++; stalledElapsed += 200; return 17; },
      async () => {
        const tick = stalledElapsed >= 400 ? 400 : 0;
        return {
          written_unix_ms: tick,
          captured_unix_ms: tick,
          owns_foreground: true,
          layout: {stage: 'restore_kit_file', chain: 'testnet4'},
        };
      },
      value => value,
      {
        wallNow: () => stalledElapsed,
        monotonicNow: () => stalledElapsed,
        pause: async milliseconds => { stalledElapsed += milliseconds; },
      },
    ),
    /GUI_RECOVERY_NATIVE_PICKER_UNVERIFIED/,
  );
  assert.equal(stalledObservations, 2);
  assert.equal(stalledElapsed, 4000);
});
