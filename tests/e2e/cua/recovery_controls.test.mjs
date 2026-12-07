import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { freshForeground, observedAfterAction, observedTransition, requestFixtureActivation, validReceipt, waitForForeground } from './recovery_controls.mjs';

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
