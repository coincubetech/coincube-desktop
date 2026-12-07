import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { pressPublicRecoveryControl } from './recovery_controls.mjs';

async function fixture(t) {
  const profile = await fs.realpath(await fs.mkdtemp(path.join(tmpdir(), 'recovery-control-')));
  t.after(() => fs.rm(profile, {recursive: true}));
  const file = path.join(profile, 'qa-public-recovery-controls.json');
  const pid = 123;
  let sequence = 0;
  async function snapshot({
    stage = 'launcher', focus = false, now = Date.now(), observed = pid,
    controls = stage === 'launcher' ? {open_restore: {focused: focus}} : {},
    viewport = null,
  } = {}) {
    const layout = {
      stage, ambiguous: false, controls, scale: 1,
      bounds: {x: 0, y: 0, width: 1024, height: 768},
      advisory_viewport: viewport,
    };
    const receipt = {version: 1, pid: observed, sequence: sequence++, written_unix_ms: now, layout};
    await fs.writeFile(file, JSON.stringify(receipt), {mode: 0o600});
  }
  return {snapshot, profile, pid};
}

test('selects public Restore only after matching live focus and proves the next view', async t => {
  const {snapshot, profile, pid} = await fixture(t);
  await snapshot();
  const keys = [];
  const app = {
    async pressKey(key) {
      keys.push(key);
      await snapshot(key === 'Tab' ? {focus: true} : {stage: 'restore_hub'});
    },
    async getAXState(options) { assert.deepEqual(options, {emit: false}); },
  };
  const result = await pressPublicRecoveryControl({app, profile, pid, role: 'open_restore'});
  assert.deepEqual(keys, ['Tab', 'Return']);
  assert.deepEqual(result, {role: 'open_restore', from: 'launcher', to: 'restore_hub'});
});

test('stale, mismatched, and unrecognized controls send no keys', async t => {
  const {snapshot, profile, pid} = await fixture(t);
  const app = {pressKey() { assert.fail('an unverified layout sent a key'); }};
  const attempt = role => pressPublicRecoveryControl({app, profile, pid, role});
  await snapshot({now: Date.now() - 10_000});
  await assert.rejects(attempt('open_restore'), /PUBLIC_CONTROL_UNVERIFIED/);
  await snapshot({observed: pid + 1});
  await assert.rejects(attempt('open_restore'), /PUBLIC_CONTROL_UNVERIFIED/);
  await snapshot({stage: 'restore_hub'});
  await assert.rejects(attempt('open_restore'), /PUBLIC_CONTROL_UNVERIFIED/);
  await assert.rejects(attempt('restore_password'), /PUBLIC_CONTROL_UNVERIFIED/);
});


test('scrolls a public advisory viewport before activating a previously clipped button', async t => {
  const {snapshot, profile, pid} = await fixture(t);
  await snapshot({stage: 'bitbox_advisory', viewport: {x: 10, y: 20, width: 80, height: 130}});
  const events = [];
  const app = {
    async scroll(point, direction, pages) {
      events.push([point, direction, pages]);
      await snapshot({
        stage: 'bitbox_advisory',
        controls: {acknowledge_advisory: {focused: true}},
      });
    },
    async pressKey(key) {
      events.push(key);
      await snapshot({stage: 'choose_testnet'});
    },
    async getAXState() {},
  };
  await pressPublicRecoveryControl({app, profile, pid, role: 'acknowledge_second_advisory'});
  assert.deepEqual(events, [[[50, 85], 'down', 1], 'Return']);
});
