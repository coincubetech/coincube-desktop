import assert from 'node:assert/strict';
import test from 'node:test';

import { freshForeground, observedTransition, validReceipt } from './recovery_controls.mjs';

test('requires fresh, scoped and unambiguous receipt data', () => {
  const now = 10_000;
  const receipt = {
    version: 1, pid: 321, sequence: 10, written_unix_ms: now - 100,
    boot_id: '7c978e3b-6ca4-4e2a-b673-c8028ad4c5f0', owns_foreground: true,
    layout: {ambiguous: false, controls: {}, bounds: {}},
  };
  assert.equal(validReceipt(receipt, 321, now), true);
  assert.equal(validReceipt(receipt, 322, now), false);
  assert.equal(validReceipt(receipt, 321, now + 3000), false);
  assert.equal(validReceipt(receipt, 321, now - 200), false);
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
  const receipt = {written_unix_ms: 1000, owns_foreground: true};
  assert.equal(freshForeground(receipt, 999, 1040), true);
  assert.equal(freshForeground(receipt, 1000, 1040), false);
  assert.equal(freshForeground(receipt, 999, 1300), false);
  assert.equal(freshForeground({ ...receipt, owns_foreground: false }, 999, 1040), false);
});
