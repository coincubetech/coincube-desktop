/** Navigation smoke for the isolated QA GUI. Only declared public controls can receive keys. */
import { Buffer } from 'node:buffer';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const MAX_RECEIPT_BYTES = 4096;
const MAX_RECEIPT_AGE_MS = 2000;
const MAX_FOCUS_STEPS = 24;
const MAX_ADVISORY_SCROLLS = 6;
const OBSERVATION_ATTEMPTS = 15;
const NAVIGATION = Object.freeze({
  acknowledge_first_advisory: { from: 'coldcard_advisory', to: 'bitbox_advisory', target: 'acknowledge_advisory' },
  acknowledge_second_advisory: { from: 'bitbox_advisory', to: 'choose_testnet', target: 'acknowledge_advisory' },
  open_preferences: { from: 'choose_testnet', to: 'preferences' },
  close_preferences: { from: 'preferences', to: 'choose_testnet' },
  developer_section: { from: 'preferences', to: 'preferences', reveals: 'developer_mode' },
  developer_mode: { from: 'preferences', to: 'preferences' },
  blake2b_beta: { from: 'preferences', to: 'preferences' },
  open_network_menu: { from: 'choose_testnet', to: 'network_menu' },
  select_testnet4: { from: 'network_menu', to: 'launcher' },
  select_blake2b_testnet4: { from: 'network_menu', to: 'launcher' },
  create_cube: { from: 'launcher', to: 'create_form' },
  close_create: { from: 'create_form', to: 'launcher' },
  open_restore: { from: 'launcher', to: 'restore_hub' },
});

function requireControl(valid) {
  if (!valid) throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_UNVERIFIED');
}

async function observe(profile, pid) {
  const filename = path.join(profile, 'qa-public-recovery-controls.json');
  const handle = await fs.open(filename, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    requireControl(stat.isFile() && stat.uid === userInfo().uid && (stat.mode & 0o777) === 0o600 &&
      stat.nlink === 1 && stat.size > 0 && stat.size <= MAX_RECEIPT_BYTES);
    const bytes = Buffer.alloc(stat.size + 1);
    const { bytesRead } = await handle.read(bytes);
    requireControl(bytesRead === stat.size);
    const {version, pid: observedPid, sequence, written_unix_ms: written, layout} =
      JSON.parse(bytes.subarray(0, bytesRead).toString('utf8'));
    const age = Date.now() - written;
    requireControl(version === 1 && observedPid === pid && Number.isSafeInteger(sequence) && sequence >= 0 &&
      Number.isSafeInteger(written) && age >= 0 && age <= MAX_RECEIPT_AGE_MS &&
      layout?.ambiguous === false && layout.controls && layout.bounds);
    return {sequence, layout};
  } finally {
    await handle.close();
  }
}

/**
 * The caller must have verified the isolated app identity and its process.
 * Labels and wallet data in AX output are neither used nor returned.
 */
export async function pressPublicRecoveryControl({app, profile, pid, role}) {
  requireControl(Object.hasOwn(NAVIGATION, role) && path.isAbsolute(profile) &&
    await fs.realpath(profile) === profile && Number.isSafeInteger(pid) && pid > 0);
  const directory = await fs.lstat(profile);
  requireControl(directory.isDirectory() && directory.uid === userInfo().uid &&
    (directory.mode & 0o777) === 0o700);
  const transition = NAVIGATION[role];
  let current = await observe(profile, pid);
  async function interact(action) {
    await action();
    await app.getAXState({emit: false});
    for (let attempt = 0; attempt < OBSERVATION_ATTEMPTS; attempt++) {
      const next = await observe(profile, pid);
      if (next.sequence > current.sequence) {
        current = next;
        return;
      }
      await delay(40);
    }
    throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_OBSERVATION_STALLED');
  }
  const controlName = transition.target ?? role;
  if (controlName === 'acknowledge_advisory') {
    for (let page = 0; !current.layout.controls[controlName] && page < MAX_ADVISORY_SCROLLS; page++) {
      requireControl(current.layout.stage === transition.from);
      const {advisory_viewport: viewport, bounds: window, scale} = current.layout;
      requireControl(viewport && window && Number.isFinite(scale) && scale > 0 && scale <= 4 &&
        [viewport.x, viewport.y, viewport.width, viewport.height, window.x, window.y].every(Number.isFinite) &&
        viewport.width > 0 && viewport.height > 0 &&
        viewport.x >= window.x && viewport.y >= window.y &&
        viewport.x + viewport.width <= window.x + window.width &&
        viewport.y + viewport.height <= window.y + window.height);
      const center = [
        (viewport.x - window.x + viewport.width / 2) * scale,
        (viewport.y - window.y + viewport.height / 2) * scale,
      ];
      await interact(() => app.scroll(center, 'down', 1));
    }
  }
  for (let steps = 0; steps < MAX_FOCUS_STEPS; steps++) {
    const control = current.layout.controls[controlName];
    requireControl(current.layout.stage === transition.from && typeof control?.focused === 'boolean');
    if (control.focused) {
      await interact(() => app.pressKey('Return'));
      requireControl(current.layout.stage === transition.to &&
        (!transition.reveals || current.layout.controls[transition.reveals]));
      return Object.freeze({role, from: transition.from, to: transition.to});
    }
    await interact(() => app.pressKey('Tab'));
  }
  throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_FOCUS_UNREACHABLE');
}
