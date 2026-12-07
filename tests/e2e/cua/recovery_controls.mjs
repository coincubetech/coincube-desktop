/** Navigation smoke for the isolated QA GUI. Only declared public controls can receive input. */
import { Buffer } from 'node:buffer';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';

const MAX_RECEIPT_BYTES = 4096;
const MAX_RECEIPT_AGE_MS = 2000;
const MAX_FOCUS_STEPS = 24;
const MAX_ADVISORY_SCROLLS = 6;
const OBSERVATION_ATTEMPTS = 25;
const NAVIGATION = Object.freeze({
  acknowledge_first_advisory: { from: 'coldcard_advisory', to: 'bitbox_advisory', target: 'acknowledge_advisory' },
  acknowledge_second_advisory: { from: 'bitbox_advisory', to: 'choose_testnet', target: 'acknowledge_advisory' },
  open_preferences: { from: 'choose_testnet', to: 'preferences' },
  close_preferences: { from: 'preferences', to: 'choose_testnet' },
  developer_section: { from: 'preferences', to: 'preferences', reveals: 'developer_mode' },
  developer_mode: { from: 'preferences', to: 'preferences', enables: 'developer_mode' },
  blake2b_beta: { from: 'preferences', to: 'preferences', enables: 'blake2b_beta' },
  open_network_menu: { from: 'choose_testnet', to: 'network_menu' },
  select_testnet4: { from: 'network_menu', to: 'launcher', chain: 'testnet4' },
  select_blake2b_testnet4: { from: 'network_menu', to: 'launcher', chain: 'bitcoin_blake2b_testnet4' },
  create_cube: { from: 'launcher', to: 'create_form' },
  close_create: { from: 'create_form', to: 'launcher' },
  open_restore: { from: 'launcher', to: 'restore_hub' },
});
const execute = promisify(execFile);

function requireControl(valid) {
  if (!valid) throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_UNVERIFIED');
}

async function publicCommand(executable, args) {
  const { stdout } = await execute(executable, args, { timeout: 1800, maxBuffer: 4096 });
  return stdout.trim();
}

export function validReceipt(receipt, pid, now) {
  const age = now - receipt?.written_unix_ms;
  return receipt?.version === 1 && receipt.pid === pid &&
    Number.isSafeInteger(receipt.sequence) && receipt.sequence >= 0 &&
    Number.isSafeInteger(receipt.written_unix_ms) && age >= 0 && age <= MAX_RECEIPT_AGE_MS &&
    receipt.layout?.ambiguous === false && Boolean(receipt.layout.controls && receipt.layout.bounds);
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
    const receipt = JSON.parse(bytes.subarray(0, bytesRead).toString('utf8'));
    requireControl(validReceipt(receipt, pid, Date.now()));
    return {sequence: receipt.sequence, layout: receipt.layout};
  } finally {
    await handle.close();
  }
}

export function observedTransition(role, before, after) {
  const transition = Object.hasOwn(NAVIGATION, role) && NAVIGATION[role];
  return Boolean(transition && before.stage === transition.from && after.stage === transition.to &&
    (!transition.chain || after.chain === transition.chain) &&
    (!transition.enables || (before[transition.enables] === false && after[transition.enables] === true)) &&
    (!transition.reveals || (!before.controls[transition.reveals] && after.controls[transition.reveals])));
}

export function registrationNumber(record) {
  return /^ASN:(0x[0-9a-f]+-0x[0-9a-f]+)(?:-"[A-Za-z0-9_]+")?:$/i.exec(record)?.[1];
}

async function foregroundMatches(registration, pid) {
  const front = await publicCommand('/usr/bin/lsappinfo', ['front']);
  if (registrationNumber(front) !== registration) return false;
  return await publicCommand('/usr/bin/lsappinfo', ['info', '-only', 'pid', front]) === `"pid"=${pid}`;
}

async function assertDirectory(directory) {
  const stat = await fs.lstat(directory);
  requireControl(await fs.realpath(directory) === directory &&
    stat.isDirectory() && stat.uid === userInfo().uid && (stat.mode & 0o777) === 0o700);
}

function advisoryCenter(layout) {
  const {advisory_viewport: viewport, bounds: window, scale} = layout;
  requireControl(viewport && window && Number.isFinite(scale) && scale > 0 && scale <= 4 &&
    [viewport.x, viewport.y, viewport.width, viewport.height, window.x, window.y].every(Number.isFinite) &&
    viewport.width > 0 && viewport.height > 0 &&
    viewport.x >= window.x && viewport.y >= window.y &&
    viewport.x + viewport.width <= window.x + window.width &&
    viewport.y + viewport.height <= window.y + window.height);
  return [
    (viewport.x - window.x + viewport.width / 2) * scale,
    (viewport.y - window.y + viewport.height / 2) * scale,
  ];
}

/** Bind only the original live process in a private QA run root. */
export async function bindPublicRecoveryControls({cua, profile, pid}) {
  requireControl(typeof cua?.getApp === 'function' && path.isAbsolute(profile) && Number.isSafeInteger(pid) && pid > 0);
  const root = path.dirname(profile);
  await assertDirectory(root);
  await assertDirectory(profile);
  const bundle = path.join(root, 'COINCUBE QA Controls.app');
  requireControl(await fs.realpath(bundle) === bundle);
  const image = path.join(bundle, 'Contents/MacOS/qa-coincube-controls');
  requireControl(await fs.realpath(image) === image);
  const scope = createHash('sha256').update(profile).digest('hex').slice(0, 16);
  const bundleId = `io.coincube.desktop.qa.controls.${scope}`;
  const title = `COINCUBE QA Recovery ${scope}`;
  await publicCommand('/usr/bin/codesign', ['--verify', '--strict', bundle]);

  const find = () => publicCommand('/usr/bin/lsappinfo', ['find', `pid=${pid}`]);
  const registration = registrationNumber(await find());
  requireControl(registration);
  const expectedIdentity = [
    `"pid"=${pid}`,
    `"CFBundleIdentifier"=${JSON.stringify(bundleId)}`,
    `"LSBundlePath"=${JSON.stringify(bundle)}`,
    `"CFBundleExecutablePath"=${JSON.stringify(image)}`,
  ].join('\n');
  async function assertProcess() {
    const current = await find();
    requireControl(registrationNumber(current) === registration);
    const identity = await publicCommand('/usr/bin/lsappinfo', [
      'info', '-only', 'pid,bundleid,bundlepath,executablepath', current,
    ]);
    requireControl(identity === expectedIdentity);
  }
  await assertProcess();
  await observe(profile, pid);
  const app = await cua.getApp(bundleId);

  async function assertWindow() {
    const ax = await app.getAXState({emit: false, disableDiffing: true});
    requireControl(ax.includes(`Window: "${title}", App: `) &&
      ax.split('\n').filter(line => line.startsWith('Window: ')).length === 1);
    const window = ax.split('\n').find(line => line.includes(`standard window ${title}, Secondary Actions: Raise`));
    requireControl(window);
    const index = Number(/^\s*(\d+)\s/.exec(window)?.[1]);
    requireControl(Number.isSafeInteger(index));
    return index;
  }

  async function ensureReceivingWindow() {
    await assertProcess();
    const window = await assertWindow();
    if (!await foregroundMatches(registration, pid)) {
      await app.performSecondaryAction(window, 'Raise');
      await assertWindow();
    }
    requireControl(await foregroundMatches(registration, pid));
  }

  let inUse = false;
  return async role => {
    requireControl(!inUse && Object.hasOwn(NAVIGATION, role));
    inUse = true;
    try {
      const transition = NAVIGATION[role];
      const control = transition.target ?? role;
      const sample = () => observe(profile, pid);
      async function interact(action, beforePress, afterPress = () => true) {
        await ensureReceivingWindow();
        const before = await sample();
        requireControl(before.layout.stage === transition.from && beforePress(before.layout));
        requireControl(await foregroundMatches(registration, pid));
        await action(before.layout);
        await app.getAXState({emit: false});
        for (let attempt = 0; attempt < OBSERVATION_ATTEMPTS; attempt++) {
          const next = await sample();
          if (next.sequence > before.sequence && afterPress(before.layout, next.layout)) return next.layout;
          await delay(40);
        }
        throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_OBSERVATION_STALLED');
      }
      let { layout } = await sample();
      if (control === 'acknowledge_advisory') {
        for (let page = 0; !layout.controls[control] && page < MAX_ADVISORY_SCROLLS; page++) {
          layout = await interact(
            before => app.scroll(advisoryCenter(before), 'down', 1),
            before => !before.controls[control],
          );
        }
      }
      for (let steps = 0; steps < MAX_FOCUS_STEPS; steps++) {
        requireControl(layout.stage === transition.from && typeof layout.controls[control]?.focused === 'boolean');
        if (layout.controls[control].focused) {
          await interact(
            () => app.pressKey('Return'),
            before => before.controls[control]?.focused === true &&
              (!transition.enables || before[transition.enables] === false) &&
              (!transition.reveals || !before.controls[transition.reveals]),
            (before, after) => observedTransition(role, before, after),
          );
          return Object.freeze({role, from: transition.from, to: transition.to});
        }
        layout = await interact(
          () => app.pressKey('Tab'),
          before => before.controls[control]?.focused === false,
        );
      }
      throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_FOCUS_UNREACHABLE');
    } finally {
      inUse = false;
    }
  };
}
