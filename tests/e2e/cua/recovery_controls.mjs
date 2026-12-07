/** Navigation smoke for the isolated QA GUI. Only declared public controls can receive input. */
import { Buffer } from 'node:buffer';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { scopedRecoveryCredentials } from './recovery_credentials.mjs';

const BOOT_ID = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/;
const MAX_RECEIPT_BYTES = 4096;
const MAX_RECEIPT_AGE_MS = 2000;
const MAX_ACTION_SAMPLE_AGE_MS = 160;
const FOREGROUND_WAIT_MS = 4000;
const ACTIVATION_RETRY_MS = 2000;
const SIGNATURE_COMMAND_TIMEOUT_MS = 6000;
const OBSERVATION_POLL_MS = 40;
const MAX_FOCUS_STEPS = 24;
const KIT_OPEN_WAIT_MS = 30000;
const SHA256 = /^[a-f0-9]{64}$/;
const CUBE_UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const SIGNED_QA_TEAM = 'anchor apple generic and certificate leaf[subject.OU] = "8UVR249AD5"';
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
  open_testnet4_kit_file: {
    from: 'restore_hub', fromChain: 'testnet4', to: 'restore_kit_file', chain: 'testnet4',
    target: 'restore_kit_file',
  },
  open_blake2b_connect_kit: {
    from: 'restore_hub', fromChain: 'bitcoin_blake2b_testnet4',
    to: ['restore_connect_sign_in', 'restore_connect_kit'], chain: 'bitcoin_blake2b_testnet4',
    target: 'restore_kit_connect',
  },
});
const execute = promisify(execFile);

function requireControl(valid) {
  if (!valid) throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_UNVERIFIED');
}

async function publicCommand(executable, args) {
  const { stdout } = await execute(executable, args, { timeout: SIGNATURE_COMMAND_TIMEOUT_MS, maxBuffer: 4096 });
  return stdout.trim();
}

export function validReceipt(receipt, pid, now) {
  const age = now - receipt?.captured_unix_ms;
  return receipt?.version === 1 && receipt.pid === pid &&
    Number.isSafeInteger(receipt.sequence) && receipt.sequence >= 0 &&
    BOOT_ID.test(receipt.boot_id) &&
    typeof receipt.owns_foreground === 'boolean' &&
    Number.isSafeInteger(receipt.written_unix_ms) && Number.isSafeInteger(receipt.captured_unix_ms) &&
    receipt.captured_unix_ms <= receipt.written_unix_ms && receipt.written_unix_ms <= now &&
    age >= 0 && age <= MAX_RECEIPT_AGE_MS &&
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
    return receipt;
  } finally {
    await handle.close();
  }
}

export function sameProtectedKit(layout, fixture, instance) {
  const kit = layout.kit_restore;
  return Boolean(kit && ['testnet4', 'bitcoin-blake2b-testnet4'].includes(fixture.chain) &&
    CUBE_UUID.test(fixture.cubeId) && layout.chain === fixture.chain.replaceAll('-', '_') &&
    Number.isSafeInteger(kit.instance) && kit.instance > 0 &&
    (instance === undefined || kit.instance === instance) &&
    kit.cube_sha256 === createHash('sha256').update(fixture.cubeId).digest('hex') &&
    (fixture.chain === 'testnet4'
      ? SHA256.test(fixture.fileSha256) && kit.file_sha256 === fixture.fileSha256 &&
        kit.connect_kit_sha256 === null
      : fixture.fileSha256 === null && kit.file_sha256 === null &&
        SHA256.test(fixture.connectKitSha256) &&
        kit.connect_kit_sha256 === (layout.stage === 'restore_kit_opened' ? fixture.connectKitSha256 : null)));
}

function atTransitionStart(transition, layout) {
  return layout.stage === transition.from && (!transition.fromChain || layout.chain === transition.fromChain);
}

export function observedTransition(role, before, after) {
  const transition = Object.hasOwn(NAVIGATION, role) && NAVIGATION[role];
  return Boolean(transition && atTransitionStart(transition, before) &&
    [transition.to].flat().includes(after.stage) && (!transition.chain || after.chain === transition.chain) &&
    (!transition.enables || (before[transition.enables] === false && after[transition.enables] === true)) &&
    (!transition.reveals || (!before.controls[transition.reveals] && after.controls[transition.reveals])));
}

export function freshForeground(receipt, after, now) {
  return receipt.owns_foreground === true && receipt.captured_unix_ms > after &&
    now >= receipt.written_unix_ms && now - receipt.captured_unix_ms <= MAX_ACTION_SAMPLE_AGE_MS;
}

export async function waitForForeground(sample, activate, verifyWindow, {
  wallNow = Date.now,
  monotonicNow = () => performance.now(),
  pause = delay,
} = {}) {
  let after = wallNow();
  const deadline = monotonicNow() + FOREGROUND_WAIT_MS;
  let requests = 0;
  let nextRequest = -Infinity;
  let windowNeedsVerification = false;
  while (monotonicNow() < deadline) {
    const receipt = await sample();
    const now = monotonicNow();
    if (now >= deadline) break;
    if (freshForeground(receipt, after, wallNow())) {
      if (!windowNeedsVerification) return receipt;
      await verifyWindow();
      after = wallNow();
      windowNeedsVerification = false;
    } else if (!receipt.owns_foreground) {
      windowNeedsVerification = true;
      if (requests < 2 && now >= nextRequest) {
        await activate();
        requests++;
        nextRequest = monotonicNow() + ACTIVATION_RETRY_MS;
      }
    }
    await pause(OBSERVATION_POLL_MS);
  }
  throw new Error('GUI_RECOVERY_PUBLIC_CONTROL_FOREGROUND_UNAVAILABLE');
}

export function observedAfterAction(receipt, before, completedAt) {
  return receipt.sequence > before.sequence && receipt.captured_unix_ms > completedAt;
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

export async function requestFixtureActivation(profile, bootId) {
  requireControl(BOOT_ID.test(bootId));
  const filename = path.join(profile, `qa-recovery-focus-${bootId}`);
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const request = await fs.open(filename, flags, 0o600);
  try {
    const stat = await request.stat();
    requireControl(stat.isFile() && stat.uid === userInfo().uid && (stat.mode & 0o777) === 0o600 &&
      stat.nlink <= 1 && stat.size === 0);
    // An unlinked file was already consumed by the native app. Otherwise renew
    // this exact inode so a missed activation window cannot poison the QA boot.
    if (stat.nlink === 1) {
      const now = new Date();
      await request.utimes(now, now);
    }
  } finally {
    await request.close();
  }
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
  const signature = await execute('/usr/bin/codesign', ['-d', '--verbose=2', bundle],
    {timeout: SIGNATURE_COMMAND_TIMEOUT_MS, maxBuffer: 4096});
  requireControl(signature.stderr.split('\n').includes(`Identifier=${bundleId}`));
  const bootId = (await observe(profile, pid)).boot_id;
  async function sample() {
    const receipt = await observe(profile, pid);
    requireControl(receipt.boot_id === bootId);
    return receipt;
  }
  const app = await cua.getApp(bundle);

  async function assertWindow() {
    const ax = await app.getAXState({emit: false, disableDiffing: true});
    requireControl(ax.includes(`Window: "${title}", App: `) &&
      ax.split('\n').filter(line => line.startsWith('Window: ')).length === 1);
  }

  async function ensureReceivingWindow() {
    await assertWindow();
    // LaunchServices can take several native layout ticks to activate the
    // fixture. Keep the input check bound to a fresh post-AX foreground sample.
    return waitForForeground(sample, () => requestFixtureActivation(profile, bootId), assertWindow);
  }

  let inUse = false;
  let protectedAttempted = false;
  async function openProtectedKit(fixture, credentials) {
    requireControl(fixture && ['testnet4', 'bitcoin-blake2b-testnet4'].includes(fixture.chain));
    fixture = Object.freeze({chain: fixture.chain, cubeId: fixture.cubeId,
      fileSha256: fixture.fileSha256, connectKitSha256: fixture.connectKitSha256});
    requireControl(!inUse && !protectedAttempted && scopedRecoveryCredentials(credentials, fixture.chain, root) &&
      path.basename(profile) === 'restored' && path.basename(root) === fixture.chain);
    inUse = true;
    let password;
    try {
      // Public navigation can use an ad-hoc QA build. Only the team-signed
      // fixture app may receive private input.
      await publicCommand('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNED_QA_TEAM, bundle]);
      const initial = (await sample()).layout;
      requireControl(initial.stage === 'restore_kit_password' &&
        sameProtectedKit(initial, fixture) && initial.kit_restore.password_empty === true);
      const instance = initial.kit_restore.instance;
      const field = 'restore_kit_password';
      function passwordLayout(receipt, empty) {
        const layout = receipt.layout;
        requireControl(layout.stage === 'restore_kit_password' &&
          sameProtectedKit(layout, fixture, instance) &&
          layout.kit_restore.password_empty === empty &&
          typeof layout.controls[field]?.focused === 'boolean');
        return layout;
      }
      for (let step = 0; step < MAX_FOCUS_STEPS; step++) {
        const before = await ensureReceivingWindow();
        if (passwordLayout(before, true).controls[field].focused) break;
        await app.pressKey('Tab');
        await app.getAXState({emit: false});
      }
      requireControl(passwordLayout(await ensureReceivingWindow(), true).controls[field].focused);
      protectedAttempted = true;
      password = await credentials.read('recovery_password');
      requireControl(Buffer.isBuffer(password) && password.length >= 16 && password.length <= 128 &&
        password.every(byte => byte >= 0x21 && byte <= 0x7e));

      // Re-prove focus after the private read, which can wait on Keychain.
      const before = await ensureReceivingWindow();
      requireControl(passwordLayout(before, true).controls[field].focused);
      await app.typeText(password.toString('ascii'));
      const typedAt = Date.now();
      password.fill(0);
      await app.getAXState({emit: false});

      const entered = await ensureReceivingWindow();
      requireControl(observedAfterAction(entered, before, typedAt) &&
        passwordLayout(entered, false).controls[field].focused);
      await app.pressKey('Return');
      const submittedAt = Date.now();
      await app.getAXState({emit: false});
      const deadline = performance.now() + KIT_OPEN_WAIT_MS;
      while (performance.now() < deadline) {
        const result = await sample();
        if (observedAfterAction(result, entered, submittedAt) && result.layout.stage === 'restore_kit_opened') {
          requireControl(sameProtectedKit(result.layout, fixture, instance));
          return Object.freeze({chain: fixture.chain, kit_opened: true,
            connect_kit_sha256: result.layout.kit_restore.connect_kit_sha256});
        }
        if (result.layout.kit_restore && !sameProtectedKit(result.layout, fixture, instance)) {
          requireControl(false);
        }
        await delay(OBSERVATION_POLL_MS);
      }
      requireControl(false);
    } catch {
      // Do not echo errors from the helper or transport after private input.
      throw new Error('GUI_RECOVERY_PROTECTED_KIT_REFUSED');
    } finally {
      if (Buffer.isBuffer(password)) password.fill(0);
      inUse = false;
    }
  }

  async function readConnectIssuerProof(chain) {
    requireControl(!inUse && ['testnet4', 'bitcoin-blake2b-testnet4'].includes(chain) &&
      path.basename(profile) === 'restored' && path.basename(root) === chain);
    inUse = true;
    try {
      await publicCommand('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNED_QA_TEAM, bundle]);
      await assertWindow();
      await sample(); // Proves this restored profile still belongs to the bound boot.
      const file = await fs.open(path.join(profile, 'qa-connect-issuer-current.json'),
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const info = await file.stat();
        requireControl(info.isFile() && info.uid === userInfo().uid &&
          (info.mode & 0o777) === 0o600 && info.nlink === 1 && info.size > 0 && info.size <= 1024);
        const raw = Buffer.alloc(info.size + 1);
        const {bytesRead} = await file.read(raw);
        requireControl(bytesRead === info.size);
        const evidence = raw.subarray(0, bytesRead);
        const issuer = JSON.parse(evidence.toString('utf8'));
        requireControl(Object.keys(issuer).sort().join(',') === 'chain,origin,token_sha256,version' &&
          issuer.version === 1 && issuer.chain === chain && issuer.origin === 'https://api.coincube.io' &&
          typeof issuer.token_sha256 === 'string' && SHA256.test(issuer.token_sha256));
        return createHash('sha256').update(evidence).digest('hex');
      } finally {
        await file.close();
      }
    } finally {
      inUse = false;
    }
  }

  const perform = async role => {
    requireControl(!inUse && Object.hasOwn(NAVIGATION, role));
    inUse = true;
    try {
      const transition = NAVIGATION[role];
      const control = transition.target ?? role;
      async function interact(action, beforePress, afterPress = () => true) {
        const before = await ensureReceivingWindow();
        requireControl(atTransitionStart(transition, before.layout) && beforePress(before.layout));
        await action(before.layout);
        const completedAt = Date.now();
        await app.getAXState({emit: false});
        for (let attempt = 0; attempt < OBSERVATION_ATTEMPTS; attempt++) {
          const next = await sample();
          if (observedAfterAction(next, before, completedAt) && afterPress(before.layout, next.layout)) {
            return next.layout;
          }
          await delay(OBSERVATION_POLL_MS);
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
        requireControl(atTransitionStart(transition, layout) && typeof layout.controls[control]?.focused === 'boolean');
        if (layout.controls[control].focused) {
          const observed = await interact(
            () => app.pressKey('Return'),
            before => before.controls[control]?.focused === true &&
              (!transition.enables || before[transition.enables] === false) &&
              (!transition.reveals || !before.controls[transition.reveals]),
            (before, after) => observedTransition(role, before, after),
          );
          return Object.freeze({role, from: transition.from, to: observed.stage});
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
  return Object.freeze(Object.assign(perform, {openProtectedKit, readConnectIssuerProof}));
}
