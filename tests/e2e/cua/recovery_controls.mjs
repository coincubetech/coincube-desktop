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
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { scopedRecoveryCredentials } from './recovery_credentials.mjs';

const BOOT_ID = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/;
const MAX_RECEIPT_BYTES = 4096;
const MAX_RECEIPT_AGE_MS = 2000;
const MAX_ACTION_SAMPLE_AGE_MS = 160;
const FOREGROUND_WAIT_MS = 4000;
const POST_AX_FOREGROUND_WAIT_MS = 1000;
const ACTIVATION_RETRY_MS = 2000;
const SIGNATURE_COMMAND_TIMEOUT_MS = 6000;
const OBSERVATION_POLL_MS = 40;
const MAX_FOCUS_STEPS = 24;
const KIT_OPEN_WAIT_MS = 30000;
const SHA256 = /^[a-f0-9]{64}$/;
const CUBE_UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const MAX_U64 = 18446744073709551615n;

function isConnectCubeId(value) {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= MAX_U64;
}
const SIGNED_QA_TEAM = '=anchor apple generic and certificate leaf[subject.OU] = "8UVR249AD5"';
const SIGNED_QA_APP = '=anchor apple generic and identifier "io.coincube.desktop" and certificate leaf[subject.OU] = "8UVR249AD5"';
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
  close_blake2b_connect_sheet: {
    from: 'restore_connect_signed_in', fromChain: 'bitcoin_blake2b_testnet4',
    to: 'restore_hub', chain: 'bitcoin_blake2b_testnet4', target: 'restore_connect_close',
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
  if (!kit || !['testnet4', 'bitcoin-blake2b-testnet4'].includes(fixture.chain) || !CUBE_UUID.test(fixture.cubeId)) {
    return false;
  }
  const headerCubeId = fixture.chain === 'testnet4'
    ? (fixture.headerCubeId ?? fixture.cubeId)
    : (fixture.headerCubeId == null ? fixture.cubeId : null);
  const validHeaderId = typeof headerCubeId === 'string' &&
    (CUBE_UUID.test(headerCubeId) || (fixture.chain === 'testnet4' && isConnectCubeId(headerCubeId)));
  const expectedCubeId = layout.stage === 'restore_kit_opened'
    ? fixture.cubeId
    : (layout.stage === 'restore_kit_password' || headerCubeId === fixture.cubeId ? headerCubeId : null);
  return Boolean(validHeaderId && expectedCubeId !== null &&
    layout.chain === fixture.chain.replaceAll('-', '_') &&
    Number.isSafeInteger(kit.instance) && kit.instance > 0 &&
    (instance === undefined || kit.instance === instance) &&
    kit.cube_sha256 === createHash('sha256').update(expectedCubeId).digest('hex') &&
    (fixture.chain === 'testnet4'
      ? SHA256.test(fixture.fileSha256) && kit.file_sha256 === fixture.fileSha256 &&
        kit.connect_kit_sha256 === null
      : fixture.fileSha256 === null && kit.file_sha256 === null &&
        SHA256.test(fixture.connectKitSha256) &&
        kit.connect_kit_sha256 === (layout.stage === 'restore_kit_opened' ? fixture.connectKitSha256 : null)));
}

export function matchesProtectedSpend(layout, chain, cubeId, unsignedTxid) {
  const spend = layout.spend_export;
  return Boolean(layout.stage === 'restore_spend_export' && spend && CUBE_UUID.test(cubeId) &&
    SHA256.test(unsignedTxid) && layout.chain === chain.replaceAll('-', '_') &&
    spend.cube_sha256 === createHash('sha256').update(cubeId).digest('hex') &&
    spend.unsigned_txid === unsignedTxid && typeof layout.controls.restore_spend_export?.focused === 'boolean');
}

export function nativeExportControl(ax, id, roles) {
  requireControl(typeof ax === 'string' && ax.length <= 262144 &&
    ax.split('\n').filter(line => line.startsWith('Window: ')).length === 1);
  const allowed = Array.isArray(roles) ? roles : [roles];
  const found = ax.split('\n').map(line => /^\s*(\d+) (standard window|sheet|button|text field)(.*)$/.exec(line))
    .filter(row => row && allowed.includes(row[2]) && (/(?:^|, | )ID: ([^,]+)(?:,|$)/.exec(row[3])?.[1] === id));
  requireControl(found.length === 1 && !/(?:^|, | )disabled(?:,|$)/i.test(found[0][3]));
  const index = Number(found[0][1]);
  requireControl(Number.isSafeInteger(index) && index >= 0 && index < 65536);
  return index;
}

export function nativeSavePanel(ax) {
  const index = nativeExportControl(ax, 'save-panel', ['standard window', 'sheet']);
  requireControl(index === 0);
  return index;
}

function nativeModal(ax, id, roles, index = 0) {
  requireControl(nativeExportControl(ax, id, roles) === index);
  const lines = ax.split('\n');
  const modal = new RegExp(`^([ \\t]*)${index} (?:sheet|standard window)\\b`);
  const root = lines.findIndex(line => modal.test(line) && line.includes(`ID: ${id}`));
  requireControl(root > 0);
  const indent = modal.exec(lines[root])[1].length;
  requireControl(index === 0 ? indent === 0 && lines[root - 1].startsWith('Window: ') : indent > 0);
  let end = root + 1;
  while (end < lines.length && (/^([ \t]*)\d+ /.exec(lines[end])?.[1].length ?? 0) > indent) end++;
  return [lines.find(line => line.startsWith('Window: ')), ...lines.slice(root, end)].join('\n');
}

function nativeKitOpenPanel(ax) {
  const panel = nativeModal(ax, 'open-panel', ['standard window', 'sheet']);
  requireControl(!panel.split('\n').some(line => /^[ \t]+\d+ sheet\b.* ID: GoToWindow(?:,|$)/.test(line)));
  return panel;
}

function axAttribute(tail, key) {
  if (typeof tail !== 'string') return undefined;
  const prefix = `${key}: `;
  const matches = tail.split(/, (?=[A-Z][A-Za-z0-9]*: |[dD][iI][sS][aA][bB][lL][eE][dD](?:, |$))/)
    .filter(part => part.startsWith(prefix))
    .map(part => part.slice(prefix.length));
  return matches.length === 1 ? matches[0] : undefined;
}

export function nativeOpenSelection(ax, file) {
  const panel = nativeKitOpenPanel(ax);
  const rows = panel.split('\n').filter(line => /^\s+\d+ text field \(selected(?:, settable)?\)/.test(line));
  const tail = rows[0] && /^\s+\d+ text field \(selected(?:, settable)?\) (.+)$/.exec(rows[0])?.[1];
  requireControl(rows.length === 1 && axAttribute(tail, 'URL') === pathToFileURL(file).href);
  return nativeExportControl(panel, 'OKButton', 'button');
}

export function nativeKitPathField(ax, expectedPath) {
  const sheet = nativeExportControl(ax, 'GoToWindow', 'sheet');
  const parent = sheet === 0 ? ax : nativeModal(ax, 'open-panel', ['standard window', 'sheet']);
  const panel = nativeModal(parent, 'GoToWindow', 'sheet', sheet);
  const index = nativeExportControl(panel, 'PathTextField', 'text field');
  if (expectedPath !== undefined) {
    const rows = panel.split('\n').filter(line => line.trimStart().startsWith(`${index} text field `));
    const tail = rows.length === 1 ? /^\s*\d+ text field (?:\([^)]*\) )?(.+)$/.exec(rows[0])?.[1] : undefined;
    requireControl(axAttribute(tail, 'ID') === 'PathTextField' && axAttribute(tail, 'Value') === expectedPath);
  }
  return index;
}

/** Wait for the exact modal and a subsequent foreground observation from the bound app. */
export async function waitForNativeKitPicker(observe, sample, select, {
  wallNow = Date.now,
  monotonicNow = () => performance.now(),
  pause = delay,
} = {}) {
  const deadline = monotonicNow() + FOREGROUND_WAIT_MS;
  function requirePickerOwner(receipt) {
    requireControl(receipt.owns_foreground && receipt.layout.stage === 'restore_kit_file' &&
      receipt.layout.chain === 'testnet4');
  }
  while (monotonicNow() < deadline) {
    const ax = await observe();
    if (monotonicNow() >= deadline) break;
    try {
      select(ax);
    } catch {
      await pause(OBSERVATION_POLL_MS);
      continue;
    }
    const checkedAt = wallNow();
    while (monotonicNow() < deadline) {
      const receipt = await sample();
      if (monotonicNow() >= deadline) break;
      if (receipt.captured_unix_ms > checkedAt) {
        requirePickerOwner(receipt);
        if (freshForeground(receipt, checkedAt, wallNow())) {
          // The panel may have changed while waiting for another native tick.
          const target = select(await observe());
          if (monotonicNow() >= deadline) break;
          const confirmedAt = wallNow();
          let latest = await sample();
          if (monotonicNow() >= deadline) break;
          requirePickerOwner(latest);
          if (freshForeground(latest, checkedAt, wallNow())) return target;
          while (monotonicNow() < deadline) {
            await pause(OBSERVATION_POLL_MS);
            if (monotonicNow() >= deadline) break;
            latest = await sample();
            if (monotonicNow() >= deadline) break;
            requirePickerOwner(latest);
            if (freshForeground(latest, confirmedAt, wallNow())) return target;
          }
          break;
        }
      }
      await pause(OBSERVATION_POLL_MS);
    }
  }
  throw new Error('GUI_RECOVERY_NATIVE_PICKER_UNVERIFIED');
}

async function boundKitHash(file) {
  const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    requireControl(info.isFile() && info.uid === userInfo().uid && info.nlink === 1 &&
      (info.mode & 0o777) === 0o600 && info.size > 0 && info.size <= 1048576);
    const bytes = Buffer.alloc(info.size + 1);
    const {bytesRead} = await handle.read(bytes);
    requireControl(bytesRead === info.size);
    return createHash('sha256').update(bytes.subarray(0, bytesRead)).digest('hex');
  } finally {
    await handle.close();
  }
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
  const activationDeadline = monotonicNow() + FOREGROUND_WAIT_MS;
  let deadline = activationDeadline;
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
      deadline = Math.max(deadline, monotonicNow() + POST_AX_FOREGROUND_WAIT_MS);
    } else if (!receipt.owns_foreground) {
      deadline = activationDeadline;
      if (now >= activationDeadline) break;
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
  const identifier = signature.stderr.split('\n').find(line => line.startsWith('Identifier='));
  if (identifier === 'Identifier=io.coincube.desktop') {
    await publicCommand('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNED_QA_APP, bundle]);
  } else {
    requireControl(identifier === `Identifier=${bundleId}`);
  }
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
  let fileSelectionAttempted = false;
  async function chooseProtectedKitFile(fixture) {
    requireControl(!inUse && !fileSelectionAttempted && fixture?.chain === 'testnet4' &&
      CUBE_UUID.test(fixture.cubeId) && SHA256.test(fixture.fileSha256) &&
      path.basename(profile) === 'restored' && path.basename(root) === fixture.chain);
    inUse = true;
    const file = path.join(root, 'gui-full.cubekit');
    const role = 'choose_kit_file';
    const picker = select => waitForNativeKitPicker(
      () => app.getAXState({emit: false, disableDiffing: true}), sample, select);
    try {
      await publicCommand('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNED_QA_APP, bundle]);
      requireControl(await boundKitHash(file) === fixture.fileSha256);
      let before;
      for (let i = 0; i < MAX_FOCUS_STEPS; i++) {
        before = await ensureReceivingWindow();
        const {layout} = before;
        requireControl(layout.stage === 'restore_kit_file' && layout.chain === 'testnet4' &&
          typeof layout.controls[role]?.focused === 'boolean');
        if (layout.controls[role].focused) break;
        await app.pressKey('Tab');
        await app.getAXState({emit: false});
      }
      requireControl(before?.layout.controls[role]?.focused === true);
      fileSelectionAttempted = true;
      await app.pressKey('Return');
      await picker(nativeKitOpenPanel);
      await app.pressKey('super+shift+g');
      await app.setValue(await picker(ax => nativeKitPathField(ax)), file);
      await picker(ax => nativeKitPathField(ax, file));
      await app.pressKey('Return');
      requireControl(await boundKitHash(file) === fixture.fileSha256);
      await app.click(await picker(ax => nativeOpenSelection(ax, file)));
      const completedAt = Date.now();
      await app.getAXState({emit: false});
      const deadline = performance.now() + KIT_OPEN_WAIT_MS;
      while (performance.now() < deadline) {
        const receipt = await sample();
        if (observedAfterAction(receipt, before, completedAt) && receipt.layout.stage === 'restore_kit_password') {
          requireControl(sameProtectedKit(receipt.layout, fixture) && receipt.layout.kit_restore.password_empty === true);
          return Object.freeze({chain: fixture.chain, local_kit_selected: true, file_sha256: fixture.fileSha256});
        }
        await delay(OBSERVATION_POLL_MS);
      }
      requireControl(false);
    } finally {
      inUse = false;
    }
  }

  let protectedAttempted = false;
  let openedKit;
  async function openProtectedKit(fixture, credentials) {
    requireControl(fixture && ['testnet4', 'bitcoin-blake2b-testnet4'].includes(fixture.chain));
    fixture = Object.freeze({chain: fixture.chain, cubeId: fixture.cubeId,
      headerCubeId: fixture.headerCubeId, fileSha256: fixture.fileSha256,
      connectKitSha256: fixture.connectKitSha256});
    requireControl(!inUse && !protectedAttempted && scopedRecoveryCredentials(credentials, fixture.chain, root) &&
      path.basename(profile) === 'restored' && path.basename(root) === fixture.chain);
    if (fixture.chain === 'testnet4' && (await sample()).layout.stage === 'restore_kit_file') {
      await chooseProtectedKitFile(fixture);
    }
    requireControl(!inUse && !protectedAttempted);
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
      requireControl(Buffer.isBuffer(password) && password.length >= 12 && password.length <= 128 &&
        password.every(byte => byte >= 0x20 && byte <= 0x7e));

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
          openedKit = {fixture, instance, cubeSha256: result.layout.kit_restore.cube_sha256};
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

  async function confirmProtectedKit() {
    requireControl(!inUse && openedKit);
    const {fixture, instance, cubeSha256} = openedKit;
    inUse = true;
    openedKit = undefined;
    try {
      for (let step = 0; step < MAX_FOCUS_STEPS; step++) {
        const before = await ensureReceivingWindow();
        const layout = before.layout;
        requireControl(layout.stage === 'restore_kit_opened' && sameProtectedKit(layout, fixture, instance) &&
          typeof layout.controls.restore_kit_continue?.focused === 'boolean');
        if (layout.controls.restore_kit_continue.focused) {
          await app.pressKey('Return');
          const submittedAt = Date.now();
          await app.getAXState({emit: false});
          const deadline = performance.now() + FOREGROUND_WAIT_MS;
          while (performance.now() < deadline) {
            const result = await sample();
            if (observedAfterAction(result, before, submittedAt) && result.layout.stage === 'restore_pin_setup') {
              requireControl(result.layout.chain === layout.chain && result.layout.restore_pin_cube_sha256 === cubeSha256);
              return Object.freeze({chain: fixture.chain, restore_pin_ready: true});
            }
            await delay(OBSERVATION_POLL_MS);
          }
          requireControl(false);
        }
        await app.pressKey('Tab');
        await app.getAXState({emit: false});
      }
      requireControl(false);
    } finally {
      inUse = false;
    }
  }

  let exportAttempted = false;
  async function exportProtectedSpend({chain, cubeId, unsignedTxid}) {
    requireControl(!inUse && !exportAttempted && ['testnet4', 'bitcoin-blake2b-testnet4'].includes(chain) &&
      path.basename(profile) === 'restored' && path.basename(root) === chain);
    inUse = true;
    exportAttempted = true;
    const destination = path.join(root, 'gui-signed.psbt');
    async function assertAbsent() {
      await fs.lstat(destination).then(() => requireControl(false), error => requireControl(error.code === 'ENOENT'));
    }
    async function panel() {
      const receipt = await sample(); // Reject a different app boot or restored profile.
      requireControl(receipt.owns_foreground);
      return app.getAXState({emit: false, disableDiffing: true});
    }
    try {
      await publicCommand('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNED_QA_TEAM, bundle]);
      await assertAbsent();
      let ready;
      for (let step = 0; step < MAX_FOCUS_STEPS; step++) {
        ready = (await ensureReceivingWindow()).layout;
        requireControl(matchesProtectedSpend(ready, chain, cubeId, unsignedTxid));
        if (ready.controls.restore_spend_export.focused) break;
        await app.pressKey('Tab');
        await app.getAXState({emit: false});
      }
      const before = (await ensureReceivingWindow()).layout;
      requireControl(matchesProtectedSpend(before, chain, cubeId, unsignedTxid) &&
        before.controls.restore_spend_export.focused);
      await app.pressKey('Return');
      let ax = await panel();
      const waitPanel = performance.now() + FOREGROUND_WAIT_MS;
      while (!ax.includes('ID: save-panel') && performance.now() < waitPanel) {
        ax = await panel();
      }
      nativeSavePanel(ax);
      await app.pressKey('super+shift+g');
      ax = await panel();
      nativeExportControl(ax, 'GoToWindow', 'sheet');
      await app.setValue(nativeExportControl(ax, 'PathTextField', 'text field'), root);
      ax = await panel();
      requireControl(ax.split('\n').some(line => line.includes('ID: PathTextField') && line.includes(root)));
      await app.pressKey('Return');
      ax = await panel();
      nativeSavePanel(ax);
      await app.setValue(nativeExportControl(ax, 'saveAsNameTextField', 'text field'), 'gui-signed.psbt');
      await assertAbsent();
      ax = await panel();
      nativeSavePanel(ax);
      requireControl(ax.split('\n').some(line => line.includes('ID: saveAsNameTextField') && line.includes('gui-signed.psbt')));
      await app.click(nativeExportControl(ax, 'OKButton', 'button'));
      ax = await panel();
      requireControl(!ax.includes('ID: save-panel') && !ax.includes('ID: GoToWindow'));
      const deadline = performance.now() + FOREGROUND_WAIT_MS;
      while (performance.now() < deadline) {
        let file;
        try {
          file = await fs.open(destination, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        } catch (error) {
          requireControl(error.code === 'ENOENT');
          await delay(OBSERVATION_POLL_MS);
          continue;
        }
        try {
          const info = await file.stat();
          requireControl(info.isFile() && info.uid === userInfo().uid && info.nlink === 1 &&
            (info.mode & 0o777) === 0o600 && info.size > 0 && info.size <= 1048576);
          const bytes = Buffer.alloc(info.size + 1);
          const {bytesRead} = await file.read(bytes);
          requireControl(bytesRead === info.size);
          return Object.freeze({chain, unsigned_txid: unsignedTxid, native_save_dialog: true,
            export_sha256: createHash('sha256').update(bytes.subarray(0, bytesRead)).digest('hex')});
        } finally {
          await file.close();
        }
      }
      requireControl(false);
    } finally {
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
  return Object.freeze(Object.assign(perform, {openProtectedKit, confirmProtectedKit, exportProtectedSpend, readConnectIssuerProof}));
}
