/** Fixed CUA-runtime infrastructure. No selector/GUI acceptance implementation yet. */
import {Buffer} from 'node:buffer';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {once} from 'node:events';
import {userInfo} from 'node:os';
import path from 'node:path';
import {spawn, execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {performance} from 'node:perf_hooks';
import {clearTimeout, setTimeout} from 'node:timers';
import {fileURLToPath} from 'node:url';
import {rootClockRemaining} from './clock.mjs';
import {ProtocolGate} from './gate.mjs';

const MAX = 65536;
const CLEANUP_RESERVE_MS = 10000;
const HANDSHAKE_MS = 10000;
const SIGNATURE_PROBE_MS = 4000;
const SIGNATURE_UNAVAILABLE = 'GUI_RECOVERY_SIGNATURE_UNAVAILABLE';
const MAPPINGS_UNAVAILABLE = 'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE';

// The Python worker has three seconds for FD 3 followed by its handshake.
const MIN_BOOTSTRAP_MS = 3000 + HANDSHAKE_MS;
export const AX_MAPPINGS_READY = false;
export const RUNNER_ENV = Object.freeze({
  PATH: '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin',
  PYTHONDONTWRITEBYTECODE: '1',
  PYTHONNOUSERSITE: '1',
  PYTEST_DISABLE_PLUGIN_AUTOLOAD: '1',
});
function need(ok) { if (!ok) throw new Error('gui_session_refused'); }
function workBudget(remainingMs) {
  return Math.floor(remainingMs) - CLEANUP_RESERVE_MS;
}
export function startupWatchdogDelay(remainingMs) {
  const workMs = workBudget(remainingMs);
  need(workMs >= MIN_BOOTSTRAP_MS);
  return workMs;
}
export function canonical(value) {
  function ordered(v) {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
    if (typeof v === 'number') { need(Number.isSafeInteger(v)); return v; }
    if (Array.isArray(v)) return v.map(ordered);
    need(v && Object.getPrototypeOf(v) === Object.prototype);
    return Object.fromEntries(Object.keys(v).sort().map(k => [k, ordered(v[k])]));
  }
  const text = JSON.stringify(ordered(value));
  need(/^[\x20-\x7e]*$/.test(text) && Buffer.byteLength(text) <= MAX);
  return text;
}
export function encode(key, sequence, operation, payload) {
  const body = {version: 1, sequence, operation, payload};
  const line = canonical({...body, mac: crypto.createHmac('sha256', key).update(canonical(body)).digest('hex')}) + '\n';
  need(Buffer.byteLength(line) <= MAX);
  return line;
}
export function decode(key, raw, sequence) {
  need(Buffer.byteLength(raw) < MAX && !raw.includes('\n'));
  const body = JSON.parse(raw);
  need(canonical(body) === raw); // Reject duplicates, whitespace and noncanonical encodings.
  need(Object.keys(body).sort().join(',') === 'mac,operation,payload,sequence,version');
  need(body.version === 1 && body.sequence === sequence && ['connect', 'perform'].includes(body.operation));
  need(typeof body.mac === 'string' && /^[0-9a-f]{64}$/.test(body.mac));
  const mac = Buffer.from(body.mac, 'hex'); delete body.mac;
  const expected = crypto.createHmac('sha256', key).update(canonical(body)).digest();
  need(crypto.timingSafeEqual(mac, expected));
  return body;
}
function scopeFor(root) {
  const namespace = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');
  const bytes = crypto.createHash('sha1').update(namespace).update('coincube-gui-recovery/' + root).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 15) | 80; bytes[8] = (bytes[8] & 63) | 128;
  const h = bytes.toString('hex'); return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
}
export async function recoveryArguments(checkout, configPath, runDirectory, recovered) {
  const prefix = [path.join(checkout, 'tests/e2e/run')];
  const gui = ['--qa-gui-config', configPath, '--qa-gui-run-dir', runDirectory];
  if (recovered === undefined) return [...prefix, '--qa-gui-recovery', ...gui];

  need(recovered && Object.getPrototypeOf(recovered) === Object.prototype &&
    Object.keys(recovered).sort().join(',') === 'confirm,mobile_config,mobile_directory,nodes_config');
  const {confirm, mobile_config, mobile_directory, nodes_config} = recovered;
  need(confirm === true);
  for (const file of [mobile_config, nodes_config]) {
    need(typeof file === 'string' && path.isAbsolute(file) && await fs.realpath(file) === file);
    const info = await fs.lstat(file);
    need(info.isFile() && info.uid === userInfo().uid && (info.mode & 0o777) === 0o600 && info.nlink === 1);
  }
  need(typeof mobile_directory === 'string' && path.isAbsolute(mobile_directory) &&
    path.normalize(mobile_directory) === mobile_directory &&
    await fs.realpath(path.dirname(mobile_directory)) === path.dirname(mobile_directory) &&
    mobile_directory !== runDirectory && !mobile_directory.startsWith(runDirectory + path.sep) &&
    !runDirectory.startsWith(mobile_directory + path.sep));
  await fs.lstat(mobile_directory).then(() => { throw new Error('gui_existing_mobile_run'); },
    error => need(error.code === 'ENOENT'));
  return [...prefix, '--qa-flow', ...gui, '--qa-config', mobile_config,
    '--qa-run-dir', mobile_directory, '--qa-recovered-nodes', nodes_config, '--qa-confirm'];
}

function childRunning(child) {
  return child?.pid && child.exitCode === null && child.signalCode === null;
}

function cleanupTimeout(remaining) {
  const timeout = Math.floor(Math.min(remaining(), 3000));
  need(timeout > 0);
  return timeout;
}

async function signalOwned(child, signal, remaining) {
  if (!childRunning(child)) return;
  const run = promisify(execFile);
  const runBeforeDeadline = (file, args) => run(file, args, {timeout:cleanupTimeout(remaining),maxBuffer:4096});
  try {
    const result = await runBeforeDeadline('/bin/ps', ['-p',String(child.pid),'-o','uid=,pgid=']);
    if (!childRunning(child)) return;
    const fields = result.stdout.trim().split(/\s+/);
    need(fields.length === 2 && Number(fields[0]) === userInfo().uid && Number(fields[1]) === child.pid);
    await runBeforeDeadline('/bin/kill', ['-s',signal,'--',String(-child.pid)]);
  } catch (error) {
    if (childRunning(child)) throw error;
  }
}

export async function stopOwned(child, remaining) {
  if (!childRunning(child)) return;
  const exited = once(child, 'exit');
  const wait = async () => {
    if (!childRunning(child)) return;
    let timer;
    try {
      await Promise.race([exited, new Promise(resolve => {timer = setTimeout(resolve, cleanupTimeout(remaining));})]);
    } finally {
      clearTimeout(timer);
    }
  };
  await signalOwned(child, 'TERM', remaining);
  await wait();
  if (childRunning(child)) {
    await signalOwned(child, 'KILL', remaining);
    await wait();
    need(!childRunning(child));
  }
}
export function pinnedSources(recovered) {
  const sources = ['tests/e2e/cua/session.mjs', 'tests/e2e/cua/clock.mjs', 'tests/e2e/cua/gate.mjs',
    'tests/e2e/cua/recovery_controls.mjs', 'tests/e2e/cua/recovery_credentials.mjs',
    'tests/e2e/harness/gui_session.py', 'tests/e2e/harness/gui_recovery.py', 'tests/e2e/run'];
  if (recovered !== undefined) sources.push('tests/e2e/harness/recovered_handoff.py',
    'tests/e2e/harness/recovered_route.py', 'tests/e2e/harness/gui_verify.py',
    'tests/e2e/harness/two_chain_broadcast.py', 'tests/e2e/harness/clients.py',
    'tests/e2e/harness/android_phone.py');
  return sources;
}

/** Check whether the runtime can verify even a known system signature.
 * Success here does not verify the configured QA app or authorize input.
 */
export async function recoveryPreflightRefusal(workRemaining, run = promisify(execFile)) {
  const timeout = Math.min(SIGNATURE_PROBE_MS, Math.floor(workRemaining()));
  need(timeout > 0);
  try {
    await run('/usr/bin/codesign', ['--verify', '--strict', '-R', '=anchor apple', '/usr/bin/true'],
      {timeout, maxBuffer: 4096});
  } catch {
    return SIGNATURE_UNAVAILABLE;
  }
  return MAPPINGS_UNAVAILABLE;
}

/** Called only by Root inside the actual CUA runtime. Never selects/launches a GUI app. */
export async function startSession({cua, checkout, configPath, runDirectory, permit, recovered}) {
  need(cua && typeof cua.getApp === 'function');
  need(permit && Object.keys(permit).sort().join(',') === 'duration_ms,end_CLOCK_MONOTONIC_ms,end_wall_ms,revision');
  need(Number.isSafeInteger(permit.duration_ms) && permit.duration_ms > 0 && permit.duration_ms <= 14400000);
  need(Number.isSafeInteger(permit.end_wall_ms) && Number.isSafeInteger(permit.end_CLOCK_MONOTONIC_ms));
  need(permit.end_wall_ms > Date.now() && /^[0-9a-f]{40}$/.test(permit.revision));
  need(await fs.realpath(checkout) === checkout && await fs.realpath(configPath) === configPath);
  need(path.isAbsolute(runDirectory) && path.normalize(runDirectory) === runDirectory);
  const info = await fs.lstat(configPath);
  need(info.isFile() && info.uid === userInfo().uid && (info.mode & 0o777) === 0o600 && info.nlink === 1);
  const git = async args => (await promisify(execFile)('/usr/bin/git',args,{cwd:checkout,timeout:10000,maxBuffer:1048576})).stdout;
  need((await git(['rev-parse','HEAD'])).trim() === permit.revision && (await git(['status','--porcelain'])).trim() === '');
  need(['git@github.com:coincubetech/coincube-desktop.git','https://github.com/coincubetech/coincube-desktop.git'].includes((await git(['remote','get-url','origin'])).trim()));
  need(fileURLToPath(import.meta.url) === path.join(checkout,'tests/e2e/cua/session.mjs'));
  for (const relative of pinnedSources(recovered)) {
    need(await fs.readFile(path.join(checkout,relative),'utf8') === await git(['show',`${permit.revision}:${relative}`]));
  }
  const config = JSON.parse(await fs.readFile(configPath, 'utf8'));
  need(config.checkout === checkout && config.revision === permit.revision);
  need(config.driver?.kind === 'cua_repl' && config.driver?.version === 1);
  need(await fs.realpath(path.dirname(runDirectory)) === path.dirname(runDirectory));
  await fs.lstat(runDirectory).then(() => { throw new Error('gui_existing_run'); }, error => need(error.code === 'ENOENT'));
  const initialRemaining = Math.min(permit.duration_ms, await rootClockRemaining(permit));
  let localEnd = performance.now() + initialRemaining; // NODE_PERFORMANCE_RELATIVE, not Root's absolute clock.
  const remaining = () => Math.min(localEnd - performance.now(), permit.end_wall_ms - Date.now());
  const workRemaining = () => workBudget(remaining());
  startupWatchdogDelay(remaining());
  async function shortenClock() {
    localEnd = Math.min(localEnd, performance.now() + await rootClockRemaining(permit));
    need(workRemaining() > 0);
  }
  const argv = await recoveryArguments(checkout, configPath, runDirectory, recovered);
  const key = crypto.randomBytes(32), scope = scopeFor(runDirectory);
  const metadata = encode(key,0,'session',{run_directory: runDirectory,
    end_wall_ms: permit.end_wall_ms, end_CLOCK_MONOTONIC_ms: permit.end_CLOCK_MONOTONIC_ms});
  const gate=new ProtocolGate({root:runDirectory,scope,revision:permit.revision,session:crypto.randomUUID()});
  let child, transport, timer, cleanupUnknown = false;
  let raw = Buffer.alloc(0), used = false, failed = false;
  function closeTransport() {
    failed = true;
    transport?.destroy();
  }
  function closeSession() {
    clearTimeout(timer);
    closeTransport();
    key.fill(0);
  }
  async function stop() {
    try {await stopOwned(child, remaining);} catch {cleanupUnknown = true;}
  }
  async function receive(data) {
    try {
      need(!used && !failed && workRemaining() > 0);
      transport.setTimeout(Math.min(HANDSHAKE_MS, workRemaining()));
      raw = Buffer.concat([raw, data]); need(raw.length <= MAX);
      if (!raw.includes(10)) return;
      need(raw.at(-1) === 10 && raw.indexOf(10) === raw.length - 1);
      const request = decode(key, raw.subarray(0, -1).toString('ascii'), 1);
      gate.consume(request);
      need(request.operation === 'connect');
      used = true;
      await shortenClock();
      const code = await recoveryPreflightRefusal(workRemaining);
      need(!failed && workRemaining() > 0);
      // No synthetic hello, observations, or stage receipts are emitted.
      transport.end(encode(key, 1, request.operation, {ok: false, code}));
      gate.refuse();
    } catch {gate.refuse(); closeTransport();}
  }

  try {
    await shortenClock();
    const watchdogDelay = startupWatchdogDelay(remaining());
    // The key and authenticated messages use separate private inherited pipes.
    // No listening socket, connection address, or driver override is needed.
    child = spawn('/opt/homebrew/bin/python3.12', argv,
      {cwd:checkout,env:RUNNER_ENV,stdio:['ignore','ignore','ignore','pipe','pipe'],detached:true});
    transport = child.stdio[4];
    child.once('exit', closeSession);
    timer = setTimeout(() => {closeTransport(); void stop();}, watchdogDelay);
    child.stdio[3].on('error', closeTransport);
    transport.on('error', closeTransport);
    transport.on('timeout', closeTransport);
    transport.on('data', receive);
    await once(child, 'spawn');
    child.once('error', closeSession);
    transport.write(metadata);
    child.stdio[3].end(key);
  } catch (error) {
    closeSession();
    await stop();
    throw error;
  }
  return Object.freeze({pid:child.pid, scope,infrastructure_only:true,gui_acceptance:false,
    status:() => ({exited:child.exitCode!==null||child.signalCode!==null,cleanup_unknown:cleanupUnknown,gui_acceptance:false})});
}
