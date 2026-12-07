/** Fixed CUA-runtime infrastructure. No selector/GUI acceptance implementation yet. */
import {Buffer} from 'node:buffer';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {once} from 'node:events';
import net from 'node:net';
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
export function endpoint(runDirectory, uid = userInfo().uid) {
  need(path.isAbsolute(runDirectory) && path.normalize(runDirectory) === runDirectory);
  const tag = crypto.createHash('sha256').update(runDirectory).digest('hex').slice(0, 16);
  return `/private/tmp/ccgui-${uid}-${tag}`;
}
export async function initializeEndpoint(directory, metadata, start) {
  await fs.mkdir(directory, {mode: 0o700}); // Exclusive; never adopt an old endpoint.
  const metadataPath = path.join(directory, 'session.json');
  let createdMetadata = false;
  try {
    const file = await fs.open(metadataPath, 'wx', 0o600);
    createdMetadata = true;
    try {
      await file.writeFile(metadata);
    } finally {
      await file.close();
    }
    return await start();
  } catch (error) {
    if (createdMetadata) await fs.unlink(metadataPath);
    await fs.rmdir(directory); // Refuse to remove entries added by another process.
    throw error;
  }
}
function scopeFor(root) {
  const namespace = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');
  const bytes = crypto.createHash('sha1').update(namespace).update('coincube-gui-recovery/' + root).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 15) | 80; bytes[8] = (bytes[8] & 63) | 128;
  const h = bytes.toString('hex'); return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
}
function recoveryArguments(checkout, configPath, runDirectory) {
  return [path.join(checkout, 'tests/e2e/run'), '--qa-gui-recovery',
    '--qa-gui-config', configPath, '--qa-gui-run-dir', runDirectory];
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
/** Called only by Root inside the actual CUA runtime. Never selects/launches a GUI app. */
export async function startSession({cua, checkout, configPath, runDirectory, permit}) {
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
  for(const relative of ['tests/e2e/cua/session.mjs','tests/e2e/cua/clock.mjs','tests/e2e/cua/gate.mjs','tests/e2e/harness/gui_session.py','tests/e2e/harness/gui_recovery.py','tests/e2e/run']) {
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
  const argv = recoveryArguments(checkout, configPath, runDirectory);
  const dir = endpoint(runDirectory);
  const key = crypto.randomBytes(32), scope = scopeFor(runDirectory);
  const metadata = encode(key,0,'session',{run_directory: runDirectory,
    end_wall_ms: permit.end_wall_ms, end_CLOCK_MONOTONIC_ms: permit.end_CLOCK_MONOTONIC_ms});
  const gate=new ProtocolGate({root:runDirectory,scope,revision:permit.revision,session:crypto.randomUUID()});
  let sequence = 0, failed = false, child = null, pending = false, cleanupUnknown = false;
  const sockets = new Set(), ownedChildren=new Set();
  const control={
    own(c){ownedChildren.add(c);c.once('exit',()=>ownedChildren.delete(c));c.once('error',()=>{if(!c.pid)ownedChildren.delete(c);});},
    async remaining(){await shortenClock();return workRemaining();},
    async stop(){for(const c of [...ownedChildren]){try{await stopOwned(c,remaining);}catch{cleanupUnknown=true;}}},
  };
  const server = net.createServer(socket => {
    const available = workRemaining();
    if (failed || available <= 0) { socket.destroy(); return; }
    sockets.add(socket); socket.setTimeout(Math.min(HANDSHAKE_MS, available));
    let raw = Buffer.alloc(0), used = false;
    socket.on('timeout', () => { failed = true; socket.destroy(); });
    socket.on('error', () => { failed = true; });
    socket.on('close', () => sockets.delete(socket));
    socket.on('data', async data => {
      try {
        need(!used && !failed && !pending && workRemaining() > 0);
        raw = Buffer.concat([raw, data]); need(raw.length <= MAX);
        if (!raw.includes(10)) return;
        need(raw.at(-1) === 10 && raw.indexOf(10) === raw.length - 1);
        const request = decode(key, raw.subarray(0, -1).toString('ascii'), sequence + 1);
        gate.consume(request);
        need(request.operation==='connect'); // Real stage handlers remain deliberately unavailable.
        sequence++; used = true; pending = true;
        await shortenClock(); // Fresh actual Root clocks, never renew a prior local bound.
        // No synthetic hello, process proof, observation, or stage receipt is emitted.
        socket.end(encode(key, sequence, request.operation, {ok:false,code:'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE'}));
        gate.refuse();failed = true;
      } catch { gate.refuse();failed = true; socket.destroy(); }
    });
  });
  function closeTransport() {
    failed = true;
    for (const socket of sockets) socket.destroy();
    if (server.listening) server.close();
  }
  let timer;
  try {
    await initializeEndpoint(dir, metadata, async () => {
      try {
        await new Promise((resolve,reject) => {server.once('error',reject);server.listen(path.join(dir,'s'),resolve);});
        await fs.chmod(path.join(dir,'s'),0o600);
        await shortenClock();
        const watchdogDelay = startupWatchdogDelay(remaining());
        timer = setTimeout(() => {
          closeTransport();
          control.stop().catch(() => {cleanupUnknown=true;});
        }, watchdogDelay);
        // Fixed original launcher only. No executable or command from config/permit.
        child = spawn('/opt/homebrew/bin/python3.12', argv,
          {cwd:checkout,env:RUNNER_ENV,stdio:['ignore','ignore','ignore','pipe'],detached:true});
        const closeSession = () => { clearTimeout(timer); closeTransport(); key.fill(0); };
        control.own(child);
        child.once('exit', closeSession);
        child.stdio[3].on('error',()=>{failed=true;});
        await once(child, 'spawn');
        child.once('error', closeSession);
      } catch (error) {
        clearTimeout(timer);
        failed = true;
        for (const socket of sockets) socket.destroy();
        if (server.listening) await new Promise(resolve => server.close(resolve));
        throw error;
      }
      child.stdio[3].end(key); // FD3 key never appears in env, argv, files or model output.
    });
  } catch (error) {
    key.fill(0);
    throw error;
  }
  return Object.freeze({pid:child.pid, scope, infrastructure_only:true, gui_acceptance:false,
    status:() => ({exited:child.exitCode!==null||child.signalCode!==null,cleanup_unknown:cleanupUnknown,gui_acceptance:false})});
}
