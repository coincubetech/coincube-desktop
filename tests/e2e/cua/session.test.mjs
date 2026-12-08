import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile, spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {promisify} from 'node:util';
import {canonical,encode,decode,AX_MAPPINGS_READY,RUNNER_ENV,pinnedSources,recoveryArguments,recoveryPreflightRefusal,startupWatchdogDelay,stopOwned} from './session.mjs';
const key=Buffer.from('unit-test-only-authentication-key!');
test('canonical authenticated frame and cross-key/sequence refusal',()=>{
 const raw=encode(key,1,'connect',{nonce:'public'}).trimEnd();
 assert.deepEqual(decode(key,raw,1).payload,{nonce:'public'});
 assert.throws(()=>decode(Buffer.from('other'),raw,1));
 assert.throws(()=>decode(key,raw,2));
});
test('duplicate keys and oversized/nonASCII/noninteger payloads refuse',()=>{
 assert.throws(()=>decode(key,'{"version":1,"version":1}',1));
 for(const value of [{x:'a'.repeat(65536)},{x:'☃'},{x:NaN},{x:0.1}])assert.throws(()=>canonical(value));
});
test('missing live mappings cannot produce acceptance',()=>{
 assert.equal(AX_MAPPINGS_READY,false);
});

test('reports a platform signature refusal without accepting a live actor', async () => {
 const calls = [];
 const accepted = async (...args) => { calls.push(args); };
 assert.equal(await recoveryPreflightRefusal(() => 2000, accepted), 'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE');
 assert.deepEqual(calls, [['/usr/bin/codesign', ['--verify', '--strict', '-R', '=anchor apple', '/usr/bin/true'],
  {timeout: 2000, maxBuffer: 4096}]]);
 assert.equal(await recoveryPreflightRefusal(() => 2000, async () => { throw Error('local detail'); }),
  'GUI_RECOVERY_SIGNATURE_UNAVAILABLE');
 await assert.rejects(recoveryPreflightRefusal(() => 0, accepted), /gui_session_refused/);
 assert.equal(calls.length, 1);
});

test('launcher helpers work without Node globals in the CUA runtime', async () => {
 const url = new URL('./session.mjs', import.meta.url).href;
 const program = `
   import assert from 'node:assert/strict';
   import {Buffer} from 'node:buffer';
   delete globalThis.process;
   delete globalThis.Buffer;
   const {encode,decode} = await import(${JSON.stringify(url)});
   const key = Buffer.alloc(32);
   assert.deepEqual(decode(key, encode(key, 1, 'connect', {nonce:'fixture'}).trimEnd(), 1).payload, {nonce:'fixture'});
 `;
 const child = spawn(process.execPath, ['--input-type=module', '-e', program], {stdio:'inherit'});
 assert.deepEqual(await once(child, 'exit'), [0, null]);
});

test('cleanup sends KILL to a TERM-resistant owned worker only within its deadline', async () => {
 const child = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000); process.stdout.write('ready');"],
  {detached:true, stdio:['ignore','pipe','inherit']});
 const exit = once(child, 'exit');
 try {
  await once(child.stdout, 'data');
  // Permit ps, TERM, and a short wait. The next process check must be refused.
  const budgets = [1500, 1500, 20, 0];
  await assert.rejects(stopOwned(child, () => budgets.shift() ?? 0), /gui_session_refused/);
  assert.equal(child.signalCode, null);
  const deadline = performance.now() + 6000;
  await stopOwned(child, () => deadline - performance.now());
  assert.deepEqual(await exit, [null, 'SIGKILL']);
 } finally {
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  await exit;
 }
});

import {conservativeRemaining} from './clock.mjs';
test('Root clock mapping ignores absolute Node/Python-monotonic offsets and never grants backsteps',()=>{
 const ends={end_wall_ms:2000000,end_CLOCK_MONOTONIC_ms:999999999999};
 const sample={clock_id:'CLOCK_MONOTONIC',wall_ms:1900000,clock_monotonic_ms:999999899999};
 assert.equal(conservativeRemaining(ends,sample,10,20,1900010),99880);
 assert.throws(()=>conservativeRemaining(ends,sample,10,20,1899999));
 assert.throws(()=>conservativeRemaining({...ends,end_CLOCK_MONOTONIC_ms:100},sample,10,20,1900010));
 assert.throws(()=>conservativeRemaining(ends,{...sample,clock_id:'PYTHON_MONOTONIC'},10,20,1900010));
});

import {ProtocolGate} from './gate.mjs';
test('actual typed state consumes order/nonce before action and quarantines failures',()=>{
 const options={root:'/private/gui',scope:'scope',revision:'a'.repeat(40),session:'session',appSha:'b'.repeat(64)};
 const gate=new ProtocolGate(options);
 const hello={version:1,sequence:1,operation:'connect',payload:{version:1,scope:'scope',nonce:'1'.repeat(32),revision:options.revision,driver:'cua_repl',chains:['testnet4','bitcoin-blake2b-testnet4'],broadcast:false}};
 assert.equal(gate.consume(hello),'connect');
 const action={version:1,sequence:2,operation:'perform',payload:{version:1,scope:'scope',nonce:'2'.repeat(32),broadcast:false,chain:'testnet4',stage:'create',session:'session',app_sha256:options.appSha,case_directory:'/private/gui/testnet4',original_profile:'/private/gui/testnet4/original',restored_profile:'/private/gui/testnet4/restored'}};
 assert.equal(gate.consume(action),'create');assert.equal(gate.order.testnet4,1);
 assert.throws(()=>gate.consume({...action,sequence:3}));assert.equal(gate.failed,true);
 assert.throws(()=>gate.consume({...action,sequence:4,payload:{...action.payload,nonce:'3'.repeat(32),stage:'mode_parity'}}));
 const wrong=new ProtocolGate(options);wrong.consume(hello);
 assert.throws(()=>wrong.consume({...action,payload:{...action.payload,stage:'funding'}}));
 assert.equal(wrong.failed,true);
});
test('the reviewed child receives fixed Python and pytest settings', () => {
 const untrustedSettings = ['PYTHONPATH', 'PYTHONHOME', 'PYTEST_ADDOPTS', 'PYTEST_PLUGINS', 'DYLD_INSERT_LIBRARIES'];
 assert.ok(untrustedSettings.every(name => !Object.hasOwn(RUNNER_ENV, name)));
 assert.equal(RUNNER_ENV.PYTHONNOUSERSITE, '1');
 assert.equal(RUNNER_ENV.PYTEST_DISABLE_PLUGIN_AUTOLOAD, '1');
});

test('the startup window covers bootstrap and keeps the cleanup reserve', () => {
  // The old threshold admitted 10,001 ms, leaving a 1 ms watchdog.
  assert.throws(() => startupWatchdogDelay(10001), /gui_session_refused/);
  assert.throws(() => startupWatchdogDelay(22999.99), /gui_session_refused/);
  assert.equal(startupWatchdogDelay(23000), 13000);
  assert.equal(startupWatchdogDelay(45000), 35000);
});

test('recovered launcher passes only the approved private aggregate arguments', async () => {
 const root = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'coincube-cua-args-'));
 try {
  const gui = path.join(root, 'gui'), mobile = path.join(root, 'mobile');
  const config = path.join(root, 'mobile.json'), nodes = path.join(root, 'nodes.json');
  for (const file of [config, nodes]) await fs.writeFile(file, '{}', {mode:0o600});
  const options = {confirm:true, mobile_config:config, mobile_directory:mobile, nodes_config:nodes};
  assert.deepEqual(await recoveryArguments(root, '/gui.json', gui, options),
   [path.join(root, 'tests/e2e/run'), '--qa-flow', '--qa-gui-config', '/gui.json',
    '--qa-gui-run-dir', gui, '--qa-config', config, '--qa-run-dir', mobile,
    '--qa-recovered-nodes', nodes, '--qa-confirm']);
  await assert.rejects(recoveryArguments(root, '/gui.json', gui, {...options, mobile_directory:gui}));
  await assert.rejects(recoveryArguments(root, '/gui.json', gui, {...options, confirm:false}));
  await fs.chmod(nodes, 0o644);
  await assert.rejects(recoveryArguments(root, '/gui.json', gui, options));
 } finally {
  await fs.rm(root, {recursive:true, force:true});
 }
});

test('recovered launcher pins broadcast, client, and USB lease modules and refuses skip-worktree edits', async () => {
 const extra = [
  'tests/e2e/harness/two_chain_broadcast.py',
  'tests/e2e/harness/clients.py',
  'tests/e2e/harness/android_phone.py',
 ];
 const base = pinnedSources(undefined);
 const recovered = pinnedSources({confirm:true, mobile_config:'/m.json', mobile_directory:'/m', nodes_config:'/n.json'});
 for (const relative of extra) {
  assert.ok(!base.includes(relative), `base pin unexpectedly included ${relative}`);
  assert.ok(recovered.includes(relative), `recovered pin missing ${relative}`);
 }

 const root = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'coincube-cua-pin-'));
 try {
  const repo = path.join(root, 'repo');
  const cuaDir = path.dirname(fileURLToPath(import.meta.url));
  const git = args => promisify(execFile)('/usr/bin/git', args, {cwd:repo});
  await fs.mkdir(path.join(repo, 'tests/e2e/cua'), {recursive:true});
  await fs.mkdir(path.join(repo, 'tests/e2e/harness'), {recursive:true});
  for (const name of ['session.mjs', 'clock.mjs', 'gate.mjs', 'recovery_controls.mjs', 'recovery_credentials.mjs']) {
   await fs.copyFile(path.join(cuaDir, name), path.join(repo, 'tests/e2e/cua', name));
  }
  for (const relative of recovered) {
   if (relative.startsWith('tests/e2e/cua/')) continue;
   await fs.writeFile(path.join(repo, relative), `# fixture ${relative}\n`);
  }
  await git(['init']);
  await git(['config', 'user.name', 'Test']);
  await git(['config', 'user.email', 'test@example.test']);
  await git(['remote', 'add', 'origin', 'https://github.com/coincubetech/coincube-desktop.git']);
  await git(['add', '.']);
  await git(['commit', '-m', 'fixture']);
  const revision = (await git(['rev-parse', 'HEAD'])).stdout.trim();

  const configPath = path.join(root, 'gui.json');
  await fs.writeFile(configPath, '{not-json', {mode:0o600});
  const {startSession} = await import(pathToFileURL(path.join(repo, 'tests/e2e/cua/session.mjs')).href);
  const args = {
   cua: {getApp() {}},
   checkout: repo,
   configPath,
   runDirectory: path.join(root, 'run'),
   permit: {
    duration_ms: 60000,
    end_wall_ms: Date.now() + 60000,
    end_CLOCK_MONOTONIC_ms: 60000,
    revision,
   },
   recovered: {confirm:true, mobile_config:'/m.json', mobile_directory:'/m', nodes_config:'/n.json'},
  };
  await assert.rejects(startSession(args), SyntaxError);

  for (const relative of extra) {
   const target = path.join(repo, relative);
   const original = await fs.readFile(target, 'utf8');
   await git(['update-index', '--skip-worktree', relative]);
   await fs.writeFile(target, original + '# tampered\n');
   assert.equal((await git(['status', '--porcelain'])).stdout.trim(), '');
   await assert.rejects(startSession(args), /gui_session_refused/);
   await fs.writeFile(target, original);
   await git(['update-index', '--no-skip-worktree', relative]);
  }
 } finally {
  await fs.rm(root, {recursive:true, force:true});
 }
});
