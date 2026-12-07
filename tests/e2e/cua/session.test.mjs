import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {canonical,encode,decode,endpoint,initializeEndpoint,AX_MAPPINGS_READY,RUNNER_ENV,startupWatchdogDelay,stopOwned} from './session.mjs';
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
test('socket selection fixed and actual AX unavailable cannot produce acceptance',()=>{
 assert.match(endpoint('/private/tmp/fixture-only',501),/^\/private\/tmp\/ccgui-501-[a-f0-9]{16}$/);
 assert.throws(()=>endpoint('relative'));
 assert.equal(AX_MAPPINGS_READY,false);
});

test('launcher helpers work without Node globals in the CUA runtime', async () => {
 const url = new URL('./session.mjs', import.meta.url).href;
 const program = `
   import assert from 'node:assert/strict';
   import {Buffer} from 'node:buffer';
   import {getuid} from 'node:process';
   delete globalThis.process;
   delete globalThis.Buffer;
   const {endpoint,encode,decode} = await import(${JSON.stringify(url)});
   assert.match(endpoint('/private/tmp/fixture-only'), new RegExp('^/private/tmp/ccgui-' + getuid() + '-'));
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

test('failed endpoint setup allows retry and retains preexisting session data', async () => {
 const workspace = await fs.mkdtemp(path.join(os.tmpdir(), 'qa-session-'));
 const directory = path.join(workspace, 'endpoint');
 try {
  await assert.rejects(initializeEndpoint(directory, 'initial', async () => {
   assert.equal(await fs.readFile(path.join(directory, 'session.json'), 'utf8'), 'initial');
   throw new Error('late startup refusal');
  }), /late startup refusal/);
  await assert.rejects(fs.stat(directory), {code:'ENOENT'});
  await initializeEndpoint(directory, 'retry', async () => {});
  await assert.rejects(initializeEndpoint(directory, 'another', async () => {}), {code:'EEXIST'});
  assert.equal(await fs.readFile(path.join(directory, 'session.json'), 'utf8'), 'retry');
  const failedSpawn = path.join(workspace, 'failed-spawn');
  await assert.rejects(initializeEndpoint(failedSpawn, 'initial', async () => {
   const process = spawn(path.join(workspace, 'missing-executable'));
   await once(process, 'spawn');
  }), {code:'ENOENT'});
  await assert.rejects(fs.stat(failedSpawn), {code:'ENOENT'});
 } finally {
  await fs.rm(workspace, {recursive:true, force:true});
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
