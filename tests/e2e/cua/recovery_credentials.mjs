import { Buffer } from 'node:buffer';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const SHA256 = /^[a-f0-9]{64}$/;
const SIGNING_REQUIREMENT = '=anchor apple generic and identifier "io.coincube.desktop" and certificate leaf[subject.OU] = "8UVR249AD5"';
const CHAIN = Object.freeze({testnet4: 1, 'bitcoin-blake2b-testnet4': 2});
const ROLE = Object.freeze({recovery_password: 1, original_pin: 2, restored_pin: 3});
const stores = new WeakMap();

function need(ok) {
  if (!ok) throw new Error('GUI_RECOVERY_KEYCHAIN_REFUSED');
}

async function privateReceipt(receiptPath) {
  const handle = await fs.open(receiptPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat();
    need(stat.isFile() && stat.uid === userInfo().uid && stat.nlink === 1 &&
      (stat.mode & 0o777) === 0o600 && stat.size > 0 && stat.size <= 4096);
    const buffer = Buffer.alloc(stat.size + 1);
    const {bytesRead} = await handle.read(buffer);
    need(bytesRead === stat.size);
    return JSON.parse(buffer.subarray(0, bytesRead).toString('utf8'));
  } finally {
    await handle.close();
  }
}

async function checkedHelper(checkout, revision, deadlineMs) {
  const local = path.join(checkout, 'tests/e2e/.local/native-recovery');
  const bundle = path.join(local, 'RecoveryNative.app');
  const executable = path.join(bundle, 'Contents/MacOS/recovery_kit_native');
  const receipt = await privateReceipt(path.join(local, 'build.json'));
  need(receipt.version === 1 && receipt.source?.head === revision && SHA256.test(receipt.sha256) &&
    receipt.provenance === 'native_product_integration' && await fs.realpath(executable) === executable);
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(executable)) hash.update(bytes);
  need(hash.digest('hex') === receipt.sha256);
  const remaining = Math.min(6000, deadlineMs());
  need(remaining > 0);
  await execute('/usr/bin/codesign', ['--verify', '--strict', '-R', SIGNING_REQUIREMENT, bundle],
    {timeout: remaining, maxBuffer: 4096});
  return executable;
}

function exchange(executable, request, expectedLength, timeout) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, ['--gui-credential-v1'],
      {stdio: ['pipe', 'pipe', 'ignore'], env: {PATH: '/usr/bin:/bin'}});
    const output = Buffer.alloc(expectedLength);
    let size = 0;
    let failed = false;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeout);
    child.once('error', () => { failed = true; });
    child.stdin.once('error', () => { failed = true; });
    child.stdout.once('error', () => { failed = true; });
    child.stdout.on('data', chunk => {
      if (size + chunk.length > expectedLength) {
        failed = true;
        child.kill('SIGKILL');
      } else {
        chunk.copy(output, size);
        size += chunk.length;
      }
      chunk.fill(0);
    });
    child.once('close', code => {
      clearTimeout(timer);
      request.fill(0);
      if (code === 0 && !failed && !timedOut && size === expectedLength) {
        resolve(output);
      } else {
        output.fill(0);
        reject(new Error('GUI_RECOVERY_KEYCHAIN_REFUSED'));
      }
    });
    child.stdin.end(request);
  });
}

/** A session capability provides access only to its two-chain disposable QA records. */
export async function createRecoveryCredentialStore({checkout, revision, chain, caseDirectory, workRemaining}) {
  need(Object.hasOwn(CHAIN, chain) && typeof workRemaining === 'function' &&
    /^[a-f0-9]{40}$/.test(revision) && path.isAbsolute(checkout) && await fs.realpath(checkout) === checkout &&
    await fs.realpath(caseDirectory) === caseDirectory && path.basename(caseDirectory) === chain);
  const stat = await fs.lstat(caseDirectory);
  need(stat.isDirectory() && stat.uid === userInfo().uid && (stat.mode & 0o777) === 0o700);
  const capability = randomBytes(32);
  let initialized = false;
  let closed = false;
  let running = false;
  async function call(operation) {
    need(!closed && !running && (operation === 0 ? !initialized : initialized));
    running = true;
    const expectedLength = operation === 0 ? 0 : operation === ROLE.recovery_password ? 64 : 4;
    try {
      const executable = await checkedHelper(checkout, revision, workRemaining);
      const remaining = Math.floor(Math.min(10000, workRemaining()));
      need(!closed && remaining > 0);
      const request = Buffer.alloc(34);
      request[0] = operation;
      request[1] = CHAIN[chain];
      capability.copy(request, 2);
      try {
        const response = await exchange(executable, request, expectedLength, remaining);
        if (closed || workRemaining() <= 0) {
          response.fill(0);
          need(false);
        }
        return response;
      } finally {
        request.fill(0);
      }
    } catch {
      closed = true;
      capability.fill(0);
      throw new Error('GUI_RECOVERY_KEYCHAIN_REFUSED');
    } finally {
      running = false;
    }
  }
  const store = Object.freeze({
    async initialize() {
      await call(0);
      need(!closed);
      initialized = true;
    },
    async read(role) {
      need(Object.hasOwn(ROLE, role));
      return call(ROLE[role]);
    },
    close() {
      closed = true;
      capability.fill(0);
    },
  });
  stores.set(store, {chain, caseDirectory});
  return store;
}

export function scopedRecoveryCredentials(store, chain, caseDirectory) {
  const scope = stores.get(store);
  return scope?.chain === chain && scope.caseDirectory === caseDirectory;
}

