/** Explicit Root CLOCK_MONOTONIC -> local relative clock mapping; never compare domains. */
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {performance} from 'node:perf_hooks';
function need(ok){if(!ok)throw new Error('gui_clock_unknown');}
export function conservativeRemaining(ends,sample,before,after,wallNow) {
  need([ends.end_wall_ms,ends.end_CLOCK_MONOTONIC_ms,sample.wall_ms,sample.clock_monotonic_ms,wallNow].every(Number.isSafeInteger));
  need(sample.clock_id==='CLOCK_MONOTONIC' && Number.isFinite(before) && Number.isFinite(after) && after>=before && after-before<=3000);
  need(wallNow>=sample.wall_ms); // A backwards step during this bracket is unknown, not extra time.
  const rtt=Math.ceil(after-before);
  const remaining=Math.floor(Math.min(ends.end_wall_ms-sample.wall_ms,
    ends.end_CLOCK_MONOTONIC_ms-sample.clock_monotonic_ms,ends.end_wall_ms-wallNow)-rtt-100);
  need(remaining>0);return remaining;
}
export async function rootClockRemaining(ends) {
  const before=performance.now();
  const code='import json,time; print(json.dumps({"clock_id":"CLOCK_MONOTONIC","wall_ms":int(time.time()*1000),"clock_monotonic_ms":int(time.clock_gettime(time.CLOCK_MONOTONIC)*1000)}))';
  const result=await promisify(execFile)('/opt/homebrew/bin/python3.12',['-I','-c',code],{timeout:3000,maxBuffer:1024});
  const after=performance.now();
  return conservativeRemaining(ends,JSON.parse(result.stdout),before,after,Date.now());
}
