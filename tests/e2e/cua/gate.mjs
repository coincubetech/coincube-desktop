/** Typed state only. This does not attest a UI action or manufacture a GUI receipt. */
import path from 'node:path';
const CHAINS=['testnet4','bitcoin-blake2b-testnet4'];
const ACTIONS=['create','mode_parity','backup','exit_original','exclude_original_cache','restore',
  'restart','wrong_pin','unlock','funding','sign_export','retain'];
function need(ok){if(!ok)throw new Error('gui_protocol_order');}
export class ProtocolGate {
  constructor({root,scope,revision,session,appSha=null}) {
    this.root=root;this.scope=scope;this.revision=revision;this.session=session;this.appSha=appSha;
    this.sequence=0;this.connected=false;this.failed=false;this.nonces=new Set();
    this.order=Object.fromEntries(CHAINS.map(c=>[c,0]));
  }
  consume(frame) {
    try {
      need(!this.failed);this.sequence++;
      need(frame.sequence===this.sequence && frame.version===1);
      const p=frame.payload;
      need(p && p.version===1 && p.scope===this.scope && p.broadcast===false);
      need(typeof p.nonce==='string' && /^[0-9a-f]{32}$/.test(p.nonce) && !this.nonces.has(p.nonce));
      this.nonces.add(p.nonce);
      if(frame.operation==='connect') {
        need(!this.connected && this.sequence===1);
        need(Object.keys(p).sort().join(',')==='broadcast,chains,driver,nonce,revision,scope,version');
        need(p.revision===this.revision && p.driver==='cua_repl' && JSON.stringify(p.chains)===JSON.stringify(CHAINS));
        this.connected=true;return 'connect';
      }
      need(frame.operation==='perform' && this.connected);
      need(Object.keys(p).sort().join(',')==='app_sha256,broadcast,case_directory,chain,nonce,original_profile,restored_profile,scope,session,stage,version');
      need(CHAINS.includes(p.chain) && p.session===this.session && /^[0-9a-f]{64}$/.test(this.appSha||'') && p.app_sha256===this.appSha);
      need(p.stage===ACTIONS[this.order[p.chain]]);
      const directory=path.join(this.root,p.chain);
      need(p.case_directory===directory && p.original_profile===path.join(directory,'original') && p.restored_profile===path.join(directory,'restored'));
      this.order[p.chain]++;return p.stage; // Consume BEFORE any future mapped side effect.
    } catch(error){this.failed=true;throw error;}
  }
  refuse(){this.failed=true;}
}
