# What COINCUBE Connect sees when it syncs your Vault

This note records the mainnet chain-sync privacy posture for Vaults that
use COINCUBE Connect as their Bitcoin backend (CDSK-79 finding D4). The
posture is intended; this page states what it costs.

## The posture

On **mainnet**, a Connect-backed Vault queries the chain through Connect's
Esplora proxy first. Public Esplora servers are used only when Connect is
unreachable (`installer::connect_esplora_config`):

| Order | Server | Sends the Connect session token |
|---|---|---|
| Primary | Connect, `/api/v1/esplora/bitcoin/mainnet` | yes |
| First fallback | mempool.space | no |
| Second fallback | blockstream.info | no |

On testnet, testnet4 and signet the order is reversed: public servers come
first and Connect is the paid backstop.

## Why

Without a node of your own, some server has to learn which addresses belong
to your Vault. The mainnet choice is that **COINCUBE** learns this, rather
than a third-party public Esplora operator. COINCUBE already knows your
account and your Cube.

## What Connect can learn

Each chain query names one of your Vault's scripts (Esplora looks addresses
up by scripthash) and carries your session token. So Connect can:

- link every address of your Vault to your Connect account while the
  Vault syncs;
- see your balance and full transaction history, as any Esplora server can;
- see when you are online and which Vault you are syncing.

This holds whatever xpub blinding does: blinding stops Connect from
*storing* your xpubs in plaintext, but sync queries show it your addresses
anyway. They do not show it your public keys: a scripthash is a hash of the
script.

What Connect logs or retains for proxied Esplora requests is a server-side
question, tracked on [CAPI-6](https://linear.app/tirith-technology/issue/CAPI-6).

## How to keep your addresses from Connect

Choose a different Bitcoin backend for the Vault (the Vault's **Node settings**):

- **Your own node.** A managed Bitcoin Knots node, or `bitcoind` you run.
  Nothing about your addresses leaves your machine.
- **Your own Electrum or Esplora server.**
- **A public Esplora server** such as mempool.space. That operator then
  sees your addresses instead of COINCUBE, without your account identity
  but with your IP address unless you use Tor.

## Related

- `docs/AUDIT-descriptor-xpub-disclosure.md` §3.7 (on the audit branch)
- `docs/BTCB2_CONNECT_BACKEND.md` for the BTCB2 chains, which have no
  public fallback.
