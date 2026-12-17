# BTCB2 Desktop wallet fallback

Normal Connect-backed Bitcoin Blake2b **mainnet** wallets prefer Connect and
use `https://mempool.guide/api` when its chain-data service is unavailable.
This fallback covers wallet synchronization and transaction submission, not
account sign-in, Cube provisioning, fiat prices, or server-hosted services.
Account and feature admission elsewhere in the application is unchanged: a
new sign-in or feature check may still require Connect during an outage.

The fallback is anonymous: neither JWTs nor device identity headers are sent.
The explorer necessarily receives wallet lookups and submitted transactions.
It is a trusted third-party data source, not an independent consensus verifier.

For normal wallets only, an unavailable Connect anchor can be replaced by a
public observation that checks:

- the pinned first extended-header BTCB2 block at height 961640, hash
  `0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb`;
- the extended tip header's BTCB2 hash and embedded height;
- the tip's membership at its reported height and an unchanged tip across the
  observation. Redirects, oversized responses, invalid headers, and reorgs
  during observation are refused.

The checkpoint is also pinned in the existing core header fixtures and was
compared against both live Connect and mempool.guide before this change.
Genesis agreement alone is insufficient because BTCB2 shares Bitcoin's genesis.

Explicit authentication/feature denials, malformed successful Connect evidence,
and wrong-chain observations never trigger public anchor fallback. A known
session denial invalidates the running authority. Daemon reads validate their
selected provider against the fresh chain observation before and after reads;
a successful broadcast is not retroactively reported as a failure.

Split and claim continue using their existing fresh Connect observations,
ancestry checks, confirmation requirements, ownership checks, and replay
protection. Public wallet availability is not evidence that coins are split.
Neither Bitcoin nor BTCB2 testnet4 receives this mainnet provider.

The existing retry/cooldown chain retries Connect after transient failures;
this does not permanently change a user's selected backend.
