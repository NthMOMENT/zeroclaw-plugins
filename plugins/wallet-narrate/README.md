# wallet-narrate

A ZeroClaw **WIT tool** plugin that fetches a Solana wallet's most recent
transactions and narrates them in plain English: "Received 2.5000 SOL.
Swapped 1.0000 SOL → 190.0000 USDC on Jupiter." Output is capped to roughly
220 tokens.

It implements the `tool-plugin` world from `wit/v0` and compiles to a
`wasm32-wasip2` component, built on the shared [`solana-wasi-core`](../../crates/solana-wasi-core)
substrate crate for JSON-RPC, base58, and pubkey handling — `solana-sdk` /
`solana-client` do not compile cleanly for `wasm32-wasip2` inside a WIT
component, so this plugin never depends on them.

## What it does

Given a wallet address:

1. Calls `getSignaturesForAddress` once to list its most recent signatures
   (newest first), up to `limit` (default 5, hard-capped at 10).
2. For each signature not already marked failed, calls `getTransaction`
   with `encoding: jsonParsed` and narrates the result.
3. **Narrates from balance deltas, not instruction decoding.** Rather than
   hand-parsing every program's instruction format — which for an
   aggregator like Jupiter is complex, versioned, and not a stable
   contract a wasm component should depend on — this plugin reads
   `meta.preBalances`/`postBalances` (native SOL) and
   `meta.preTokenBalances`/`postTokenBalances` (SPL tokens) to see what
   actually changed for the queried wallet, regardless of which program
   moved the funds. This is also more accurate than decoding instruction
   *parameters*, since a delta reflects the real post-slippage,
   post-fee outcome.
   - A single negative delta paired with a single positive delta is
     narrated as one swap sentence. If Jupiter's program (`JUP6Lk...`) was
     invoked, the sentence says "on Jupiter"; if some other unparsed
     (i.e. RPC-unrecognized) program was invoked, it says "via
     `<shortened-id>`"; otherwise no venue clause is added.
   - Anything else (a plain transfer, or more than two assets moving) is
     itemized as one "Sent/Received X TOKEN." sentence per asset.
   - The fee payer's own SOL delta always has the network fee subtracted
     back out first, so a plain token-transfer transaction doesn't also
     generate a spurious "Sent 0.000005 SOL" line for the fee alone.
4. System Program and SPL Token/Token-2022 transfers are narrated using
   the RPC's own `jsonParsed` decoding (`parsed.type`/`parsed.info`) where
   relevant context is needed — this plugin never re-implements
   System/Token instruction parsing itself.

## Config keys

| Key | Required | Default | Meaning |
|---|---|---|---|
| `rpc_url` | yes | — | Solana JSON-RPC endpoint (must support `getSignaturesForAddress`/`getTransaction` with `jsonParsed`, which every standard RPC provider does). Read via this plugin's own jailed config section (`config_read`); never hardcoded, never logged. |
| `limit` | no | `5` | How many recent transactions to narrate. Clamped to `[1, 10]` regardless of the configured value — this bounds RPC calls (one `getTransaction` per transaction) and output size. |

## Custody tier

**T0 — read-only.** This plugin never accepts, requests, generates, or uses
a private key, signature, seed phrase, or transaction. It makes outbound
HTTPS JSON-RPC reads only. The only secret it handles is the RPC endpoint
URL (which may embed a provider API key), read via `config_read` and never
written to logs or tool output.

## Threat model

- **Malicious/compromised RPC endpoint.** The configured `rpc_url` is this
  plugin's trust boundary. A hostile endpoint could return fabricated
  balances or transactions — this plugin has no independent way to verify
  chain state, same as any RPC client. What it *does* defend against is
  that hostile data reaching the agent as anything other than a plain
  narration sentence — see "Prompt injection" below.
- **Caller-supplied `wallet`.** Validated as a real base58-decoded 32-byte
  pubkey (`solana_wasi_core::pubkey::parse_pubkey`) before any RPC call is
  made.
- **Bounded network exposure.** Every RPC call goes through
  `solana_wasi_core::transport`: a 5s connect timeout, a 15s whole-call
  deadline, and a 1MiB response cap per call. Up to `limit + 1` sequential
  calls are made per `execute` (one signature list + up to `limit`
  transaction fetches), so worst-case latency under a fully unresponsive
  endpoint scales with `limit`; a responsive endpoint returns in well under
  a second per call. A failed individual `getTransaction` call narrates
  that one line as "Transaction details unavailable." rather than aborting
  the whole result.
- **Output stays generic.** Sentences are built from fixed English strings,
  numbers, and either a fixed well-known symbol (`SOL`, `USDC`, `USDT`) or
  a validated-pubkey-then-truncated id (see "Prompt injection"). Total
  output is capped to ~220 tokens (`solana_wasi_core::shaping::fit_to_budget`).

### Prompt injection

**Vector:** an unparsed instruction's `programId` field (used to detect a
swap venue, e.g. Jupiter) is a JSON string supplied by the configured RPC
endpoint. Unlike `token-risk-check`'s `owner_program` field, this one was
designed defensively from the start, but the discipline is worth
documenting and testing the same way: any program id sourced from the RPC
response must never be interpolated into tool output verbatim.

**Mitigation:** `narrate::swap_venue` only ever surfaces a raw RPC-sourced
program id after it round-trips through `solana_wasi_core::pubkey::parse_pubkey`
(rejecting anything that isn't a genuine 32-byte base58 value) and then
through `short_id`, which keeps only a fixed 4-character-prefix/4-character-suffix
slice — an injection payload disguised as a "program id" both fails pubkey
validation (so it's dropped entirely, no venue clause) and, even if it
somehow validated, could never exceed the fixed truncated width.

**Test:** `narrate::tests::narrates_a_swap_via_unknown_program` and
`narrate::tests::short_id_never_exposes_a_long_untrusted_string_verbatim`
in `src/narrate.rs` construct a long/adversarial "program id" input and
assert the rendered sentence never contains it verbatim, only the
shortened, validated form.

## Known limitations

- **Counterparty naming is not attempted for token transfers.** A "Sent
  100 USDC" line does not say to whom — the transaction's token-account
  addresses aren't wallet addresses, and resolving a token account to its
  owning wallet would need an extra `getAccountInfo` call per transfer,
  which this plugin doesn't make in order to keep RPC-call count and
  latency bounded. (A plain native-SOL `system.transfer` *does* carry
  `source`/`destination` as real wallet addresses in its `parsed.info`,
  but this plugin currently narrates SOL from balance deltas uniformly
  with tokens rather than special-casing that one instruction type — a
  reasonable follow-up, not implemented in this submission.)
- **A two-asset balance change is always narrated as a swap**, even in the
  rare case where it's actually two unrelated transfers that happen to
  share one transaction (e.g. a batched airdrop-plus-fee-refund). This is
  a heuristic, not a semantic swap detector.
- **`limit` transactions means up to `limit` sequential RPC calls**; a
  slow endpoint compounds across all of them (see "Bounded network
  exposure" above).
- **Swap venue detection only recognizes Jupiter by name**; any other
  unparsed program shows as `via <shortened-id>` rather than a resolved
  name.

## Worked example

```jsonc
// manifest config (config.toml)
[[plugins.entries.wallet-narrate]]
config = { rpc_url = "https://mainnet.helius-rpc.com/?api-key=<redacted>", limit = "5" }
```

```jsonc
// tool call
{ "wallet": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM" }
```

```text
// tool output
Swapped 1.0000 SOL → 190.0000 USDC on Jupiter.
Received 2.5000 SOL.
Sent 100.0000 USDC.
Transaction failed.
No balance change (program interaction only).
```

## Build and test

```bash
cargo test                                   # host tests, no wasm needed, no live network
rustup target add wasm32-wasip2
cargo build --target wasm32-wasip2 --release # the component
cp target/wasm32-wasip2/release/wallet_narrate.wasm wallet_narrate.wasm
```

## Install

```bash
zeroclaw plugin install wallet-narrate
```

or copy this directory (the `.wasm` next to its `manifest.toml`) into your
configured plugins dir, then enable plugins and configure `rpc_url`:

```toml
[plugins]
enabled = true
```
