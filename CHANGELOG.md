# Changelog

## [Unreleased]

### Consensus & script parity
- Enforce `MAX_STACK_SIZE` after every opcode, `O(1)` tapscript condition stack (`OP_IF`/`OP_ELSE`), BIP-342 `OP_SUCCESS` prescan truncation (`BAD_OPCODE`), cut-off `PUSHDATA` handling in unexecuted branches, P2WPKH 520-byte witness element limit, Core `CheckLowS` and lax DER long-form length parsing, `FindAndDelete` and pubkey encoding checks for empty ECDSA signatures, `OP_RESERVED` push-only handling, and height-gated testnet3 script flags.
- Match Core block and transaction validation: block size checks before per-tx checks (`bad-blk-length`), P2SH sigop counting, BIP-30 coinbase non-`FRESH` outputs when the scan is skipped, assume-valid chainwork and header-chain gating, `target_to_bits` compact encoding for 1- and 2-byte targets, coin-cache spend tombstoning, sticky `invalidateblock`/`reconsiderblock` persistence, and safe failed-reorg recovery.
- Treat system faults (disk full, script-worker OOM) as fatal aborts rather than consensus rejections.

### Sync, P2P & storage
- Bound post-IBD ETS UTXO cache + RocksDB shared block cache sum to `--dbcache` (minimum 4 MiB; defaults to 4096 MiB during IBD and 450 MiB post-IBD), resizing the live RocksDB cache in place and evicting on byte budget.
- Fix tip compact-block (BIP-152) sync: register unsolicited `cmpctblock` fallbacks gated on the header chain, bind `blocktxn` reconstruction to the requesting peer, filter block-download peers by height, prune stale downloaded blocks, and punish senders of mutated block bodies without poisoning valid headers.
- Pipeline block downloads (128 in flight, configurable raw-byte download buffer, off-process block validation) and add bounded parallel script verification (`--par`).
- Fix block pruning (`prune=<MiB>`) to delete stored block bodies and undo data from RocksDB and drop `NODE_NETWORK` without full history; report `pruned: true` and `pruneheight` when historical block bodies are absent, and return `-1` for `getblockhash` on unretained heights.
- Harden P2P networking: refuse bad-version headers and malformed header tx counts, prevent header-only chains from rolling back the active chain, add receive-buffer size gating and socket read backpressure, cap discouragement ban tables, bucket gossiped addresses by source netgroup, bound `inv` lookups and peer serving concurrency, avoid premature outbound peer eviction, and add `--externalip`/`--discover` self-address advertisement.

### Mempool & policy
- Add `-maxmempool=<MB>` (default 300 MB) and `-fallbackfee=<BTC/kvB>` (default 0, disabled) CLI/config options.
- Add package acceptance and 1-parent-1-child package RBF, Core taproot discourage standardness flags, BIP-68 relative locktime checks on unconfirmed parents, Core-shaped script error reporting, `TxGraph` cluster/chunk memory accounting in `getmempoolinfo`, and O(1) `wtxid` lookup.

### RPC, REST & metrics
- Bind JSON-RPC, REST, and Prometheus `/metrics` listeners to `127.0.0.1` by default (`--rpcbind`, `--metricsbind`); treat an empty `rpcpassword` as unset.
- Add `setmocktime` (regtest only) and align `getblock`, `getblockheader`, `getblocktemplate`, `getchaintips`, `getpeerinfo`, `getrawtransaction`, `decoderawtransaction`, `sendrawtransaction`, `testmempoolaccept`, `submitblock`, `submitheader`, `submitpackage`, `stop`, `scantxoutset`, and `/rest/mempool/info` with Bitcoin Core v31.1.

### Wallet & security
- Tighten wallet directory (`0700`) and file (`0600`) permissions, rewrite backup files on `encryptwallet` so no plaintext seed remains, redact passphrases/seeds/keys from logs, and bind OTP release distribution to loopback with a generated random cookie.
- Exclude immature coinbase outputs from `listunspent` and coin selection, align `gettransaction` send-to-self details and `getwalletinfo` fields with Core, and harden BIP-78 PayJoin receiver validation.

### Tests & documentation
- Full EUnit test suite passes with zero failures on `master` (5,923 tests, 0 failures).
- Rewrite `README.md` and `docs/` (`building.md`, `running.md`, `rpc.md`, `architecture.md`, `status.md`), add `CONTRIBUTING.md`, and include the `proof/` verification bundle (`bash proof/verify.sh`).

## v1.0.2 — 2026-09-17

- 41c97aa fix: reject wrong walletpassphrase instead of unlocking
- d07827e test: load passthrough meck targets before meck:new
- 0dc210c test: align eunit suite with Core CompactSize MAX_SIZE and current APIs
- 67758f4 fix: snapshot graft uses trusted assumeutxo chainwork
- 782cc46 fix: pin escript zip extras so three builds share one sha
- 65d5f41 fix: stream assumeutxo snapshot load and HASH_SERIALIZED
- 061fd04 fix: T1 RPC parity for GBT, testmempoolaccept, addnode, getnetworkhashps


## v1.0.2 — 2026-09-17

Changes since `v1.0.0`:

- fix: snapshot graft uses trusted assumeutxo chainwork (G9 no longer treats 0 as a bypass)
- fix: pin escript zip extras so three `rebar3 escriptize` builds share one sha
- fix: stream assumeutxo snapshot load and HASH_SERIALIZED (8G HIT_CAP)
- fix: T1 RPC parity — GBT requires rules=["segwit"], testmempoolaccept decode is -22, addnode invalid-command is -1, getnetworkhashps is a float honoring height
- 2695352 docs: say the cited paths are private before the claims that rest on them
- 0252cda fix: an ETS leak was cancelling 101 of 140 test modules, not test discovery
- 0441ac3 fix: graft the snapshot base into the block index, and thread min_pow_checked
- 93129e8 fix: import-utxo must not start the node's listeners
- 4c418b5 feat: HASHHOG_UNSAFE_SNAPSHOT_HEIGHT — accept an un-anchored UTXO snapshot

